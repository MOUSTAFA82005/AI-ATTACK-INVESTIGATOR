"""Sign in with Google or GitHub (backend/app/social.py). The providers are replaced by a small stand-in,
so no network and no keys are needed.
Run: python -m pytest tests/test_social.py
"""
import base64
import hashlib
import sys
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.app import accounts, mailer, main, social  # noqa: E402
from backend.app import auth as auth_module  # noqa: E402
from backend.app.auth import COOKIE, Auth, make_record  # noqa: E402
from backend.app.db import Store  # noqa: E402

EMAIL = "tester@example.com"
PASSWORD = "correct horse battery"
KEYS = ["AAI_GOOGLE_CLIENT_ID", "AAI_GOOGLE_CLIENT_SECRET", "AAI_GITHUB_CLIENT_ID", "AAI_GITHUB_CLIENT_SECRET"]


@pytest.fixture
def notices(monkeypatch):
    box = []
    monkeypatch.setattr(mailer, "send_code", lambda to, code, purpose, env=None: box.append((to, code, purpose)))
    return box


@pytest.fixture
def auth(monkeypatch, notices):
    a = Auth(Store(":memory:"))
    monkeypatch.setattr(auth_module, "auth", a)
    monkeypatch.setattr(accounts, "SIGNUP_NEEDS_APPROVAL", False)
    monkeypatch.setattr(social, "_trips", social._Waiting())
    monkeypatch.setattr(social, "_pending", social._Waiting())
    for k in KEYS:
        monkeypatch.setenv(k, "value-of-" + k)
    monkeypatch.delenv("AAI_PUBLIC_URL", raising=False)
    monkeypatch.delenv("AAI_INVITE_ONLY", raising=False)
    return a


@pytest.fixture
def client(auth):
    return TestClient(main.app, follow_redirects=False)


class Provider:
    """What Google or GitHub would answer; also checks the PKCE proof as they do."""

    def __init__(self):
        self.google = {"sub": "g-1", "email": EMAIL, "email_verified": True}
        self.github = {"id": 77, "login": "octo-cat"}
        self.mails = [{"email": "old@example.com", "primary": False, "verified": True},
                      {"email": EMAIL, "primary": True, "verified": True}]
        self.challenge = None
        self.calls = []

    def __call__(self, url, form=None, token=None):
        self.calls.append(url)
        if form is not None:
            proof = base64.urlsafe_b64encode(hashlib.sha256(form["code_verifier"].encode()).digest()).rstrip(b"=")
            assert proof.decode() == self.challenge
            return {"access_token": "tok"} if form["code"] == "good" else {"error": "bad_verification_code"}
        assert token == "tok"
        return {"https://openidconnect.googleapis.com/v1/userinfo": self.google,
                "https://api.github.com/user": self.github,
                "https://api.github.com/user/emails": self.mails}[url]


@pytest.fixture
def world(monkeypatch):
    p = Provider()
    monkeypatch.setattr(social, "fetch_json", p)
    return p


def go(client, world, provider="google", code="good", **extra):
    r = client.get(f"/auth/{provider}/start")
    assert r.status_code == 303
    q = {k: v[0] for k, v in parse_qs(urlsplit(r.headers["location"]).query).items()}
    world.challenge = q["code_challenge"]
    return client.get(f"/auth/{provider}/callback", params={"code": code, "state": q["state"], **extra})


def finish(client, name="newperson", **extra):
    return client.post("/auth/finish", json={"username": name, "accept_terms": True, **extra})


def enter(client, notices, step):
    """The second step, the same for everyone: the newest code from the e-mail."""
    code = [c for _, c, p in notices if p == "login"][-1]
    return client.post("/login/code", json={"ticket": step["ticket"], "code": code})


def come_in(client, world, notices, provider="google"):
    """A first visit from the button to the dashboard."""
    go(client, world, provider)
    r = enter(client, notices, finish(client).json())
    assert r.status_code == 204
    return r


def add_user(auth, email=EMAIL, confirmed=True):
    uid = auth.store.add_user("tester", make_record(PASSWORD), email=email, status="active" if confirmed else "pending")
    auth.store.update_user(uid, totp_confirmed=int(confirmed))
    return uid


# ---------- buttons and the trip out ----------

def test_only_providers_with_keys_are_offered(client, monkeypatch):
    assert client.get("/auth/providers").json() == {"providers": ["google", "github"]}
    monkeypatch.setenv("AAI_GITHUB_CLIENT_SECRET", "")
    assert client.get("/auth/providers").json() == {"providers": ["google"]}
    assert client.get("/auth/github/start").status_code == 404
    assert client.get("/auth/facebook/start").status_code == 404


def test_behind_a_proxy_the_address_must_come_from_the_settings(client, monkeypatch):
    monkeypatch.setattr(auth_module, "BEHIND_PROXY", True)
    assert client.get("/auth/providers").json() == {"providers": []}
    monkeypatch.setenv("AAI_PUBLIC_URL", "https://talon.example/")
    r = client.get("/auth/google/start", headers={"host": "evil.example"})
    q = parse_qs(urlsplit(r.headers["location"]).query)
    assert q["redirect_uri"] == ["https://talon.example/auth/google/callback"]


def test_start_uses_state_and_pkce_and_leaks_no_secret(client):
    r = client.get("/auth/google/start")
    where = r.headers["location"]
    q = parse_qs(urlsplit(where).query)
    assert where.startswith("https://accounts.google.com/") and q["code_challenge_method"] == ["S256"]
    assert len(q["state"][0]) >= 40 and "value-of-AAI_GOOGLE_CLIENT_SECRET" not in where
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=lax" in cookie and "path=/auth" in cookie
    assert r.headers["cache-control"] == "no-store"


def test_one_address_cannot_start_endless_trips(client):
    for _ in range(social.STARTS_MAX):
        assert "google.com" in client.get("/auth/google/start").headers["location"]
    assert client.get("/auth/google/start").headers["location"] == "/login?problem=busy"


# ---------- first visit ----------

@pytest.mark.parametrize("provider,suggested", [("google", "tester"), ("github", "octo-cat")])
def test_new_person_gets_an_account_after_name_terms_and_code(client, auth, world, notices, provider, suggested):
    r = go(client, world, provider)
    assert r.headers["location"] == "/signup?finish=1" and COOKIE not in r.cookies
    assert client.get("/me").status_code != 200 and auth.store.user_by_email(EMAIL) is None
    p = client.get("/auth/pending").json()
    assert p["action"] == "create" and p["email"] == EMAIL and p["username"] == suggested
    assert client.post("/auth/finish", json={"username": "newperson"}).status_code == 400  # terms not accepted
    step = finish(client)
    assert step.json()["status"] == "code" and COOKIE not in step.cookies
    assert client.get("/me").status_code == 401  # the account exists, but nobody is in yet
    assert notices[-1][0] == EMAIL and notices[-1][2] == "login"
    done = enter(client, notices, step.json())
    assert done.status_code == 204
    assert "samesite=strict" in done.headers["set-cookie"].lower()
    me = client.get("/me").json()
    assert (me["username"], me["email"], me["plan"]) == ("newperson", EMAIL, "free")
    assert me["has_password"] is False and me["connected"] == [provider]
    assert finish(client, "second").status_code == 401  # the proof works once


def test_next_visit_still_needs_the_code(client, auth, world, notices):
    come_in(client, world, notices)
    client.cookies.clear()
    world.google["email"] = "moved@example.com"  # the id decides, not the address
    r = go(client, world)
    assert r.headers["location"] == "/login?finish=1" and COOKIE not in r.cookies
    assert client.get("/me").status_code == 401
    assert finish(client, "second").status_code == 401  # this proof is only for the code
    assert client.post("/auth/link", json={"password": PASSWORD}).status_code == 401
    step = client.get("/auth/pending").json()
    assert step["action"] == "code" and "@" in step["sent_to"] and EMAIL not in step["sent_to"]
    assert client.get("/auth/pending").status_code == 401  # handed over once
    assert notices[-1][0] == EMAIL  # the account's own address, not the new one
    wrong = "000000" if notices[-1][1] != "000000" else "111111"
    assert client.post("/login/code", json={"ticket": step["ticket"], "code": wrong}).status_code == 400
    assert client.get("/me").status_code == 401
    assert enter(client, notices, step).status_code == 204
    assert client.get("/me").json()["username"] == "newperson"


def test_code_mail_limit_and_mail_failure_are_plain_errors(client, auth, world, notices, monkeypatch):
    come_in(client, world, notices)
    client.cookies.clear()

    def down(*a, **k):
        raise mailer.MailError("no mail")
    with monkeypatch.context() as m:
        m.setattr(mailer, "send_code", down)
        assert go(client, world).headers["location"] == "/login?problem=mail"
    for _ in range(accounts.MAIL_MAX):
        r = go(client, world)
    assert r.headers["location"] == "/login?problem=mails"
    assert client.get("/me").status_code == 401


def test_taken_or_bad_user_name_is_refused(client, auth, world):
    add_user(auth, email="someone@example.com")
    go(client, world)
    assert client.get("/auth/pending").json()["username"].startswith("tester")
    assert client.get("/auth/pending").json()["username"] != "tester"
    assert finish(client, "TESTER").status_code == 409
    assert finish(client, "a b").status_code == 400
    assert finish(client, "free-name").status_code == 200


def test_invites_and_approval_still_apply(client, auth, world, monkeypatch):
    monkeypatch.setenv("AAI_INVITE_ONLY", "1")
    monkeypatch.setattr(accounts, "SIGNUP_NEEDS_APPROVAL", True)
    auth.store.add_invite("TALON-AAAA-BBBB", "", 1)
    go(client, world)
    assert client.get("/auth/pending").json()["invite_only"] is True
    assert finish(client).status_code == 400
    r = finish(client, invite="talon-aaaa-bbbb")
    assert r.json()["status"] == "pending" and client.get("/me").status_code != 200
    assert go(client, world).headers["location"] == "/login?problem=waiting"


# ---------- an e-mail that already has an account ----------

def test_matching_email_never_opens_an_account_without_its_password(client, auth, world, notices):
    uid = add_user(auth)
    r = go(client, world)
    assert r.headers["location"] == "/login?finish=1"
    assert client.get("/me").status_code == 401
    assert client.get("/auth/pending").json()["action"] == "link"
    assert finish(client).status_code == 409
    assert client.post("/auth/link", json={"password": "wrong"}).status_code == 400
    assert auth.store.identities(uid) == [] and client.get("/me").status_code == 401
    step = client.post("/auth/link", json={"password": PASSWORD}).json()
    assert step["status"] == "code" and client.get("/me").status_code == 401
    assert (EMAIL, None, "linked") in notices
    assert enter(client, notices, step).status_code == 204
    me = client.get("/me").json()
    assert me["username"] == "tester" and me["connected"] == ["google"] and me["has_password"] is True
    client.cookies.clear()
    assert go(client, world).headers["location"] == "/login?finish=1"
    assert client.get("/auth/pending").json()["action"] == "code"


def test_guessing_the_password_while_connecting_is_limited(client, auth, world):
    add_user(auth)
    go(client, world)
    codes = [client.post("/auth/link", json={"password": f"guess{i}"}).status_code for i in range(7)]
    assert codes[0] == 400 and codes[-1] == 429


def test_someone_elses_unconfirmed_signup_gives_them_nothing(client, auth, world):
    """An attacker types the victim's address on the sign-up page first and waits."""
    add_user(auth, confirmed=False)
    go(client, world)
    assert finish(client, "tester").status_code == 200  # the name comes free with the dropped row
    assert auth.check_password(EMAIL, PASSWORD) is None


def test_second_provider_does_not_take_over_a_passwordless_account(client, auth, world):
    go(client, world, "google")
    finish(client)
    client.cookies.clear()
    assert go(client, world, "github").headers["location"] == "/login?problem=other"
    assert client.get("/me").status_code == 401


# ---------- what is refused on the way back ----------

def test_unverified_email_is_refused(client, world):
    world.google["email_verified"] = False
    assert go(client, world).headers["location"] == "/login?problem=email"
    world.google["email_verified"] = "true"  # only a real true counts
    assert go(client, world).headers["location"] == "/login?problem=email"
    world.mails[1]["verified"] = False
    assert go(client, world, "github").headers["location"] == "/login?problem=email"


def test_state_must_match_this_browser_and_works_once(client, auth, world):
    r = client.get("/auth/google/start")
    q = {k: v[0] for k, v in parse_qs(urlsplit(r.headers["location"]).query).items()}
    world.challenge = q["code_challenge"]
    params = {"code": "good", "state": q["state"]}
    other = TestClient(main.app, follow_redirects=False)  # a victim opening the attacker's link
    assert other.get("/auth/google/callback", params=params).headers["location"] == "/login?problem=expired"
    assert client.get("/auth/github/callback", params=params).headers["location"] == "/login?problem=expired"
    client.cookies.set(social.STATE_COOKIE, q["state"], path="/auth")
    assert client.get("/auth/google/callback", params=params).headers["location"] == "/login?problem=expired"
    assert client.get("/auth/google/callback").headers["location"] == "/login?problem=expired"
    assert world.calls == []


def test_old_state_and_old_proof_end(auth):
    w = social._Waiting()
    key = w.put("x", now=0)
    assert w.get(key, now=social.WAIT_SECONDS - 1) == "x"
    assert w.get(key, now=social.WAIT_SECONDS) is None and w.pop(key, now=social.WAIT_SECONDS) is None


def test_cancel_bad_code_and_provider_failure_are_plain_errors(client, world, monkeypatch):
    assert go(client, world, code="", error="access_denied").headers["location"] == "/login?problem=cancelled"
    assert go(client, world, "github", code="bad").headers["location"] == "/login?problem=failed"
    world.google = {"error": "nope"}
    assert go(client, world).headers["location"] == "/login?problem=failed"

    def down(*a, **k):
        raise social.ProviderError("down")
    monkeypatch.setattr(social, "fetch_json", down)
    assert go(client, world).headers["location"] == "/login?problem=failed"


@pytest.mark.parametrize("status,problem", [("disabled", "disabled"), ("pending", "waiting")])
def test_closed_account_stays_closed(client, auth, world, status, problem):
    go(client, world)
    finish(client)
    auth.store.update_user(auth.store.user_by_email(EMAIL)["id"], status=status)
    client.cookies.clear()
    assert go(client, world).headers["location"] == f"/login?problem={problem}"
    assert client.get("/me").status_code != 200


def test_finish_from_another_site_is_refused(client, world):
    go(client, world)
    r = client.post("/auth/finish", json={"username": "newperson", "accept_terms": True},
                    headers={"origin": "https://evil.example"})
    assert r.status_code == 403


# ---------- account page ----------

def test_passwordless_account_sets_a_password_with_an_emailed_code(client, auth, world, notices):
    come_in(client, world, notices)
    for method, path, body in [("post", "/api/account/username", {"username": "other", "password": ""}),
                               ("post", "/api/account/disconnect", {"provider": "google", "password": ""}),
                               ("delete", "/api/account", {"password": ""})]:
        r = client.request(method, path, json=body)
        assert r.status_code == 400 and "Set a password first" in r.json()["detail"]
    new = "Violet-Harbor-93"
    assert client.post("/api/account/password", json={"new_password": new, "code": "000000"}).status_code == 400
    client.post("/api/account/code")
    code = [c for _, c, p in notices if p == "change"][-1]
    assert client.post("/api/account/password", json={"new_password": new, "code": code}).status_code == 204
    assert client.get("/me").status_code == 401  # logged out everywhere
    assert auth.check_password(EMAIL, new)["has_password"] == 1
    go(client, world)
    enter(client, notices, client.get("/auth/pending").json())
    # From now on the current password is needed again.
    client.post("/api/account/code")
    code = [c for _, c, p in notices if p == "change"][-1]
    assert client.post("/api/account/password", json={"new_password": "Copper-Meadow-41", "code": code}).status_code == 400
    assert client.post("/api/account/disconnect", json={"provider": "github", "password": new}).status_code == 404
    assert client.post("/api/account/disconnect", json={"provider": "google", "password": new}).status_code == 204
    assert client.get("/me").json()["connected"] == []


def test_deleting_the_account_removes_the_connection(client, auth, world):
    go(client, world)
    finish(client)
    auth.store.delete_user(auth.store.user_by_email(EMAIL)["id"])
    assert auth.store.user_by_identity("google", "g-1") is None


def test_old_database_gets_the_new_column(tmp_path):
    path = tmp_path / "old.db"
    s = Store(path)
    s.add_user("old", make_record(PASSWORD), email=EMAIL, status="active")
    s._db.execute("ALTER TABLE users DROP COLUMN has_password")
    s._db.commit()
    s._db.close()
    assert Store(path).user_by_name("old")["has_password"] == 1
