"""Security tests for accounts, two-step login by e-mail code, sessions, saved results and headers
(backend/app/auth.py, accounts.py, mailer.py, history.py, main.py). No model files and no mail
server are needed: sent codes are captured in a list.
Run: python -m pytest tests/test_auth.py
"""
import json
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.app import accounts, mailer, main  # noqa: E402
from backend.app import auth as auth_module  # noqa: E402
from backend.app.auth import (CODE_TRIES, COOKIE, FAILURE_WINDOW, MAX_FAILURES, Auth, make_record,  # noqa: E402
                              masked)
from backend.app.db import Store  # noqa: E402

USER = "tester"
EMAIL = "tester@example.com"
PASSWORD = "correct horse battery"
LOG = '10.0.0.5 - - [16/Oct/2026:18:00:00 +0000] "GET /index.html HTTP/1.1" 200 512 "-" "Mozilla/5.0"\n'


@pytest.fixture
def sent(monkeypatch):
    """Every code the server 'e-mails', as (to, code, purpose)."""
    box = []
    monkeypatch.setattr(mailer, "send_code", lambda to, code, purpose, env=None: box.append((to, code, purpose)))
    return box


@pytest.fixture
def auth(monkeypatch, sent):
    a = Auth(Store(":memory:"))
    uid = a.store.add_user(USER, make_record(PASSWORD), email=EMAIL, status="active")
    a.store.update_user(uid, totp_confirmed=1)
    monkeypatch.setattr(auth_module, "auth", a)
    monkeypatch.setattr(accounts, "SIGNUP_NEEDS_APPROVAL", False)
    monkeypatch.setattr(main, "detector", None)     # past the login check an upload answers 503, not a result
    return a


@pytest.fixture
def client(auth):
    return TestClient(main.app)


def last_code(sent, purpose=None):
    return [c for _, c, p in sent if purpose in (None, p)][-1]


def wrong(code):
    return "000000" if code != "000000" else "111111"


def login(client, sent, who=EMAIL, password=PASSWORD):
    r = client.post("/login", json={"login": who, "password": password})
    if r.status_code != 200:
        return r
    return client.post("/login/code", json={"ticket": r.json()["ticket"], "code": last_code(sent, "login")})


def upload(client, endpoint):
    return client.post(endpoint, files={"file": ("a.log", LOG.encode(), "text/plain")})


# ---------- everything with data is closed without a full login ----------

@pytest.mark.parametrize("method,path", [("post", "/analyze"), ("post", "/investigate"), ("get", "/me"),
                                         ("get", "/api/stats"), ("get", "/api/investigations"),
                                         ("get", "/api/investigations/1"), ("delete", "/api/investigations/1")])
def test_data_needs_login(client, method, path):
    r = upload(client, path) if method == "post" else getattr(client, method)(path)
    assert r.status_code == 401


def test_password_alone_is_not_a_login(client, sent):
    r = client.post("/login", json={"login": EMAIL, "password": PASSWORD})
    assert r.status_code == 200 and "ticket" in r.json()
    assert r.json()["sent_to"] == masked(EMAIL) and EMAIL not in r.text
    assert sent[-1][0] == EMAIL and sent[-1][2] == "login" and len(sent[-1][1]) == 6
    assert sent[-1][1] not in r.text                   # the code goes only by e-mail
    assert COOKIE not in r.cookies
    assert client.get("/me").status_code == 401


def test_full_login_opens_the_api(client, sent):
    r = login(client, sent)
    assert r.status_code == 204
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    me = client.get("/me").json()
    assert me["email"] == EMAIL and me["username"] == USER
    assert upload(client, "/investigate").status_code == 503      # past the login check (no model here)


def test_email_is_matched_without_case_or_spaces(client, sent):
    assert login(client, sent, "  Tester@Example.COM ").status_code == 204


def test_pages_are_open_but_hold_no_data(client):
    for path in ["/", "/login", "/signup", "/app", "/health", "/privacy", "/terms"]:
        assert client.get(path).status_code == 200


def test_no_active_account_means_closed_not_open(monkeypatch, sent):
    monkeypatch.setattr(auth_module, "auth", Auth(Store(":memory:")))
    c = TestClient(main.app)
    assert upload(c, "/investigate").status_code == 503
    assert c.post("/login", json={"login": "x@example.com", "password": "y" * 10}).status_code == 503


@pytest.mark.parametrize("email,password", [(EMAIL, "wrong password"), (USER, "wrong password"), ("nobody@example.com", PASSWORD), ("nobody", PASSWORD), ("", "")])
def test_wrong_password_is_refused_and_sends_nothing(client, sent, email, password):
    assert client.post("/login", json={"login": email, "password": password}).status_code == 401
    assert sent == []


def test_wrong_code_is_refused(client, sent):
    t = client.post("/login", json={"login": EMAIL, "password": PASSWORD}).json()["ticket"]
    assert client.post("/login/code", json={"ticket": t, "code": wrong(last_code(sent))}).status_code == 400
    assert client.get("/me").status_code == 401


def test_too_many_wrong_codes_end_the_ticket(auth):
    ticket, code = auth.start_ticket(1, "login")
    for _ in range(CODE_TRIES - 1):
        assert auth.check_ticket_code(ticket, "login", wrong(code)) == "wrong"
    assert auth.check_ticket_code(ticket, "login", wrong(code)) == "expired"
    assert auth.check_ticket_code(ticket, "login", code) == "expired"     # even the right code is too late


def test_code_expires_and_purpose_must_match(auth):
    ticket, code = auth.start_ticket(1, "login", now=1000.0)
    assert auth.check_ticket_code(ticket, "verify", code, now=1001.0) == "expired"
    assert auth.check_ticket_code(ticket, "login", code, now=1000.0 + auth_module.CODE_SECONDS + 1) == "expired"


def test_a_code_works_only_once(client, sent):
    t = client.post("/login", json={"login": EMAIL, "password": PASSWORD}).json()["ticket"]
    code = last_code(sent)
    assert client.post("/login/code", json={"ticket": t, "code": code}).status_code == 204
    client.post("/logout")
    assert client.post("/login/code", json={"ticket": t, "code": code}).status_code == 401


def test_new_login_ends_the_older_ticket(client, sent):
    t1 = client.post("/login", json={"login": EMAIL, "password": PASSWORD}).json()["ticket"]
    c1 = last_code(sent)
    client.post("/login", json={"login": EMAIL, "password": PASSWORD})
    assert client.post("/login/code", json={"ticket": t1, "code": c1}).status_code == 401


def test_made_up_ticket_and_cookie_are_refused(client):
    assert client.post("/login/code", json={"ticket": "made-up", "code": "123456"}).status_code == 401
    client.cookies.set(COOKIE, "not-a-real-token")
    assert client.get("/me").status_code == 401


def test_resend_waits_then_replaces_the_code(client, sent, auth):
    t = client.post("/login", json={"login": EMAIL, "password": PASSWORD}).json()["ticket"]
    first = last_code(sent)
    r = client.post("/code/resend", json={"ticket": t, "purpose": "login"})
    assert r.status_code == 429 and len(sent) == 1
    auth._tickets[t]["sent"] -= auth_module.RESEND_SECONDS + 1          # pretend the wait has passed
    assert client.post("/code/resend", json={"ticket": t, "purpose": "login"}).status_code == 200
    assert len(sent) == 2
    if last_code(sent) != first:
        assert client.post("/login/code", json={"ticket": t, "code": first}).status_code == 400
    assert client.post("/login/code", json={"ticket": t, "code": last_code(sent)}).status_code == 204


def test_resend_needs_a_live_ticket(client):
    assert client.post("/code/resend", json={"ticket": "made-up", "purpose": "login"}).status_code == 401
    assert client.post("/code/resend", json={"ticket": "x", "purpose": "change"}).status_code == 422


def test_mail_failure_is_a_clear_503(client, monkeypatch):
    def fail(*a, **k):
        raise mailer.MailError("The e-mail could not be sent. Try again in a minute.")
    monkeypatch.setattr(mailer, "send_code", fail)
    r = client.post("/login", json={"login": EMAIL, "password": PASSWORD})
    assert r.status_code == 503 and "could not be sent" in r.json()["detail"]


def test_logout_ends_the_session(client, sent):
    login(client, sent)
    token = client.cookies.get(COOKIE)
    assert client.post("/logout").status_code == 204
    client.cookies.set(COOKIE, token)
    assert client.get("/me").status_code == 401


def test_disabled_account_is_logged_out_at_once(client, auth, sent):
    auth.store.add_user("someone", make_record(PASSWORD), email="someone@example.com", status="active")   # the server stays set up
    login(client, sent)
    auth.store.update_user(auth.store.user_by_name(USER)["id"], status="disabled")
    assert client.get("/me").status_code == 401
    assert client.post("/login", json={"login": EMAIL, "password": PASSWORD}).status_code == 403


def test_session_expires(auth):
    token = auth.start_session(1, now=1000.0)
    assert auth.user_for(token, now=1000.0 + auth_module.SESSION_SECONDS + 1) is None


# ---------- sign-up ----------

def test_signup_works_after_the_email_is_confirmed(client, sent):
    r = client.post("/signup", json={"username": "newbie", "email": "Newbie@Example.com", "password": "Long-Pass-2026!", "accept_terms": True})
    assert r.status_code == 201
    body = r.json()
    assert body["ticket"] and body["sent_to"] == masked("newbie@example.com")
    assert sent[-1][0] == "newbie@example.com" and sent[-1][2] == "verify"
    # E-mail not confirmed yet: no login.
    assert client.post("/login", json={"login": "newbie@example.com", "password": "Long-Pass-2026!"}).status_code == 403
    assert client.post("/signup/verify", json={"ticket": body["ticket"], "code": wrong(last_code(sent))}).status_code == 400
    done = client.post("/signup/verify", json={"ticket": body["ticket"], "code": last_code(sent, "verify")})
    assert done.status_code == 200 and done.json()["status"] == "active"
    assert login(client, sent, "newbie", "Long-Pass-2026!").status_code == 204


def test_signup_again_before_confirming_starts_over(client, sent, auth):
    first = client.post("/signup", json={"username": "newbie", "email": "newbie@example.com", "password": "Long-Pass-2026!", "accept_terms": True}).json()
    old_code = last_code(sent)
    client.post("/signup", json={"username": "newbie2", "email": "newbie@example.com", "password": "Second-Strong-88", "accept_terms": True})
    assert len(auth.store.users()) == 2                        # no duplicate account
    assert client.post("/signup/verify", json={"ticket": first["ticket"], "code": old_code}).status_code == 401
    assert auth.check_password("newbie2", "Second-Strong-88") is not None      # the new name replaced the old one
    assert auth.store.user_by_name("newbie") is None


def test_signup_name_is_taken_by_another_account(client, sent):
    body = {"username": "Tester", "email": "new@example.com", "password": "Long-Pass-2026!", "accept_terms": True}
    r = client.post("/signup", json=body)
    assert r.status_code == 409 and "user name" in r.json()["detail"] and sent == []


def test_unconfirmed_signups_free_their_name_after_a_day(client, sent, auth):
    client.post("/signup", json={"username": "squat", "email": "a@example.com", "password": "Long-Pass-2026!", "accept_terms": True})
    uid = auth.store.user_by_name("squat")["id"]
    auth.store._exec("UPDATE users SET created_at = created_at - ? WHERE id = ?", (accounts.UNCONFIRMED_SECONDS + 1, uid))
    r = client.post("/signup", json={"username": "squat", "email": "b@example.com", "password": "Long-Pass-2026!", "accept_terms": True})
    assert r.status_code == 201 and auth.store.user_by_name("squat")["email"] == "b@example.com"


def test_old_database_gets_an_email_column(tmp_path):
    import sqlite3
    path = tmp_path / "old.db"
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE COLLATE NOCASE, "
               "password TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending', totp_secret TEXT NOT NULL, "
               "totp_confirmed INTEGER NOT NULL DEFAULT 0, totp_last_step INTEGER NOT NULL DEFAULT 0, "
               "created_at REAL NOT NULL, last_login REAL)")
    db.execute("INSERT INTO users (username, password, totp_secret, created_at) VALUES ('Old@Mail.com', '{}', '', 1), "
               "('admin', '{}', '', 1)")
    db.commit()
    db.close()
    store = Store(path)
    assert store.user_by_name("admin")["email"] is None
    assert store.user_by_email("old@mail.com")["username"] == "Old@Mail.com"


def test_account_without_email_cannot_get_a_code(client, auth, sent):
    auth.store.add_user("legacy", make_record(PASSWORD), status="active")
    r = client.post("/login", json={"login": "legacy", "password": PASSWORD})
    assert r.status_code == 403 and sent == []


def test_signup_can_require_approval(client, auth, monkeypatch, sent):
    monkeypatch.setattr(accounts, "SIGNUP_NEEDS_APPROVAL", True)
    body = client.post("/signup", json={"username": "newbie", "email": "newbie@example.com", "password": "Long-Pass-2026!", "accept_terms": True}).json()
    done = client.post("/signup/verify", json={"ticket": body["ticket"], "code": last_code(sent)})
    assert done.json()["status"] == "pending"
    assert client.post("/login", json={"login": "newbie@example.com", "password": "Long-Pass-2026!"}).status_code == 403
    auth.store.update_user(auth.store.user_by_name("newbie")["id"], status="active")   # = "approve"
    assert client.post("/login", json={"login": "newbie@example.com", "password": "Long-Pass-2026!"}).status_code == 200


@pytest.mark.parametrize("name,email,password,status", [
    ("okname", "not-an-email", "Long-Pass-2026!", 400), ("okname", "a@b", "Long-Pass-2026!", 400),
    ("okname", "ok@example.com", "short", 400), ("ab", "ok@example.com", "Long-Pass-2026!", 400),
    ("bad name!", "ok@example.com", "Long-Pass-2026!", 400), ("a@b.com", "ok@example.com", "Long-Pass-2026!", 400),
    ("TESTER", "ok@example.com", "Long-Pass-2026!", 409)])
def test_signup_checks_name_email_and_password(client, sent, name, email, password, status):
    body = {"username": name, "email": email, "password": password, "accept_terms": True}
    assert client.post("/signup", json=body).status_code == status
    assert sent == []


def test_signup_is_limited_per_address(client):
    codes = [client.post("/signup", json={"username": f"user{i}", "email": f"user{i}@example.com", "password": "Long-Pass-2026!", "accept_terms": True}).status_code
             for i in range(MAX_FAILURES + 1)]
    assert codes[:MAX_FAILURES] == [201] * MAX_FAILURES and codes[-1] == 429


def test_password_is_stored_only_as_a_salted_hash(auth):
    row = auth.store.user_by_name(USER)
    assert PASSWORD not in json.dumps(row["password"])
    assert make_record(PASSWORD)["hash"] != make_record(PASSWORD)["hash"]


# ---------- failed-attempt limit ----------

def test_too_many_failures_lock_out_even_the_right_password(client):
    for _ in range(MAX_FAILURES):
        assert client.post("/login", json={"login": EMAIL, "password": "guess"}).status_code == 401
    r = client.post("/login", json={"login": EMAIL, "password": PASSWORD})
    assert r.status_code == 429 and int(r.headers["retry-after"]) > 0


def test_failure_limit_clears_after_the_window(auth):
    for i in range(MAX_FAILURES):
        auth.record_failure("10.0.0.9", now=100.0 + i)
    assert auth.retry_after("10.0.0.9", now=105.0) > 0
    assert auth.retry_after("10.0.0.10", now=105.0) == 0
    assert auth.retry_after("10.0.0.9", now=100.0 + FAILURE_WINDOW + MAX_FAILURES) == 0


# ---------- password change ----------

def test_password_change_needs_password_and_code_and_logs_out(client, sent):
    login(client, sent)
    new = {"current_password": PASSWORD, "new_password": "Another-Strong-77"}
    assert client.post("/api/account/password", json={**new, "code": "123456"}).status_code == 400   # no code sent yet
    assert client.post("/api/account/code").status_code == 200
    code = last_code(sent, "change")
    assert sent[-1][0] == EMAIL
    assert client.post("/api/account/password", json={**new, "current_password": "nope", "code": code}).status_code == 400
    assert client.post("/api/account/password", json={**new, "code": wrong(code)}).status_code == 400
    assert client.post("/api/account/password", json={**new, "code": code}).status_code == 204
    assert client.get("/me").status_code == 401
    assert client.post("/login", json={"login": EMAIL, "password": "Another-Strong-77"}).status_code == 200


# ---------- saved investigations are private ----------

def test_users_never_see_each_others_results(auth):
    other = auth.store.add_user("other", make_record(PASSWORD), email="other@example.com", status="active")
    mine = auth.store.user_by_name(USER)["id"]
    inv = auth.store.save_investigation(other, "x.log", {"parsed": 1}, {"filename": "x.log", "sessions": []})
    assert auth.store.investigation(mine, inv) is None
    assert auth.store.investigations(mine) == []
    assert auth.store.delete_investigation(mine, inv) == 0
    assert auth.store.investigation(other, inv)["filename"] == "x.log"


# ---------- browser-side protections ----------

def test_security_headers(client):
    h = client.get("/").headers
    assert "script-src 'self'" in h["content-security-policy"] and "frame-ancestors 'none'" in h["content-security-policy"]
    assert h["x-content-type-options"] == "nosniff" and h["x-frame-options"] == "DENY"


def test_results_are_never_cached(client, sent):
    login(client, sent)
    assert client.get("/api/stats").headers["cache-control"] == "no-store"


def test_cross_site_posts_are_refused(client, sent):
    login(client, sent)
    r = client.post("/logout", headers={"origin": "http://evil.example"})
    assert r.status_code == 403
    assert client.get("/me").status_code == 200       # still logged in: the request was dropped


# ---------- hosted demo settings ----------

def test_bootstrap_from_env_creates_active_admin_once():
    from backend.app.auth import bootstrap_from_env
    store = Store(":memory:")
    env = {"AAI_ADMIN_EMAIL": "Admin@Example.com", "AAI_ADMIN_PASSWORD": "Demo-Strong-Pass-42!"}
    bootstrap_from_env(store, env)
    bootstrap_from_env(store, env)
    users = store.users()
    assert [(u["username"], u["email"]) for u in users] == [("admin", "admin@example.com")]
    assert users[0]["status"] == "active" and users[0]["totp_confirmed"]


def test_bootstrap_skips_weak_or_partial_settings():
    from backend.app.auth import bootstrap_from_env
    store = Store(":memory:")
    bootstrap_from_env(store, {"AAI_ADMIN_EMAIL": "admin@example.com", "AAI_ADMIN_PASSWORD": "short"})
    bootstrap_from_env(store, {"AAI_ADMIN_EMAIL": "not-an-email", "AAI_ADMIN_PASSWORD": "Demo-Strong-Pass-42!"})
    bootstrap_from_env(store, {"AAI_ADMIN_EMAIL": "admin@example.com"})
    assert store.users() == []


def test_client_address_uses_last_forwarded_entry_behind_proxy(monkeypatch):
    from types import SimpleNamespace
    req = SimpleNamespace(headers={"x-forwarded-for": "6.6.6.6, 203.0.113.9"}, client=SimpleNamespace(host="10.0.0.1"))
    monkeypatch.setattr(auth_module, "BEHIND_PROXY", False)
    assert auth_module.client_address(req) == "10.0.0.1"
    monkeypatch.setattr(auth_module, "BEHIND_PROXY", True)
    assert auth_module.client_address(req) == "203.0.113.9"


# ---------- mailer ----------

def test_console_mode_only_on_a_local_machine(capsys):
    mailer.send_code("a@example.com", "123456", "login", env={})
    assert "123456" in capsys.readouterr().err
    with pytest.raises(mailer.MailError):
        mailer.send_code("a@example.com", "123456", "login", env={"AAI_BEHIND_PROXY": "1"})


def test_mail_message_names_the_code_and_purpose():
    msg = mailer.build_message("a@example.com", "123456", "verify", "sender@example.com")
    assert "123456" in msg["Subject"] and msg["To"] == "a@example.com"
    text = msg.get_body(preferencelist=("plain",)).get_content()
    assert "123456" in text and "10 minutes" in text


def test_mail_has_branded_html_with_inline_logo():
    msg = mailer.build_message("a@example.com", "123456", "login", "sender@example.com")
    page = msg.get_body(preferencelist=("html",)).get_content()
    assert "TALON" in page and "10 minutes" in page
    assert all(f">{d}</div>" in page for d in "123456")
    logo = [p for p in msg.walk() if p.get_content_type() == "image/png"]
    assert len(logo) == 1 and f"cid:{logo[0]['Content-ID'].strip('<>')}" in page
    assert "http://" not in page and "https://" not in page   # nothing loaded from the internet


@pytest.mark.parametrize("pw,ok", [
    ("Long-Pass-2026!", True), ("short-A1!", False), ("alllowercase-12!", False), ("ALLUPPERCASE-12!", False),
    ("No-Digits-Here!", False), ("NoSymbols12345", False), ("Password123456!", False), ("Tester-Strong-12!", False),
    ("Aaaaaaaaaa1!", False)])
def test_password_rules(pw, ok):
    from backend.app.auth import password_problem
    assert (password_problem(pw, "tester", "tester@example.com") is None) is ok


def test_signup_refuses_a_weak_password_with_the_reason(client, sent):
    r = client.post("/signup", json={"username": "newbie", "email": "n@example.com", "password": "alllowercase-12!", "accept_terms": True})
    assert r.status_code == 400 and "upper-case" in r.json()["detail"] and sent == []


def test_settings_file_fills_missing_values_only(tmp_path):
    f = tmp_path / "mail.env"
    f.write_text('﻿# comment\nAAI_SMTP_HOST=smtp.gmail.com\nAAI_SMTP_PORT = "587"\n'
                 "AAI_SMTP_USER=from-file@example.com\nOTHER=x\nbroken line\n", encoding="utf-8")
    env = {"AAI_SMTP_USER": "from-terminal@example.com"}
    loaded = mailer.load_settings(f, env)
    assert env == {"AAI_SMTP_USER": "from-terminal@example.com", "AAI_SMTP_HOST": "smtp.gmail.com", "AAI_SMTP_PORT": "587"}
    assert sorted(loaded) == ["AAI_SMTP_HOST", "AAI_SMTP_PORT"]
    assert mailer.load_settings(tmp_path / "missing.env", {}) == []


def test_mail_tries_the_other_port_and_names_the_step(monkeypatch, capsys):
    tried = []

    def fake(host, port, user, password, msg):
        tried.append(port)
        if port == 587:
            raise mailer._StepError("connect", OSError("closed"))

    monkeypatch.setattr(mailer, "_deliver", fake)
    env = {"AAI_SMTP_HOST": "smtp.gmail.com", "AAI_SMTP_PORT": "587", "AAI_SMTP_USER": "a@x.com", "AAI_SMTP_PASSWORD": "abcd efgh"}
    mailer.send_code("b@example.com", "123456", "login", env=env)
    assert tried == [587, 465]
    err = capsys.readouterr().err
    assert "step 'connect'" in err and "AAI_SMTP_PORT=465" in err


def test_mail_wrong_password_is_not_retried(monkeypatch):
    tried = []

    def fake(host, port, user, password, msg):
        tried.append(port)
        raise mailer._StepError("login", OSError("bad credentials"))

    monkeypatch.setattr(mailer, "_deliver", fake)
    env = {"AAI_SMTP_HOST": "smtp.gmail.com", "AAI_SMTP_USER": "a@x.com", "AAI_SMTP_PASSWORD": "x"}
    with pytest.raises(mailer.MailError):
        mailer.send_code("b@example.com", "123456", "login", env=env)
    assert tried == [587]


def test_mail_empty_password_is_reported():
    with pytest.raises(mailer.MailError):
        mailer.send_code("b@example.com", "1", "login", env={"AAI_SMTP_HOST": "h", "AAI_SMTP_USER": "a@x.com"})


def test_save_password_replaces_the_line(tmp_path, monkeypatch):
    import getpass
    f = tmp_path / "mail.env"
    f.write_text("AAI_SMTP_HOST=smtp.gmail.com\r\nAAI_SMTP_PASSWORD=\r\n", encoding="utf-8")
    monkeypatch.setattr(getpass, "getpass", lambda prompt="": "abcd efgh ijkl mnop")
    mailer.save_password(f)
    env = {}
    mailer.load_settings(f, env)
    assert env == {"AAI_SMTP_HOST": "smtp.gmail.com", "AAI_SMTP_PASSWORD": "abcdefghijklmnop"}


# ---------- hardening (security review 2026-11-21) ----------

def test_signup_with_a_taken_email_looks_like_a_new_signup(client, sent, auth):
    """Nobody can learn which addresses have accounts: same answer, and the owner gets a notice without a code."""
    r = client.post("/signup", json={"username": "okname", "email": "TESTER@example.com", "password": "Long-Pass-2026!", "accept_terms": True})
    fresh = client.post("/signup", json={"username": "other", "email": "fresh@example.com", "password": "Long-Pass-2026!", "accept_terms": True})
    assert r.status_code == fresh.status_code == 201 and set(r.json()) == set(fresh.json())
    assert sent[0] == (EMAIL, None, "exists") and sent[1][2] == "verify"
    assert auth.store.user_by_name("okname") is None
    # The decoy ticket behaves like a real one and never confirms anything.
    assert client.post("/signup/verify", json={"ticket": r.json()["ticket"], "code": "123456"}).status_code == 400
    assert client.post("/code/resend", json={"ticket": r.json()["ticket"], "purpose": "verify"}).status_code == 429


def test_signup_with_own_name_and_taken_email_says_name_taken(client, sent):
    """The name check does not reveal which address owns a name."""
    a = client.post("/signup", json={"username": USER, "email": EMAIL, "password": "Long-Pass-2026!", "accept_terms": True})
    b = client.post("/signup", json={"username": USER, "email": "x@example.com", "password": "Long-Pass-2026!", "accept_terms": True})
    assert a.status_code == b.status_code == 409 and sent == []


def test_account_is_limited_across_addresses(client, auth, monkeypatch):
    """Slow guessing from many addresses stops after ACCOUNT_MAX_FAILURES on one account."""
    ips = iter(f"10.1.0.{i}" for i in range(100))
    monkeypatch.setattr(accounts, "client_address", lambda request: next(ips))
    codes = [client.post("/login", json={"login": EMAIL, "password": f"wrong-{i}"}).status_code
             for i in range(auth_module.ACCOUNT_MAX_FAILURES)]
    assert codes == [401] * auth_module.ACCOUNT_MAX_FAILURES
    # Even the right password now waits, whichever name is typed; an unknown name is limited the same way.
    assert client.post("/login", json={"login": USER, "password": PASSWORD}).status_code == 429
    for i in range(auth_module.ACCOUNT_MAX_FAILURES):
        client.post("/login", json={"login": "nobody@example.com", "password": f"wrong-{i}"})
    assert client.post("/login", json={"login": "nobody@example.com", "password": "x"}).status_code == 429


def test_one_address_gets_at_most_mail_max_emails(client, sent, auth):
    auth.store.add_user("x", make_record(PASSWORD), email="x@example.com", status="active")
    for i in range(auth_module.MAIL_MAX):
        auth.clear_failures("testclient")
        assert client.post("/login", json={"login": EMAIL, "password": PASSWORD}).status_code == 200
    auth.clear_failures("testclient")
    r = client.post("/login", json={"login": EMAIL, "password": PASSWORD})
    assert r.status_code == 429 and "e-mails" in r.json()["detail"] and len(sent) == auth_module.MAIL_MAX


def test_password_change_sends_a_notice(client, auth, sent):
    login(client, sent)
    client.post("/api/account/code")
    r = client.post("/api/account/password", json={"current_password": PASSWORD, "new_password": "Brand-New-Pass-77",
                                                  "code": last_code(sent, "change")})
    assert r.status_code == 204 and sent[-1] == (EMAIL, None, "changed")


def test_session_ends_after_idle_time(auth):
    token = auth.start_session(1, now=1000.0)
    auth.store.add_user  # noqa: B018 (the user row does not matter for the expiry check)
    assert auth.user_for(token, now=1000.0 + auth_module.SESSION_IDLE_SECONDS + 1) is None


def test_cross_site_post_is_refused_even_without_origin(client):
    r = client.post("/login", json={"login": EMAIL, "password": PASSWORD}, headers={"Sec-Fetch-Site": "cross-site"})
    assert r.status_code == 403
    r = client.post("/login", json={"login": EMAIL, "password": PASSWORD}, headers={"Origin": "null"})
    assert r.status_code == 403


def test_api_description_pages_are_off(client):
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(path).status_code == 404


def test_hsts_only_over_https(client):
    assert "strict-transport-security" not in client.get("/health").headers
    assert "max-age" in TestClient(main.app, base_url="https://testserver").get("/health").headers["strict-transport-security"]


def test_uploaded_filename_is_cleaned():
    assert main._filename("C:\\Users\\me\\access.log") == "access.log"
    assert main._filename("../../etc/passwd") == "passwd"
    assert main._filename("a\x00b\nc.log") == "abc.log"
    assert len(main._filename("x" * 5000)) == main.MAX_FILENAME
    assert main._filename("") == main._filename(None) == "log"


def test_one_analysis_per_account_and_a_global_cap():
    # A log that cannot start yet waits for its turn; only after the wait does the server say it is busy.
    import asyncio
    from fastapi import HTTPException
    jobs = main._Jobs()
    assert jobs.try_start(1)
    assert not jobs.try_start(1)                    # one per account
    assert jobs.try_start(2)
    assert not jobs.try_start(3)                    # global cap (MAX_JOBS = 2)
    with pytest.raises(HTTPException) as e:
        asyncio.run(jobs.start_when_free(3, wait=0.3))
    assert e.value.status_code == 503

    async def free_later():
        await asyncio.sleep(0.3)
        jobs.end(1)

    async def both():
        await asyncio.gather(jobs.start_when_free(3, wait=5), free_later())
    asyncio.run(both())                             # waited, then started once a place was free
    assert not jobs.try_start(3)


def test_saved_investigations_are_capped(client, auth, sent, monkeypatch):
    login(client, sent)
    auth.store.update_user(auth.store.user_by_name(USER)["id"], plan="pro")  # Free saves nothing
    monkeypatch.setattr(main, "MAX_SAVED", 0)
    assert upload(client, "/investigate").status_code == 409


def test_notice_email_has_no_code():
    msg = mailer.build_message("a@example.com", None, "exists", "talon@example.com")
    assert "None" not in msg["Subject"] and "already have" in msg.get_body(preferencelist=("html",)).get_content()
    assert not __import__("re").search(r">\d</div>", msg.get_body(preferencelist=("html",)).get_content())


# ---------- terms at sign-up, account deletion ----------

def test_signup_needs_the_terms_ticked(client, sent):
    body = {"username": "newbie", "email": "newbie@example.com", "password": "Long-Pass-2026!"}
    r = client.post("/signup", json=body)
    assert r.status_code == 400 and "Terms" in r.json()["detail"] and sent == []


def test_legal_pages_are_public(client):
    for path, word in (("/privacy", "Privacy Policy"), ("/terms", "Terms of Use")):
        r = client.get(path)
        assert r.status_code == 200 and word in r.text


def test_user_can_delete_own_account(client, auth, sent):
    auth.store.add_user("someone", make_record(PASSWORD), email="someone@example.com", status="active")   # the server stays set up
    login(client, sent)
    uid = auth.store.user_by_name(USER)["id"]
    auth.store.save_investigation(uid, "a.log", {"requests": 1}, {"filename": "a.log"})
    assert client.request("DELETE", "/api/account", json={"password": "wrong password"}).status_code == 400
    assert auth.store.user_by_name(USER) is not None
    assert client.request("DELETE", "/api/account", json={"password": PASSWORD}).status_code == 204
    assert auth.store.user_by_name(USER) is None
    assert list(auth.store.investigations(uid)) == []
    assert client.get("/me").status_code == 401


def test_delete_account_needs_login(client):
    assert client.request("DELETE", "/api/account", json={"password": PASSWORD}).status_code == 401


# ---------- invite-only sign-up (closed beta) ----------

SIGNUP = {"username": "newbie", "email": "newbie@example.com", "password": "Long-Pass-2026!", "accept_terms": True}


def test_signup_info_says_whether_an_invite_is_needed(client, monkeypatch):
    assert client.get("/api/signup-info").json() == {"invite_only": False}
    monkeypatch.setenv("AAI_INVITE_ONLY", "1")
    assert client.get("/api/signup-info").json() == {"invite_only": True}


def test_invite_only_signup_refuses_without_a_valid_code(client, auth, sent, monkeypatch):
    monkeypatch.setenv("AAI_INVITE_ONLY", "1")
    auth.store.add_invite("TALON-AAAA-BBBB", "for Dana", 1)
    n = len(sent)
    for code in ("", "WRONG", "TALON-AAAA-BBBC"):
        r = client.post("/signup", json={**SIGNUP, "invite": code})
        assert r.status_code == 400 and "invit" in r.json()["detail"].lower()
    assert len(sent) == n   # no e-mail was sent


def test_invite_is_used_up_when_the_email_is_confirmed(client, auth, sent, monkeypatch):
    monkeypatch.setenv("AAI_INVITE_ONLY", "1")
    auth.store.add_invite("TALON-AAAA-BBBB", "", 1)
    r = client.post("/signup", json={**SIGNUP, "invite": "talon-aaaa-bbbb"})   # case does not matter
    assert r.status_code == 201
    done = client.post("/signup/verify", json={"ticket": r.json()["ticket"], "code": last_code(sent, "verify")})
    assert done.status_code == 200 and done.json()["status"] == "active"
    assert auth.store.invites()[0]["uses"] == 1
    again = client.post("/signup", json={**SIGNUP, "username": "second", "email": "second@example.com", "invite": "TALON-AAAA-BBBB"})
    assert again.status_code == 400   # used up


def test_invite_with_several_uses_and_switch_off(auth):
    auth.store.add_invite("TALON-CCCC-DDDD", "class", 2)
    assert auth.store.use_invite("TALON-CCCC-DDDD") and auth.store.use_invite("TALON-CCCC-DDDD")
    assert not auth.store.use_invite("TALON-CCCC-DDDD") and not auth.store.invite_usable("TALON-CCCC-DDDD")
    auth.store.add_invite("TALON-EEEE-FFFF")
    auth.store.disable_invite("TALON-EEEE-FFFF")
    assert not auth.store.invite_usable("TALON-EEEE-FFFF")


def test_signup_without_invite_mode_ignores_codes(client, sent):
    assert client.post("/signup", json=SIGNUP).status_code == 201


# ---------- feedback ----------

def _inv(auth):
    uid = auth.store.user_by_name(USER)["id"]
    return uid, auth.store.save_investigation(uid, "a.log", {"requests": 1}, {"filename": "a.log", "sessions": [{"ip": "9.9.9.9"}]})


def test_feedback_needs_login(client):
    assert client.post("/api/feedback", json={"verdict": "comment", "note": "hi"}).status_code == 401


def test_verdict_is_saved_and_replaced(client, auth, sent):
    login(client, sent)
    _, inv = _inv(auth)
    body = {"verdict": "false_alarm", "investigation_id": inv, "visitor": "9.9.9.9", "consent": True}
    assert client.post("/api/feedback", json=body).status_code == 201
    assert client.post("/api/feedback", json={**body, "verdict": "attack", "note": "sqlmap"}).status_code == 201
    mine = client.get(f"/api/investigations/{inv}/feedback").json()["verdicts"]
    assert mine == [{"visitor": "9.9.9.9", "verdict": "attack", "note": "sqlmap"}]   # the second replaced the first


def test_verdict_checks_input_and_ownership(client, auth, sent):
    login(client, sent)
    _, inv = _inv(auth)
    other = auth.store.add_user("other", make_record(PASSWORD), email="o@example.com", status="active")
    foreign = auth.store.save_investigation(other, "b.log", {}, {"filename": "b.log"})
    assert client.post("/api/feedback", json={"verdict": "attack"}).status_code == 400                       # no investigation or visitor
    assert client.post("/api/feedback", json={"verdict": "maybe", "investigation_id": inv, "visitor": "x"}).status_code == 422
    assert client.post("/api/feedback", json={"verdict": "attack", "investigation_id": foreign, "visitor": "x"}).status_code == 404
    assert client.post("/api/feedback", json={"verdict": "comment"}).status_code == 400                       # empty comment
    assert client.post("/api/feedback", json={"verdict": "comment", "rating": 9}).status_code == 422
    assert client.get(f"/api/investigations/{foreign}/feedback").json() == {"verdicts": []}                 # not another user's


def test_comment_is_saved_and_only_consented_rows_are_exported(client, auth, sent):
    login(client, sent)
    uid, inv = _inv(auth)
    client.post("/api/feedback", json={"verdict": "comment", "note": "nice", "rating": 5, "consent": False})
    client.post("/api/feedback", json={"verdict": "attack", "investigation_id": inv, "visitor": "9.9.9.9", "consent": True})
    rows = auth.store.feedback_export()
    assert [r["verdict"] for r in rows] == ["attack"]


def test_feedback_goes_with_the_investigation_and_the_account(client, auth, sent):
    login(client, sent)
    uid, inv = _inv(auth)
    client.post("/api/feedback", json={"verdict": "attack", "investigation_id": inv, "visitor": "9.9.9.9", "consent": True})
    assert auth.store.delete_investigation(uid, inv) == 1
    assert auth.store.feedback_export() == []


# ---------- change user name and e-mail ----------

def test_change_username(client, auth, sent):
    auth.store.add_user("taken", make_record(PASSWORD), email="taken@example.com", status="active")
    login(client, sent)
    assert client.post("/api/account/username", json={"username": "newname", "password": "wrong"}).status_code == 400
    assert client.post("/api/account/username", json={"username": "TAKEN", "password": PASSWORD}).status_code == 409
    assert client.post("/api/account/username", json={"username": "a", "password": PASSWORD}).status_code == 400
    r = client.post("/api/account/username", json={"username": "newname", "password": PASSWORD})
    assert r.status_code == 200 and r.json()["username"] == "newname"
    assert client.get("/me").json()["username"] == "newname"


def test_change_email_needs_a_code_from_the_new_address(client, auth, sent):
    auth.store.add_user("other", make_record(PASSWORD), email="other@example.com", status="active")
    login(client, sent)
    assert client.post("/api/account/email/code", json={"email": "new@example.com", "password": "wrong"}).status_code == 400
    # An address that has an account gets the same answer as a free one; its owner is told and no code exists.
    assert client.post("/api/account/email/code", json={"email": "other@example.com", "password": PASSWORD}).status_code == 200
    assert sent[-1] == ("other@example.com", None, "exists")
    assert client.post("/api/account/email/code", json={"email": EMAIL, "password": PASSWORD}).status_code == 400
    r = client.post("/api/account/email/code", json={"email": "New@Example.com", "password": PASSWORD})
    assert r.status_code == 200 and sent[-1][0] == "new@example.com" and sent[-1][2] == "email"
    code = sent[-1][1]
    assert client.post("/api/account/email", json={"code": wrong(code)}).status_code == 400
    assert auth.store.user_by_name(USER)["email"] == EMAIL       # nothing changed yet
    assert client.post("/api/account/email", json={"code": code}).status_code == 200
    assert auth.store.user_by_name(USER)["email"] == "new@example.com"
    assert (EMAIL, None, "email_changed") in sent              # the old address is told
    assert client.post("/api/account/email", json={"code": code}).status_code == 400   # used once


def test_change_email_without_asking_for_a_code(client, sent):
    login(client, sent)
    assert client.post("/api/account/email", json={"code": "123456"}).status_code == 400


def test_sign_out_everywhere(client, auth, sent):
    login(client, sent)
    token = client.cookies.get(COOKIE)
    assert client.post("/api/account/logout-all").status_code == 204
    client.cookies.set(COOKIE, token)
    assert client.get("/me").status_code == 401


def test_export_my_data(client, auth, sent):
    login(client, sent)
    uid = auth.store.user_by_name(USER)["id"]
    inv = auth.store.save_investigation(uid, "a.log", {"requests": 1}, {"filename": "a.log", "sessions": [{"ip": "9.9.9.9"}]})
    client.post("/api/feedback", json={"verdict": "attack", "investigation_id": inv, "visitor": "9.9.9.9"})
    r = client.get("/api/account/export")
    assert r.status_code == 200 and "attachment" in r.headers["content-disposition"]
    data = r.json()
    assert data["account"]["username"] == USER and "password" not in data["account"]
    assert [i["filename"] for i in data["investigations"]] == ["a.log"] and data["feedback"][0]["verdict"] == "attack"


def test_auto_delete_setting(client, auth, sent):
    login(client, sent)
    store = auth.store
    uid = store.user_by_name(USER)["id"]
    assert client.get("/api/account/settings").json()["retention_days"] == 0
    old = store.save_investigation(uid, "old.log", {"requests": 1}, {"filename": "old.log"})
    new = store.save_investigation(uid, "new.log", {"requests": 1}, {"filename": "new.log"})
    store._exec("UPDATE investigations SET created_at = created_at - 40 * 86400 WHERE id = ?", (old,))
    # Never (default): both stay.
    assert len(client.get("/api/investigations").json()["investigations"]) == 2
    assert client.post("/api/account/settings", json={"retention_days": 7}).status_code == 400
    r = client.post("/api/account/settings", json={"retention_days": 30})
    assert r.status_code == 200 and r.json() == {"retention_days": 30, "removed": 1}
    names = [i["filename"] for i in client.get("/api/investigations").json()["investigations"]]
    assert names == ["new.log"] and client.get(f"/api/investigations/{old}").status_code == 404
    assert client.get("/api/account/settings").json()["retention_days"] == 30
    # Read paths purge too: age the remaining one past the limit.
    store._exec("UPDATE investigations SET created_at = created_at - 31 * 86400 WHERE id = ?", (new,))
    client.get("/api/stats")
    assert client.get("/api/investigations").json()["investigations"] == []


def test_settings_need_login(client):
    assert client.get("/api/account/settings").status_code == 401
    assert client.post("/api/account/settings", json={"retention_days": 30}).status_code == 401


def test_the_tour_opens_once_for_a_new_account(client, auth, sent):
    login(client, sent)
    assert client.get("/me").json()["tour"] is True
    assert client.post("/api/account/tour-done").status_code == 204
    assert client.get("/me").json()["tour"] is False
    client.cookies.clear()
    assert client.post("/api/account/tour-done").status_code == 401


# ---------- forgot password ----------

NEW = "Brand-new 42 falcons"


def forgot(client, sent, who=EMAIL):
    """The first two steps with the right code; returns the answer that carries the last ticket."""
    ticket = client.post("/login/forgot", json={"login": who}).json()["ticket"]
    return client.post("/login/forgot/code", json={"ticket": ticket, "code": last_code(sent, "reset")})


@pytest.mark.parametrize("who", [EMAIL, USER, " Tester@Example.com "])
def test_forgotten_password_is_replaced(client, auth, sent, who):
    old = TestClient(main.app)
    login(old, sent)
    half = client.post("/login", json={"login": EMAIL, "password": PASSWORD}).json()["ticket"]
    half_code = last_code(sent, "login")
    r = forgot(client, sent, who)
    assert r.status_code == 200 and r.json()["username"] == USER
    done = client.post("/login/forgot/password", json={"ticket": r.json()["ticket"], "password": NEW})
    assert done.status_code == 204 and COOKIE not in done.cookies
    assert client.get("/me").status_code == 401                    # it does not log in by itself
    assert old.get("/me").status_code == 401                       # every older session ended
    assert client.post("/login/code", json={"ticket": half, "code": half_code}).status_code == 401
    assert sent[-1] == (EMAIL, None, "changed")
    assert login(client, sent).status_code == 401                  # the old password is gone
    assert login(client, sent, password=NEW).status_code == 204
    again = client.post("/login/forgot/password", json={"ticket": r.json()["ticket"], "password": NEW + "x"})
    assert again.status_code == 401                                # a ticket sets one password only


def test_forgot_does_not_say_which_accounts_exist(client, auth, sent):
    for name, fields in (("unconfirmed", {"status": "active"}), ("waiting", {"status": "pending", "totp_confirmed": 1}),
                         ("locked", {"status": "disabled", "totp_confirmed": 1})):
        uid = auth.store.add_user(name, make_record(PASSWORD), email=f"{name}@example.com")
        auth.store.update_user(uid, **fields)
    real = client.post("/login/forgot", json={"login": EMAIL})
    assert len(sent) == 1
    for who in ("nobody@example.com", "nobody", "unconfirmed", "waiting", "locked"):
        r = client.post("/login/forgot", json={"login": who})
        assert r.status_code == real.status_code and r.json().keys() == real.json().keys() == {"ticket"}
        t = r.json()["ticket"]
        assert client.post("/code/resend", json={"ticket": t, "purpose": "reset"}).status_code == 429
        assert client.post("/login/forgot/code", json={"ticket": t, "code": "123456"}).status_code == 400
    assert len(sent) == 1                                          # nothing was sent for any of them
    assert client.post("/login/forgot", json={"login": ""}).status_code == 422


def test_forgot_hides_a_mail_failure(client, auth, monkeypatch):
    def fail(*a, **k):
        raise mailer.MailError("no")
    monkeypatch.setattr(mailer, "send_code", fail)
    assert client.post("/login/forgot", json={"login": EMAIL}).status_code == 200


def test_forgot_needs_the_right_code_and_the_right_ticket(client, auth, sent):
    t = client.post("/login/forgot", json={"login": EMAIL}).json()["ticket"]
    code = last_code(sent, "reset")
    # The first ticket cannot set a password, and a reset code does not log in or work anywhere else.
    assert client.post("/login/forgot/password", json={"ticket": t, "password": NEW}).status_code == 401
    assert client.post("/login/code", json={"ticket": t, "code": code}).status_code == 401
    for _ in range(CODE_TRIES - 1):
        assert client.post("/login/forgot/code", json={"ticket": t, "code": wrong(code)}).status_code == 400
    assert client.post("/login/forgot/code", json={"ticket": t, "code": wrong(code)}).status_code == 401
    assert client.post("/login/forgot/code", json={"ticket": t, "code": code}).status_code == 401
    # The same address may not go on guessing with new tickets.
    seen = set()
    for _ in range(3):
        t = client.post("/login/forgot", json={"login": EMAIL}).json()["ticket"]
        for _ in range(CODE_TRIES):
            seen.add(client.post("/login/forgot/code", json={"ticket": t, "code": "x"}).status_code)
    assert 429 in seen


def test_forgot_refuses_a_weak_password_and_keeps_the_ticket(client, sent):
    t = forgot(client, sent).json()["ticket"]
    for weak in ("short", "Tester-is-my-name-1", "x" * 400):
        assert client.post("/login/forgot/password", json={"ticket": t, "password": weak}).status_code == 400
    assert client.post("/login/forgot/password", json={"ticket": t, "password": NEW}).status_code == 204


def test_forgot_is_limited_without_touching_login_codes(client, sent):
    for who in (EMAIL, "nobody@example.com"):
        got = [client.post("/login/forgot", json={"login": who}).status_code for _ in range(6)]
        assert got == [200] * 5 + [429]
    assert login(client, sent).status_code == 204                  # the owner still gets a login code


def test_forgot_works_right_after_a_lockout(client, auth, sent):
    for _ in range(MAX_FAILURES):
        client.post("/login", json={"login": EMAIL, "password": "wrong"})
    assert client.post("/login", json={"login": EMAIL, "password": PASSWORD}).status_code == 429
    t = forgot(client, sent).json()["ticket"]
    assert client.post("/login/forgot/password", json={"ticket": t, "password": NEW}).status_code == 204
    assert auth.retry_after("account:1", limit=1, window=900) == 0


def test_forgot_resend_replaces_the_code(client, auth, sent):
    t = client.post("/login/forgot", json={"login": EMAIL}).json()["ticket"]
    auth._tickets[t]["sent"] -= 31
    r = client.post("/code/resend", json={"ticket": t, "purpose": "reset"})
    assert r.status_code == 200 and r.json() == {"sent_to": None}
    assert [p for _, _, p in sent] == ["reset", "reset"]
    assert client.post("/login/forgot/code", json={"ticket": t, "code": last_code(sent)}).status_code == 200


def test_google_account_can_set_a_first_password(client, auth, sent):
    uid = auth.store.add_social_user("birdie", make_record("x"), "birdie@example.com", "google", "g1")
    t = forgot(client, sent, "birdie").json()["ticket"]
    assert client.post("/login/forgot/password", json={"ticket": t, "password": NEW}).status_code == 204
    assert auth.store.user_by_id(uid)["has_password"] and auth.store.identities(uid) == ["google"]


def test_reset_mail_does_not_promise_the_password_is_needed():
    def texts(purpose):
        msg = mailer.build_message("a@example.com", "123456", purpose, "s@example.com")
        return [msg.get_body((kind,)).get_content() for kind in ("plain", "html")]
    for text in texts("reset"):
        assert "without your password" not in text and "Do not give this code to anyone" in text
    for text in texts("login"):
        assert "without your password" in text
