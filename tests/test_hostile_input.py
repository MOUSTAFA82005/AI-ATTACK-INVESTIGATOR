"""Hostile input: one request written by an attacker must never stop the analysis, reach the block rules as code,
or let a stranger load the server (security review, 2026-12-23)."""

import time

import pandas as pd
import pytest
from fastapi.testclient import TestClient

from backend.app import accounts, auth as auth_module, main, plans
from backend.app.auth import Auth, _one_client, make_record
from backend.app.db import Store
from backend.app.log_parser import parse_log_detailed
from backend.app.privacy import MASK, mask_secrets
from ml import graphql
from ml.attack_type import rule_scores
from ml.defense import rule_address, waf_rules
from ml.features import squeeze, value_features

HEAD = "1.1.1.1 - - [10/Oct/2025:13:55:36 +0000] "
GOOD = HEAD + '"GET /home HTTP/1.1" 200 5 "-" "a"\n'


@pytest.mark.parametrize("target", ["http://[x/", "http://a]b/"])
def test_a_broken_url_does_not_stop_the_log(target):
    rows, skipped, _ = parse_log_detailed(GOOD + HEAD + f'"GET {target} HTTP/1.1" 400 5 "-" "a"\n')
    assert [r["path"] for r in rows] == ["/home", target] and skipped == 0


def test_half_a_character_can_be_written_as_utf8():
    rows, _, _ = parse_log_detailed(GOOD + HEAD + '"GET /\\x5Cud800 HTTP/1.1" 400 5 "-" "a"\n')
    rows[1]["path"].encode("utf-8")


def test_deep_json_is_skipped_not_fatal():
    deep = '{"a":' * 5000 + "1" + "}" * 5000
    good = '{"method":"GET","uri":"/","remote_addr":"1.1.1.1","status":200}'
    rows, skipped, _ = parse_log_detailed(good + '\n{"method":"GET","uri":"/","x":' + deep + "}\n")
    assert len(rows) == 1 and skipped == 1
    assert mask_secrets(deep) == MASK
    value_features("POST", "/a", deep)  # must not raise


@pytest.mark.parametrize(
    "path, body",
    [
        ("/x", '{"query":"' + " " * 8000 + '"}'),
        ("/x?q=" + "%0a" * 2700, ""),
        ("/x?q=" + "[[" * 4000, ""),
        ("/x?q=" + "${" * 4000, ""),
    ],
)
def test_patterns_stay_fast_on_repetition(path, body):
    start = time.perf_counter()
    graphql.parse(body)
    rule_scores("POST", path, body)
    assert time.perf_counter() - start < 3  # was minutes to hours


def test_graphql_is_still_recognised():
    for q in ("{ a }", "query { a }", "query Name { a }", "mutation M($x: Int) { a }", "  query($x: Int){ a }"):
        assert graphql.parse('{"query": "%s"}' % q) is not None, q
    assert graphql.parse('{"query": "shoes and socks {"}') is None


def test_squeeze_keeps_ordinary_text():
    assert squeeze("a  \n b") == "a  \n b" and len(squeeze("a" + "\n" * 5000 + "b")) == 102


def test_rules_never_hold_text_an_attacker_wrote():
    import pandas as pd

    page = '/a"\nSecRuleEngine Off\n#'
    rows = pd.DataFrame({"path": [page + "?id=1' or 1=1--"], "body": ['x" "id:1,allow"=1']})
    text = "\n".join(waf_rules("1.1.1.1; } evil", "block", {s: rows for s in ("sqli", "bruteforce", "enum")}))
    assert "SecRuleEngine" not in text and "evil" not in text and "allow" not in text
    assert "@detectSQLi" in text  # the protection itself is still there


def test_rule_address():
    assert rule_address("192.0.2.7") == "192.0.2.7" and rule_address("2001:db8::1") == "2001:db8::1"
    for bad in ("example.com", "1.2.3.4;id", "fe80::1%$(id)", "", None):
        assert rule_address(bad) is None


# ------------------------------------------------------------------ the web server
@pytest.fixture
def web(monkeypatch):
    a = Auth(Store(":memory:"))
    monkeypatch.setattr(auth_module, "auth", a)
    ids = {}
    for name in ("mona", "omar"):
        ids[name] = a.store.add_user(name, make_record("Str0ng pass phrase!"), email=f"{name}@example.com", status="active")
        a.store.update_user(ids[name], totp_confirmed=1)
    sent = []
    monkeypatch.setattr(accounts.mailer, "send_code", lambda to, code, purpose: sent.append((to, purpose)))
    monkeypatch.setattr(accounts.mailer, "send_notice", lambda to, purpose, **k: sent.append((to, purpose)))
    accounts._email_changes.clear()
    client = TestClient(main.app)
    return client, a, ids, sent


def _login(client, a, uid):
    client.cookies.set(auth_module.COOKIE, a.start_session(uid))


def test_a_stranger_cannot_upload(web, monkeypatch):
    client, *_ = web
    seen = []
    monkeypatch.setattr(main.UploadFile, "read", lambda *a, **k: seen.append(1))
    r = client.post("/investigate", files={"file": ("a.log", b"x" * 200_000)})
    assert r.status_code == 401 and not seen


def test_a_file_over_the_plan_is_refused_by_its_size(web):
    client, a, ids, _ = web
    _login(client, a, ids["mona"])
    size = plans.PLANS["free"]["max_upload_mb"] * 1024 * 1024 + 200_000
    r = client.post("/investigate", files={"file": ("a.log", b"x" * size)})
    assert r.status_code == 413 and "Free plan" in r.json()["detail"]


def test_forms_are_small_and_have_a_size(web):
    client, *_ = web
    assert client.post("/login", json={"login": "a", "password": "x" * 100_000}).status_code == 413
    assert client.post("/login", content=iter([b"{}"])).status_code == 411


def test_changing_the_address_does_not_tell_who_has_an_account(web):
    client, a, ids, sent = web
    _login(client, a, ids["mona"])
    ask = lambda email: client.post("/api/account/email/code", json={"email": email, "password": "Str0ng pass phrase!"})
    taken, free = ask("omar@example.com"), ask("new@example.com")
    assert taken.status_code == free.status_code == 200 and taken.json().keys() == free.json().keys()
    assert ("omar@example.com", "exists") in sent and ("omar@example.com", "email") not in sent


def test_one_account_cannot_mail_many_strangers(web):
    client, a, ids, sent = web
    _login(client, a, ids["mona"])
    codes = [
        client.post("/api/account/email/code", json={"email": f"s{i}@example.com", "password": "Str0ng pass phrase!"}).status_code
        for i in range(accounts.EMAIL_CHANGES_MAX + 1)
    ]
    assert codes[-1] == 429 and len(sent) == accounts.EMAIL_CHANGES_MAX


def test_a_new_password_ends_older_logins(web):
    _, a, ids, _ = web
    token = a.start_session(ids["mona"])
    assert a.user_for(token)
    a.store.update_user(ids["mona"], password=make_record("Another pass 9!"))  # e.g. the reset-password command
    assert a.user_for(token) is None


def test_ipv6_counts_per_network():
    assert _one_client("2001:db8:1:2::1") == _one_client("2001:db8:1:2:ffff::9") != _one_client("2001:db8:1:3::1")
    assert _one_client("::ffff:192.0.2.7") == "192.0.2.7" and _one_client("192.0.2.7") == "192.0.2.7"


def test_old_counters_are_swept(web, monkeypatch):
    _, a, *_ = web
    monkeypatch.setattr(auth_module, "MAX_KEYS", 50)
    for i in range(60):
        a.record_failure(f"k{i}", now=1000)
    a.record_failure("new", now=1000 + auth_module.LONGEST_WINDOW + 1)
    assert len(a._failures) == 1


def test_export_has_the_account_details(web):
    client, a, ids, _ = web
    _login(client, a, ids["mona"])
    account = client.get("/api/account/export").json()["account"]
    assert account["plan"] and account["status"] == "active" and account["created_at"]


def test_an_account_with_waiting_logs_does_not_hold_others_back():
    """A big plan's second log waits for its own first one; the free place then goes to anybody."""
    from backend.app.main import _Jobs

    jobs = _Jobs()
    assert jobs.try_start(1, priority=2)
    jobs._waiting["second log of account 1"] = (1, 2)
    assert jobs.try_start(2, priority=0)


def _logins(refused, accepted, path="/login"):
    """One visitor's login attempts, 5 s apart, and three requests of somebody else."""
    status = [401] * refused + [302] * accepted
    rows = [("203.0.113.9", f"2026-12-22T15:{k * 5 // 60:02d}:{k * 5 % 60:02d}Z", "POST", path, s) for k, s in enumerate(status)]
    rows += [("192.0.2.1", f"2026-12-22T15:00:0{k}Z", "GET", "/shop", 200) for k in range(3)]
    df = pd.DataFrame(rows, columns=["ip", "timestamp", "method", "path", "status"])
    return df.assign(size=400, body="", user_agent="Mozilla/5.0", pred=0, proba=0.0, attack_prob=0.0)


def _flagged(monkeypatch, df, rule):
    """The behaviours of the first visitor when the learned model says nothing at all."""
    import ml.context_model as cm
    from ml.sessions import analyze_sessions

    monkeypatch.setattr(cm, "predict_behaviours", lambda model, X: ([""] * len(X), None))
    sessions, reqs = analyze_sessions(df, object(), failed_login_rule=rule)
    one = sessions[sessions["ip"] == "203.0.113.9"].iloc[0]
    assert sessions[sessions["ip"] == "192.0.2.1"].iloc[0]["risk_score"] == 0
    return one["behaviours"], int(reqs["session_attack"].sum())


def test_many_refused_logins_are_brute_force_even_when_the_model_is_silent(monkeypatch):
    assert _flagged(monkeypatch, _logins(45, 0), True) == (["bruteforce"], 45)
    assert _flagged(monkeypatch, _logins(45, 1), True) == (["bruteforce"], 46)  # it got in: that request is shown too
    assert _flagged(monkeypatch, _logins(45, 0), False) == ([], 0)  # off by default: the sealed tests stay as they were


def test_the_failed_login_rule_leaves_ordinary_people_alone(monkeypatch):
    assert _flagged(monkeypatch, _logins(9, 1), True) == ([], 0)  # forgot the password
    assert _flagged(monkeypatch, _logins(40, 40), True) == ([], 0)  # an office behind one address
    assert _flagged(monkeypatch, _logins(100, 0, "/api/token"), True) == ([], 0)  # an app whose key ran out
