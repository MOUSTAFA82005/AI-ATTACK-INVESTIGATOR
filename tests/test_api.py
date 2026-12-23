"""API tests for /health and /analyze. They use a fake model, so models/detector.joblib is not needed.
Run: python -m pytest tests/
"""
import sys
from pathlib import Path
import json

import numpy as np
import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


from backend.app import main  # noqa: E402
from ml.next_step import NextStepModel  # noqa: E402
from backend.app import auth as auth_module  # noqa: E402
from backend.app.auth import Auth, make_record  # noqa: E402
from backend.app.db import Store  # noqa: E402


# ---------- fakes ----------

class FakeDetector:
    """High attack probability when the path contains 'attack', low otherwise."""

    def predict_proba(self, X):
        p = np.array([0.95 if "attack" in path else 0.75 if "borderline" in path else 0.05 for path in X])
        return np.column_stack([1 - p, p])


class FakeTree:
    """A block-rule tree that blocks every session it is asked about."""

    def predict(self, x):
        return ["block"] * len(x)


# X is just the list of paths here (see fake_to_frame), so the fakes look at the path text.
def fake_served_files(df, X, pred):
    return np.array(["served" in p for p in X], dtype=bool)


def fake_unusual_requests(X):
    return np.array(["odd" in p for p in X], dtype=bool)


def fake_reasons(detector, X):
    return [["looks like an attack"] if "attack" in p else [] for p in X]


@pytest.fixture
def client(monkeypatch):
    seen = {"bodies": []}
    calls = {"unusual": [], "reasons": []}

    def fake_to_frame(methods, paths, bodies):
        seen["bodies"].extend(bodies)      # remember what the model "saw"
        return paths                        # the fake detector only needs the paths

    def spy_unusual(X):
        calls["unusual"].append(list(X))
        return fake_unusual_requests(X)

    def spy_reasons(detector, X):
        calls["reasons"].append(list(X))
        return fake_reasons(detector, X)

    monkeypatch.setattr(main, "detector", FakeDetector())
    monkeypatch.setattr(main, "to_frame", fake_to_frame)
    monkeypatch.setattr(main, "served_files", fake_served_files)
    monkeypatch.setattr(main, "unusual_requests", spy_unusual)
    monkeypatch.setattr(main, "reasons", spy_reasons)
    # Never depend on the model files that happen to exist on this machine.
    monkeypatch.setattr(main, "next_step_model", None)
    monkeypatch.setattr(main, "block_tree", None)
    # Login is tested in tests/test_auth.py; here every request counts as logged in, and
    # saved investigations go to an in-memory database.
    store = Store(":memory:")
    uid = store.add_user("tester", make_record("tester-password"), email="tester@example.com", status="active")
    store.update_user(uid, plan="max")  # the analysis tests see the whole report; plans are tested in test_plans.py
    monkeypatch.setattr(auth_module, "auth", Auth(store))
    monkeypatch.setitem(main.app.dependency_overrides, main.require_user, lambda: {"id": uid, "username": "tester"})
    c = TestClient(main.app)
    c.seen = seen
    c.calls = calls
    return c

def post_log(client, text, name="test.log"):
    return client.post("/analyze", files={"file": (name, text.encode("utf-8"), "text/plain")})


# ---------- sample logs (made-up data only) ----------

COMBINED = (
    '10.0.0.5 - - [16/Oct/2026:18:00:00 +0000] "GET /index.html HTTP/1.1" 200 512 "-" "Mozilla/5.0"\n'
    '10.0.0.6 - - [16/Oct/2026:18:00:01 +0000] "GET /attack?id=1 HTTP/1.1" 200 512 "-" "Mozilla/5.0"\n'
    '10.0.0.7 - - [16/Oct/2026:18:00:02 +0000] "GET /about HTTP/1.1" 200 300 "-" "Mozilla/5.0"\n'
)

JSON_LOG = (
    '{"remote_addr":"10.0.0.5","time_local":"16/Oct/2026:18:00:00 +0000","request_method":"GET",'
    '"request_uri":"/index.html","status":200,"body_bytes_sent":512,"http_user_agent":"Mozilla/5.0"}\n'
    '{"remote_addr":"10.0.0.6","time_local":"16/Oct/2026:18:00:01 +0000","request_method":"GET",'
    '"request_uri":"/attack?id=1","status":200,"body_bytes_sent":512,"http_user_agent":"Mozilla/5.0"}\n'
)

IIS_LOG = (
    "#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query sc-status sc-bytes cs(User-Agent)\n"
    "2026-10-16 18:00:00 10.0.0.5 GET /index.html - 200 512 Mozilla/5.0\n"
    "2026-10-16 18:00:01 10.0.0.6 GET /attack id=1 200 512 Mozilla/5.0\n"
)

# The body is the extra last field; the quotes inside it are escaped like Nginx does.
LOGIN_BODY = '{\\"email\\":\\"a@b.test\\",\\"password\\":\\"123\\"}'
LOGIN_LOG = (
    '10.0.0.9 - - [16/Oct/2026:18:00:03 +0000] "POST /rest/user/login HTTP/1.1" 401 10 "-" "Mozilla/5.0" "'
    + LOGIN_BODY + '"\n'
)


# ---------- /health ----------

def test_health(client):
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok", "model_loaded": True}


# ---------- /analyze: normal cases ----------

def test_analyze_combined(client):
    r = post_log(client, COMBINED)
    assert r.status_code == 200
    data = r.json()
    assert data["format"] == "combined"
    assert data["parsed"] == 3
    assert data["skipped"] == 0
    assert data["attacks"] == 1
    assert data["normal"] == 2
    labels = [x["label"] for x in data["results"]]
    assert labels == ["normal", "attack", "normal"]


def test_analyze_json_log(client):
    data = post_log(client, JSON_LOG).json()
    assert data["format"] == "json"
    assert (data["attacks"], data["normal"]) == (1, 1)


def test_analyze_iis_log(client):
    data = post_log(client, IIS_LOG).json()
    assert data["format"] == "w3c"
    assert (data["attacks"], data["normal"]) == (1, 1)


# ---------- /analyze: error cases (Task 3) ----------

def test_empty_file_returns_400(client):
    r = post_log(client, "")
    assert r.status_code == 400
    assert "empty" in r.json()["detail"].lower()


def test_whitespace_only_returns_400(client):
    assert post_log(client, "  \n \n").status_code == 400


def test_unknown_format_returns_400(client):
    r = post_log(client, "hello, this is not an access log\n")
    assert r.status_code == 400
    assert "Unknown log format" in r.json()["detail"]
    assert "combined" in r.json()["detail"]           # lists the supported formats


def test_too_large_returns_413(client, monkeypatch):
    monkeypatch.setattr(main, "MAX_UPLOAD_BYTES", 10)   # tiny limit, no need for a 50 MB file
    r = post_log(client, COMBINED)
    assert r.status_code == 413
    assert "larger than" in r.json()["detail"]


def test_missing_model_returns_503(client, monkeypatch):
    monkeypatch.setattr(main, "detector", None)
    r = post_log(client, COMBINED)
    assert r.status_code == 503
    assert client.get("/health").json()["model_loaded"] is False


# ---------- /analyze: secrets (Task 2) ----------

def test_password_is_masked_but_model_saw_original(client):
    r = post_log(client, LOGIN_LOG)
    assert r.status_code == 200
    body = r.json()["results"][0]["body"]
    assert '"password":"***"' in body
    assert "123" not in body
    assert "a@b.test" in body                          # other fields stay readable
    # The model received the original text, so detection is not affected by masking.
    assert any("123" in b for b in client.seen["bodies"])


def test_query_secret_is_masked_in_path(client):
    log = '10.0.0.9 - - [16/Oct/2026:18:00:03 +0000] "GET /login?pwd=abc&lang=en HTTP/1.1" 200 10 "-" "Mozilla/5.0"\n'
    path = post_log(client, log).json()["results"][0]["path"]
    assert path == "/login?pwd=***&lang=en"


# ---------- /investigate ----------

def post_investigate(client, text, name="test.log"):
    return client.post("/investigate", files={"file": (name, text.encode("utf-8"), "text/plain")})


def login_line(ip, sec, pw, status=401):
    """One failed (by default) login request with a made-up password in the body."""
    return (
        f'{ip} - - [16/Oct/2026:18:00:{sec:02d} +0000] "POST /rest/user/login HTTP/1.1" {status} 10 "-" '
        f'"Mozilla/5.0" "{{\\"email\\":\\"a@b.test\\",\\"password\\":\\"{pw}\\"}}"\n'
    )


# The normal IP comes FIRST in the file, so sorting by risk is really tested.
# One login line is out of time order, so time ordering is really tested.
BRUTE_LOG = (
    '10.0.0.21 - - [16/Oct/2026:18:00:01 +0000] "GET /index.html HTTP/1.1" 200 512 "-" "Mozilla/5.0"\n'
    + login_line("10.0.0.20", 5, "pw-one")
    + login_line("10.0.0.20", 2, "pw-two")
    + login_line("10.0.0.20", 4, "pw-three")
    + login_line("10.0.0.20", 3, "pw-four")
)


def session_of(data, ip):
    return next(s for s in data["sessions"] if s["ip"] == ip)


def test_investigate_finds_bruteforce(client):
    r = post_investigate(client, BRUTE_LOG)
    assert r.status_code == 200
    data = r.json()
    assert data["format"] == "combined"
    assert data["parsed"] == 5
    assert data["sessions_total"] == 2
    assert data["sessions_flagged"] == 1
    brute = session_of(data, "10.0.0.20")
    assert "bruteforce" in brute["behaviours"]
    assert brute["risk_score"] > 0
    assert brute["requests"] == 4
    assert session_of(data, "10.0.0.21")["risk_score"] == 0


def test_investigate_sessions_sorted_by_risk(client):
    sessions = post_investigate(client, BRUTE_LOG).json()["sessions"]
    scores = [s["risk_score"] for s in sessions]
    assert scores == sorted(scores, reverse=True)
    assert sessions[0]["ip"] == "10.0.0.20"          # it was second in the file


def test_investigate_timeline_in_time_order(client):
    brute = session_of(post_investigate(client, BRUTE_LOG).json(), "10.0.0.20")
    times = [t["timestamp"] for t in brute["timeline"]]
    assert len(times) == 4
    assert times == sorted(times)


def test_investigate_marks_session_attacks(client):
    data = post_investigate(client, BRUTE_LOG).json()
    # The model sees each login as normal, but together they are a brute force.
    assert all(t["is_attack"] for t in session_of(data, "10.0.0.20")["timeline"])
    assert not any(t["is_attack"] for t in session_of(data, "10.0.0.21")["timeline"])


def test_investigate_masks_passwords(client):
    r = post_investigate(client, BRUTE_LOG)
    brute = session_of(r.json(), "10.0.0.20")
    assert all('"password":"***"' in t["body"] for t in brute["timeline"])
    for pw in ("pw-one", "pw-two", "pw-three", "pw-four"):
        assert pw not in r.text
    # The model still received the original bodies.
    assert any("pw-one" in b for b in client.seen["bodies"])


def test_investigate_masks_secret_in_path(client):
    log = '10.0.0.22 - - [16/Oct/2026:18:00:00 +0000] "GET /login?pwd=abc&lang=en HTTP/1.1" 200 10 "-" "Mozilla/5.0"\n'
    timeline = post_investigate(client, log).json()["sessions"][0]["timeline"]
    assert timeline[0]["path"] == "/login?pwd=***&lang=en"


def test_investigate_json_is_clean(client):
    r = post_investigate(client, BRUTE_LOG)
    assert "NaN" not in r.text and "Infinity" not in r.text
    assert isinstance(r.json()["sessions"][0]["behaviours"], list)


def test_investigate_log_with_no_requests(client):
    r = post_investigate(client, "#Fields: date time c-ip cs-method cs-uri-stem\n")
    assert r.status_code == 200
    assert r.json()["sessions"] == []
    assert r.json()["sessions_total"] == 0


# ---------- /investigate: same errors as /analyze ----------

def test_investigate_empty_file_returns_400(client):
    assert post_investigate(client, "").status_code == 400


def test_investigate_unknown_format_returns_400(client):
    r = post_investigate(client, "hello, this is not an access log\n")
    assert r.status_code == 400
    assert "Unknown log format" in r.json()["detail"]


def test_investigate_too_large_returns_413(client, monkeypatch):
    monkeypatch.setattr(main, "MAX_UPLOAD_BYTES", 10)
    assert post_investigate(client, BRUTE_LOG).status_code == 413


def test_investigate_missing_model_returns_503(client, monkeypatch):
    monkeypatch.setattr(main, "detector", None)
    assert post_investigate(client, BRUTE_LOG).status_code == 503



# ---------- /investigate: attack_type ----------

@pytest.fixture
def type_calls(monkeypatch):
    """Replace attack_types with a fake that records every call, so we can check how it is called."""
    calls = []

    def fake_attack_types(methods, paths, bodies, model):
        calls.append({"methods": list(methods), "paths": list(paths), "bodies": list(bodies)})
        return ["xss" if "xss" in p else "sqli" for p in paths]

    monkeypatch.setattr(main, "attack_types", fake_attack_types)
    return calls


ATTACK_LOG = (
    '10.0.0.30 - - [16/Oct/2026:18:00:00 +0000] "GET /attack-sqli?id=1&pwd=abc HTTP/1.1" 200 10 "-" "Mozilla/5.0"\n'
    '10.0.0.30 - - [16/Oct/2026:18:00:01 +0000] "GET /attack-sqli?id=2 HTTP/1.1" 200 10 "-" "Mozilla/5.0"\n'
    '10.0.0.30 - - [16/Oct/2026:18:00:02 +0000] "GET /attack-xss?q=1 HTTP/1.1" 200 10 "-" "Mozilla/5.0"\n'
    '10.0.0.31 - - [16/Oct/2026:18:00:03 +0000] "GET /index.html HTTP/1.1" 200 10 "-" "Mozilla/5.0"\n'
)


def test_investigate_attack_type_per_request_and_session(client, type_calls):
    data = post_investigate(client, ATTACK_LOG).json()
    attacker = session_of(data, "10.0.0.30")
    assert [t["attack_type"] for t in attacker["timeline"]] == ["sqli", "sqli", "xss"]
    assert attacker["attack_types"] == ["sqli", "xss"]          # most frequent first
    normal = session_of(data, "10.0.0.31")
    assert normal["timeline"][0]["attack_type"] is None
    assert normal["attack_types"] == []


def test_investigate_attack_types_called_once_on_unmasked_text(client, type_calls):
    data = post_investigate(client, ATTACK_LOG).json()
    assert len(type_calls) == 1                                  # one call for all attack rows
    assert len(type_calls[0]["paths"]) == 3                      # only the attack rows
    assert any("pwd=abc" in p for p in type_calls[0]["paths"])   # original, not masked
    masked = session_of(data, "10.0.0.30")["timeline"][0]["path"]
    assert "pwd=***" in masked and "abc" not in masked           # the response is masked


def test_investigate_behaviour_used_for_session_only_attacks(client, type_calls):
    data = post_investigate(client, BRUTE_LOG).json()
    brute = session_of(data, "10.0.0.20")
    assert all(t["label"] == "normal" for t in brute["timeline"])
    assert all(t["attack_type"] == "bruteforce" for t in brute["timeline"])
    assert brute["attack_types"] == ["bruteforce"]
    assert type_calls == []                                      # no attack rows, so no call at all


def test_investigate_behaviour_chosen_per_request(client, type_calls):
    # One IP, one session: 4 failed logins AND 3 hidden-file probes (404).
    probes = "".join(
        f'10.0.0.40 - - [16/Oct/2026:18:01:{i:02d} +0000] "GET {p} HTTP/1.1" 404 10 "-" "Mozilla/5.0"\n'
        for i, p in enumerate(["/.env", "/.git/config", "/backup.bak"])
    )
    log = "".join(login_line("10.0.0.40", sec, f"pw-{sec}") for sec in range(4)) + probes
    s = session_of(post_investigate(client, log).json(), "10.0.0.40")
    assert set(s["behaviours"]) >= {"bruteforce", "scan"}
    types = {t["path"]: t["attack_type"] for t in s["timeline"]}
    assert types["/rest/user/login"] == "bruteforce"
    assert types["/.env"] == types["/.git/config"] == types["/backup.bak"] == "scan"
    assert set(s["attack_types"]) == {"bruteforce", "scan"}


# DVWA-style: the brute force is a GET with the password in the query, the site
# answers 200, and the same IP also scans. The brute-force requests must still be
# labelled bruteforce in the timeline, not scan.
SCAN_PAGES = ["/.env", "/.git/config", "/backup.bak", "/admin/", "/phpinfo.php", "/db.sql",
              "/old/", "/test.php", "/shell.php", "/setup.php", "/web.config"]
DVWA_LOG = "".join(
    f'10.0.0.30 - - [16/Oct/2026:18:00:{i:02d} +0000] '
    f'"GET /vulnerabilities/brute/?username=admin&password=pw{i}&Login=Login HTTP/1.1" 200 10 "-" "Mozilla/5.0"\n'
    for i in range(5)
) + "".join(
    f'10.0.0.30 - - [16/Oct/2026:18:01:{i:02d} +0000] "GET {page} HTTP/1.1" 404 10 "-" "Mozilla/5.0"\n'
    for i, page in enumerate(SCAN_PAGES)
)


def test_investigate_labels_get_bruteforce_next_to_scan(client):
    s = post_investigate(client, DVWA_LOG).json()["sessions"][0]
    assert {"bruteforce", "scan"} <= set(s["behaviours"])
    brute = [t for t in s["timeline"] if t["path"].startswith("/vulnerabilities/brute/")]
    assert len(brute) == 5
    assert all(t["attack_type"] == "bruteforce" for t in brute)
    assert "bruteforce" in s["attack_types"]


    # ---------- /analyze: unusual, reasons, served files ----------

def test_analyze_results_have_unusual_and_reasons(client):
    results = post_log(client, COMBINED).json()["results"]
    assert all("unusual" in r and "reasons" in r for r in results)
    assert [r["reasons"] for r in results] == [[], ["looks like an attack"], []]


def test_unusual_never_changes_the_label(client):
    log = '10.0.0.5 - - [16/Oct/2026:18:00:00 +0000] "GET /odd?x=1 HTTP/1.1" 200 512 "-" "Mozilla/5.0"\n'
    data = post_log(client, log).json()
    assert data["results"][0]["unusual"] is True
    assert data["results"][0]["label"] == "normal"
    assert data["attacks"] == 0


def test_served_file_is_normal_but_unusual(client):
    log = '10.0.0.5 - - [16/Oct/2026:18:00:00 +0000] "GET /attack-served.tar.gz HTTP/1.1" 200 512 "-" "Mozilla/5.0"\n'
    r = post_log(client, log).json()["results"][0]
    assert r["label"] == "normal"          # the detector said attack, served_files overruled it
    assert r["unusual"] is True            # but it stays marked "review this"
    assert r["reasons"] == []              # a request called normal has no reasons


# ---------- /investigate: stage, next step, defence ----------

SESSION_KEYS = ["stage", "stage_path", "steps", "next_steps", "action", "action_reason",
                "fixes", "waf_rules", "unusual_requests"]

NORMAL_LOG = (
    '10.0.0.60 - - [16/Oct/2026:18:00:00 +0000] "GET /index.html HTTP/1.1" 200 512 "-" "Mozilla/5.0"\n'
    '10.0.0.60 - - [16/Oct/2026:18:00:05 +0000] "GET /about HTTP/1.1" 200 300 "-" "Mozilla/5.0"\n'
)


def test_investigate_new_keys_exist_everywhere(client):
    data = post_investigate(client, BRUTE_LOG).json()
    for s in data["sessions"]:
        for key in SESSION_KEYS:
            assert key in s, key
        for t in s["timeline"]:
            assert {"stage", "unusual", "reasons"} <= set(t)
    assert "NaN" not in json.dumps(data)


def test_investigate_stage_of_bruteforce(client):
    brute = session_of(post_investigate(client, BRUTE_LOG).json(), "10.0.0.20")
    assert brute["stage"] == "intrusion"                 # guessing that did not work (401)
    assert brute["stage_path"] == ["intrusion"]
    assert all(t["stage"] == "intrusion" for t in brute["timeline"])


def test_investigate_normal_only_log_is_allowed(client):
    data = post_investigate(client, NORMAL_LOG).json()
    assert data["sessions_flagged"] == 0
    s = data["sessions"][0]
    assert s["action"] == "allow"
    assert s["fixes"] == []
    assert s["waf_rules"] == []
    assert s["steps"] == [] and s["next_steps"] == []
    assert s["stage"] == "" and s["stage_path"] == []


def test_investigate_next_steps_with_a_model(client, monkeypatch):
    monkeypatch.setattr(main, "next_step_model", NextStepModel.fit([["bruteforce", "sqli"]]))
    data = post_investigate(client, BRUTE_LOG).json()
    brute = session_of(data, "10.0.0.20")
    assert brute["steps"] == ["bruteforce"]
    assert brute["next_steps"]
    step, prob = brute["next_steps"][0]
    assert isinstance(step, str) and 0 < prob <= 1
    assert session_of(data, "10.0.0.21")["next_steps"] == []


def test_investigate_block_rule_tree_decides_the_action(client, monkeypatch):
    monkeypatch.setattr(main, "block_tree", FakeTree())
    data = post_investigate(client, BRUTE_LOG).json()
    brute = session_of(data, "10.0.0.20")
    assert brute["action"] == "block"
    assert any("10.0.0.20" in line for line in brute["waf_rules"])
    assert session_of(data, "10.0.0.21")["action"] == "allow"      # no attack, never blocked


def test_investigate_works_without_the_model_files(client, monkeypatch):
    monkeypatch.setattr(main, "next_step_model", None)
    monkeypatch.setattr(main, "block_tree", None)
    r = post_investigate(client, BRUTE_LOG)
    assert r.status_code == 200
    brute = session_of(r.json(), "10.0.0.20")
    assert brute["next_steps"] == []
    assert brute["action"] in ("block", "rate_limit", "allow")     # risk-level fallback


def test_investigate_waf_rules_never_contain_values(client, type_calls):
    log = "".join(
        f'10.0.0.50 - - [16/Oct/2026:18:00:0{i} +0000] "GET /attack-sqli?id={i}&pwd=secret123 HTTP/1.1" 200 10 "-" "Mozilla/5.0"\n'
        for i in range(2)
    )
    r = post_investigate(client, log)
    s = r.json()["sessions"][0]
    assert s["waf_rules"]                                          # there is something to apply
    assert "secret123" not in r.text                               # not in rules, fixes or timeline
    assert "pwd=***" in s["timeline"][0]["path"]


# ---------- /investigate: unusual and reasons ----------

def test_investigate_unusual_is_only_a_review_mark(client):
    log = (
        '10.0.0.70 - - [16/Oct/2026:18:00:00 +0000] "GET /odd?x=1 HTTP/1.1" 200 10 "-" "Mozilla/5.0"\n'
        '10.0.0.70 - - [16/Oct/2026:18:00:01 +0000] "GET /index.html HTTP/1.1" 200 10 "-" "Mozilla/5.0"\n'
    )
    s = post_investigate(client, log).json()["sessions"][0]
    assert s["unusual_requests"] == 1
    assert [t["unusual"] for t in s["timeline"]] == [True, False]
    assert s["risk_score"] == 0
    assert not any(t["is_attack"] for t in s["timeline"])


def test_investigate_reasons_only_for_attacks(client, type_calls):
    s = post_investigate(client, ATTACK_LOG).json()
    attacker = session_of(s, "10.0.0.30")
    assert all(t["reasons"] == ["looks like an attack"] for t in attacker["timeline"])
    assert session_of(s, "10.0.0.31")["timeline"][0]["reasons"] == []


def test_new_modules_are_called_once_on_original_text(client, type_calls):
    post_investigate(client, ATTACK_LOG)
    assert len(client.calls["unusual"]) == 1
    assert len(client.calls["reasons"]) == 1
    assert any("pwd=abc" in p for p in client.calls["reasons"][0])   # unmasked
# ---------- operating mode (sensitive 0.7 / quiet 0.8) ----------

BORDERLINE = '10.0.0.9 - - [16/Oct/2026:18:00:03 +0000] "GET /borderline?q=1 HTTP/1.1" 200 10 "-" "Mozilla/5.0"\n'


def test_default_mode_is_sensitive(client):
    r = post_log(client, BORDERLINE).json()
    assert r["mode"] == "sensitive" and r["threshold"] == 0.7
    assert r["results"][0]["label"] == "attack"          # 0.75 >= 0.7


def test_quiet_mode_raises_threshold(client):
    r = client.post("/analyze?mode=quiet", files={"file": ("t.log", BORDERLINE.encode(), "text/plain")}).json()
    assert r["mode"] == "quiet" and r["threshold"] == 0.8
    assert r["results"][0]["label"] == "normal"          # 0.75 < 0.8


def test_quiet_mode_on_investigate(client):
    r = client.post("/investigate?mode=quiet", files={"file": ("t.log", (COMBINED + BORDERLINE).encode(), "text/plain")})
    assert r.status_code == 200 and r.json()["threshold"] == 0.8


def test_unknown_mode_is_rejected(client):
    r = client.post("/analyze?mode=loud", files={"file": ("t.log", BORDERLINE.encode(), "text/plain")})
    assert r.status_code == 400 and "sensitive" in r.json()["detail"]


def test_missing_page_shows_404_page_to_browsers(client):
    r = client.get("/no-such-page", headers={"accept": "text/html,application/xhtml+xml"})
    assert r.status_code == 404
    assert "text/html" in r.headers["content-type"]
    assert "falcon.js" in r.text
    assert "Content-Security-Policy" in r.headers


def test_missing_api_route_keeps_json_404(client):
    r = client.get("/no-such-page", headers={"accept": "application/json"})
    assert r.status_code == 404
    assert r.json() == {"detail": "Not Found"}
    r = client.get("/static/nope.js", headers={"accept": "text/html"})
    assert r.status_code == 404 and "falcon.js" not in r.text
