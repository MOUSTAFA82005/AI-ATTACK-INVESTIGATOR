"""The sample log: a report without an account, made once, that never counts and never shows more than the plan."""

import json
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests"), str(ROOT / "tools" / "guides")]
import example_log  # noqa: E402
from backend.app import main, sample  # noqa: E402
from backend.app.auth import COOKIE, get_auth  # noqa: E402
from backend.app.log_parser import decode, parse_log_detailed  # noqa: E402
from test_api import client  # noqa: E402,F401  (a pytest fixture)

FIX = {"step": "sqli", "matches": [{"title": "Use parameterized queries", "fix": ["..."]}]}


def _result():
    visit = {"timestamp": "2026-12-14T09:00:00+00:00", "method": "GET", "path": "/", "stage": "intrusion", "is_attack": True}
    return {"filename": sample.NAME, "sessions_total": 1, "sessions_flagged": 1, "sessions": [
        {"ip": "203.0.113.45", "risk_score": 60, "stage": "intrusion", "stage_path": ["recon", "intrusion"], "steps": ["sqli"],
         "next_steps": [["cmdi", 0.3]], "waf_rules": ["SecRule ..."], "fixes": [FIX], "timeline": [visit]}]}


@pytest.fixture
def made(monkeypatch):
    """A server without model files; counts how often the sample is analysed."""
    runs = []
    monkeypatch.setattr(main, "detector", object())
    monkeypatch.setattr(main, "sample_report", sample.Sample())
    monkeypatch.setattr(main, "_sample_result", lambda: runs.append(1) or _result())
    return runs


def test_the_sample_is_the_example_log_of_the_guides_and_has_no_real_address():
    text = sample.LOG.read_text(encoding="utf-8")
    assert text == example_log.build()
    rows, skipped, fmt = parse_log_detailed(decode(sample.LOG.read_bytes()))
    assert (len(rows), skipped, fmt) == (783, 0, "combined")
    assert all(r["ip"].startswith(("192.0.2.", "198.51.100.", "203.0.113.")) for r in rows)  # RFC 5737


def test_anybody_gets_the_free_report_and_it_is_made_only_once(made):
    visitor = TestClient(main.app)
    for _ in range(3):
        r = visitor.get("/api/sample")
        assert r.status_code == 200
    data = r.json()
    assert data["sample"] is True and data["saved"] is False and "id" not in data
    assert data["plan"] == "free" and set(data["locked"]) == {"stages", "rules", "download", "save", "fixes"}
    s = data["sessions"][0]
    assert s["fixes"] == s["waf_rules"] == s["steps"] == s["next_steps"] == s["stage_path"] == []
    assert "parameterized" not in r.text and s["stage"] is None and data["fixes_count"] == 1
    assert len(made) == 1


def test_an_account_sees_its_own_plan_and_nothing_is_counted_or_saved(made, client):
    store = get_auth().store
    me = store.user_by_name("tester")["id"]
    client.cookies.set(COOKIE, get_auth().start_session(me))
    store.update_user(me, plan="free")
    assert client.get("/api/sample").json()["sessions"][0]["fixes"] == []
    store.update_user(me, plan="ultra")
    data = client.get("/api/sample").json()
    assert data["plan"] == "ultra" and data["locked"] == [] and data["sessions"][0]["fixes"] == [FIX]
    assert client.get("/api/sample?guest=true").json()["plan"] == "free"  # /sample shows everybody the same page
    assert store.uses_since(me, 0) == 0 and store.count_investigations(me) == 0
    assert len(made) == 1


def test_the_page_opens_without_an_account_and_stays_out_of_search():
    r = TestClient(main.app).get("/sample")
    assert r.status_code == 200 and 'name="robots" content="noindex"' in r.text and "data-guest" in r.text
    assert "/sample" not in main.PUBLIC_PAGES
    assert 'href="/sample"' in (ROOT / "frontend" / "index.html").read_text(encoding="utf-8")


def test_without_models_it_says_so(monkeypatch):
    monkeypatch.setattr(main, "detector", None)
    r = TestClient(main.app).get("/api/sample")
    assert r.status_code == 503 and "sample" in r.json()["detail"].lower()
