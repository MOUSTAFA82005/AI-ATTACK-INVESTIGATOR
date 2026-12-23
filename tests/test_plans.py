"""Plans (Free / Pro / Max / Ultra): what each plan opens, its largest log, Free's 10 analyses a month, saving,
the plan API and the database migration.

Detection itself never depends on the plan; these tests only check what is shown, kept and counted.
"""
import sqlite3
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from backend.app import main, plans  # noqa: E402
from backend.app.auth import get_auth, main as auth_cli, make_record  # noqa: E402
from backend.app.db import Store  # noqa: E402
from test_api import COMBINED, client, post_log  # noqa: E402,F401  (client is a pytest fixture)


def user_id():
    return get_auth().store.user_by_name("tester")["id"]


def set_plan(client, plan):
    get_auth().store.update_user(user_id(), plan=plan)


def investigate(client, text=COMBINED, save=True):
    return client.post(f"/investigate?save={'true' if save else 'false'}",
                       files={"file": ("a.log", text.encode(), "text/plain")})


def full_session(data):
    """A session that has everything a paid plan can see (stage, steps, WAF rules), from a Max result."""
    return next(s for s in data["sessions"] if s["stage"] and s["waf_rules"])


# ---------- the plans themselves ----------

def test_four_plans_free_is_default():
    assert list(plans.PLANS) == ["free", "pro", "max", "ultra"]
    assert plans.DEFAULT_PLAN == "free"
    assert plans.plan_of({}) == "free" and plans.plan_of({"plan": "nonsense"}) == "free"
    assert plans.plan_of({"plan": "pro"}) == "pro"
    assert plans.plan_of({"plan": "partner"}) == "ultra"        # the old name


def test_prices():
    assert [plans.PLANS[p]["price"] for p in plans.PLANS] == ["$0", "$20 / month", "$80 / month", "$200 / month"]
    assert plans.PLANS["max"]["price_year"] == "$880 / year" and plans.PLANS["ultra"]["price_year"] == "$2,200 / year"


def test_bigger_plans_open_more_and_take_bigger_logs():
    sizes = [plans.PLANS[p]["max_upload_mb"] for p in plans.PLANS]
    assert sizes == [10, 50, 100, 200] and sizes[-1] == main.MAX_UPLOAD_MB
    opened = [set(plans.PLANS[p]["opens"]) for p in plans.PLANS]
    assert opened[0] == set() and opened[0] < opened[1] < opened[2] == opened[3] == set(plans.FEATURES)
    assert opened[2] - opened[1] == {"attackers"}                              # Max adds the Attackers page
    assert {"stages", "rules", "trusted", "download", "save"} <= opened[1]       # Pro


def test_only_free_has_a_monthly_number():
    assert [plans.PLANS[p]["per_month"] for p in plans.PLANS] == [10, None, None, None]


def test_month_boundaries():
    from datetime import datetime, timezone
    t = datetime(2026, 12, 20, 23, 0, tzinfo=timezone.utc).timestamp()
    assert plans.month_start(t) == datetime(2026, 12, 1, tzinfo=timezone.utc).timestamp()
    assert plans.next_month_start(t) == datetime(2027, 1, 1, tzinfo=timezone.utc).timestamp()   # December -> January
    t = datetime(2027, 3, 1, 0, 0, tzinfo=timezone.utc).timestamp()
    assert plans.month_start(t) == t


# ---------- Free: 10 analyses a calendar month ----------

def test_free_has_ten_analyses_a_month_then_402(client):
    set_plan(client, "free")
    for _ in range(10):
        assert investigate(client).status_code == 200
    r = investigate(client)
    assert r.status_code == 402
    assert r.json()["detail"] == "You've used your 10 free analyses this month. More on the 1st. Unlimited analyses (Pro) are coming soon."
    assert post_log(client, COMBINED).status_code == 402         # /analyze counts against the same number


def test_last_months_analyses_do_not_count(client):
    set_plan(client, "free")
    store, uid = get_auth().store, user_id()
    for _ in range(10):
        store.record_use(uid, at=plans.month_start() - 3600)       # last month, one hour before the 1st
    assert investigate(client).status_code == 200
    for _ in range(9):
        store.record_use(uid)                                     # this month: 1 + 9 = 10
    assert investigate(client).status_code == 402


def test_paid_plans_are_unlimited(client):
    store, uid = get_auth().store, user_id()
    for _ in range(50):
        store.record_use(uid)
    for p in ("pro", "max", "ultra"):
        set_plan(client, p)
        assert investigate(client, save=False).status_code == 200


def test_failed_analysis_is_not_counted(client):
    set_plan(client, "free")
    r = client.post("/investigate", files={"file": ("a.log", b"not a log line at all\n", "text/plain")})
    assert r.status_code == 400                                          # unknown format
    assert get_auth().store.uses_since(user_id(), 0) == 0


def test_number_holds_for_requests_at_the_same_moment(client):
    store, uid = get_auth().store, user_id()
    set_plan(client, "free")
    for _ in range(9):
        store.record_use(uid)
    passed = []

    def one():
        try:
            passed.append(plans.reserve_use(store, {"id": uid}))
        except Exception:
            pass

    threads = [threading.Thread(target=one) for _ in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(passed) == 1 and store.uses_since(uid, 0) == 10


# ---------- Free: nothing saved, the core report only ----------

def test_free_saves_nothing(client):
    set_plan(client, "free")
    r = investigate(client, save=True).json()
    assert r["saved"] is False and "id" not in r
    assert get_auth().store.count_investigations(user_id()) == 0


def test_paid_plans_save(client):
    set_plan(client, "pro")
    r = investigate(client).json()
    assert r["saved"] is True and r["id"]


def test_free_report_has_the_core_but_not_the_locked_parts(client):
    set_plan(client, "max")
    whole = investigate(client, save=False).json()
    set_plan(client, "free")
    free = investigate(client, save=False).json()
    assert set(free["locked"]) == {"stages", "rules", "download", "save", "fixes"}
    ref = full_session(whole)
    s = next(x for x in free["sessions"] if x["session"] == ref["session"])
    # the core is there, and the same as on Max
    for k in ("ip", "risk_level", "risk_score", "action", "attack_types", "reasons"):
        assert s[k] == ref[k]
    assert [t["label"] for t in s["timeline"]] == [t["label"] for t in ref["timeline"]]
    # the locked parts are not sent at all
    assert s["stage"] is None and s["stage_path"] == [] and s["steps"] == [] and s["next_steps"] == []
    assert s["waf_rules"] == [] and all(t["stage"] is None for t in s["timeline"])
    assert s["fixes"] == []


def _fix_titles(data):
    return {f["matches"][0]["title"] for s in data["sessions"] for f in s.get("fixes") or [] if f.get("matches")}


def test_how_to_fix_starts_at_pro(client):
    """Free gets no fix text anywhere in the answer, only how many fixes are ready; Pro and above get them all."""
    set_plan(client, "pro")
    pro = investigate(client, save=False).json()
    titles = _fix_titles(pro)
    assert titles and "fixes_count" not in pro and "fixes" not in pro["locked"]
    set_plan(client, "free")
    r = investigate(client, save=False)
    free = r.json()
    assert "fixes" in free["locked"] and free["fixes_count"] == len(titles)
    assert all(s["fixes"] == [] for s in free["sessions"])
    for t in titles:
        assert t not in r.text                                   # not hidden somewhere else in the JSON
    assert '"owasp"' not in r.text and '"similarity"' not in r.text


def test_saved_fixes_come_back_after_an_upgrade(client):
    set_plan(client, "max")
    inv = investigate(client).json()
    titles = _fix_titles(inv)
    assert titles
    set_plan(client, "free")
    r = client.get(f"/api/investigations/{inv['id']}")
    assert r.json()["fixes_count"] == len(titles) and not any(t in r.text for t in titles)
    exported = client.get("/api/account/export")
    assert exported.status_code == 200 and not any(t in exported.text for t in titles)
    set_plan(client, "pro")
    assert _fix_titles(client.get(f"/api/investigations/{inv['id']}").json()) == titles
    assert all(t in client.get("/api/account/export").text for t in titles)


def test_pro_gets_the_whole_report_and_every_rule_format(client):
    set_plan(client, "max")
    ref = full_session(investigate(client, save=False).json())
    assert any(r.startswith("SecRule") for r in ref["waf_rules"])
    set_plan(client, "pro")
    pro = investigate(client, save=False).json()
    s = next(x for x in pro["sessions"] if x["session"] == ref["session"])
    assert s["stage"] == ref["stage"] and s["next_steps"] == ref["next_steps"]
    assert s["waf_rules"] == ref["waf_rules"]                          # ModSecurity and Nginx lines
    assert pro["locked"] == []


def test_max_and_ultra_get_everything(client):
    for p in ("max", "ultra"):
        set_plan(client, p)
        assert investigate(client, save=False).json()["locked"] == []


def test_saved_result_is_kept_whole_and_shown_as_the_plan_allows(client):
    set_plan(client, "max")
    inv = investigate(client).json()
    set_plan(client, "pro")
    shown = client.get(f"/api/investigations/{inv['id']}").json()
    assert shown["locked"] == []
    set_plan(client, "free")
    assert set(client.get(f"/api/investigations/{inv['id']}").json()["locked"]) == {"stages", "rules", "download", "save", "fixes"}
    set_plan(client, "max")
    assert client.get(f"/api/investigations/{inv['id']}").json()["locked"] == []   # nothing was lost


def test_plan_does_not_change_detection(client):
    set_plan(client, "free")
    free = investigate(client, save=False).json()
    set_plan(client, "ultra")
    ultra = investigate(client, save=False).json()
    for s_free, s_ultra in zip(free["sessions"], ultra["sessions"]):
        for k in ("risk_level", "risk_score", "action", "behaviours", "attack_types"):
            assert s_free[k] == s_ultra[k]
        assert [(t["label"], t["attack_prob"], t["is_attack"]) for t in s_free["timeline"]] == \
               [(t["label"], t["attack_prob"], t["is_attack"]) for t in s_ultra["timeline"]]


# ---------- log size ----------

def test_free_plan_file_size(client, monkeypatch):
    set_plan(client, "free")
    monkeypatch.setitem(plans.PLANS["free"], "max_upload_mb", 0)     # 0 MB: any real file is too big
    r = investigate(client)
    assert r.status_code == 413 and "Free plan" in r.json()["detail"]
    assert get_auth().store.uses_since(user_id(), 0) == 0            # a refused file is not counted


# ---------- trusted list and the Attackers summary ----------

def test_trusted_list_is_pro_and_above(client):
    set_plan(client, "free")
    r = client.post("/api/trusted", json={"address": "10.0.0.7"})
    assert r.status_code == 402 and "Pro plan" in r.json()["detail"]
    set_plan(client, "pro")
    assert client.post("/api/trusted", json={"address": "10.0.0.7"}).status_code == 201


def test_cross_log_attackers_are_max_and_above(client):
    set_plan(client, "pro")
    investigate(client)
    pro = client.get("/api/stats").json()
    assert pro["top_attackers"] == [] and pro["locked"] == ["attackers"]
    set_plan(client, "max")
    assert client.get("/api/stats").json()["top_attackers"]


# ---------- fair use: slowed down, never refused ----------

def test_busy_account_is_slowed_down_not_refused(client, monkeypatch, caplog):
    set_plan(client, "max")
    monkeypatch.setattr(main, "FAIR_PER_MINUTE", 1)
    monkeypatch.setattr(main, "FAIR_DELAY", 0.01)
    for _ in range(3):
        assert investigate(client, save=False).status_code == 200
    assert "[fair-use]" in caplog.text


# ---------- API ----------

def test_plans_list_is_public(client):
    main.app.dependency_overrides.pop(main.require_user, None)
    r = client.get("/api/plans")
    assert r.status_code == 200 and [p["id"] for p in r.json()["plans"]] == ["free", "pro", "max", "ultra"]


def test_my_plan_shows_what_is_left(client):
    set_plan(client, "free")
    investigate(client)
    investigate(client)
    r = client.get("/api/plan").json()
    assert r["plan"] == "free" and r["max_upload_mb"] == 10 and r["opens"] == []
    a = r["usage"]["analyses"]
    assert (a["used"], a["limit"], a["left"]) == (2, 10, 8) and a["resets_at"] == plans.next_month_start()
    set_plan(client, "pro")
    assert client.get("/api/plan").json()["usage"]["analyses"]["limit"] is None


def test_me_has_plan(client):
    set_plan(client, "pro")
    assert client.get("/me").json()["plan"] == "pro"


# ---------- database and command line ----------

def test_new_accounts_start_free():
    s = Store(":memory:")
    uid = s.add_user("new", make_record("x" * 12), email="new@example.com", status="active")
    assert s.user_by_id(uid)["plan"] == "free"


def test_old_database_accounts_become_pro(tmp_path):
    path = tmp_path / "old.db"
    db = sqlite3.connect(path)
    db.executescript(
        "CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE COLLATE NOCASE, "
        "email TEXT, password TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending', totp_secret TEXT NOT NULL, "
        "totp_confirmed INTEGER NOT NULL DEFAULT 0, totp_last_step INTEGER NOT NULL DEFAULT 0, "
        "created_at REAL NOT NULL, last_login REAL);"
        "INSERT INTO users (username, email, password, status, totp_secret, created_at) "
        "VALUES ('old', 'old@example.com', '{}', 'active', '', 0);"
    )
    db.commit()
    db.close()
    s = Store(path)
    assert s.user_by_name("old")["plan"] == "pro"
    uid = s.add_user("later", make_record("x" * 12), email="later@example.com", status="active")
    assert s.user_by_id(uid)["plan"] == "free"
    assert Store(path).user_by_name("old")["plan"] == "pro"     # opening again changes nothing


def test_partner_accounts_become_ultra(tmp_path):
    path = tmp_path / "p.db"
    s = Store(path)
    uid = s.add_user("shop", make_record("x" * 12), email="shop@example.com", status="active")
    s._exec("UPDATE users SET plan = 'partner' WHERE id = ?", (uid,))
    assert Store(path).user_by_id(uid)["plan"] == "ultra"


def test_cli_set_plan(tmp_path, monkeypatch):
    path = tmp_path / "cli.db"
    monkeypatch.setattr("backend.app.auth.Store", lambda: Store(path))
    s = Store(path)
    s.add_user("shop", make_record("x" * 12), email="shop@example.com", status="active")
    for p in ("pro", "max", "ultra", "free"):
        assert auth_cli(["set-plan", "shop", p]) == 0
        assert Store(path).user_by_name("shop")["plan"] == p
    with pytest.raises(SystemExit):
        auth_cli(["set-plan", "shop", "partner"])
    assert auth_cli(["set-plan", "SHOP@example.com", "Max"]) == 0  # e-mail and any case work
    assert Store(path).user_by_name("shop")["plan"] == "max"


# ---------- pricing cards and priority ----------

def test_every_card_has_six_lines_and_the_page_shows_them():
    import html
    page = (Path(__file__).resolve().parents[1] / "frontend" / "index.html").read_text(encoding="utf-8")
    for p in plans.PLANS.values():
        assert len(p["features"]) == 6
        assert f"<p class=\"plan-for\">{p['for']}</p>" in page
        for f in p["features"]:
            assert f"<li>{html.escape(f).replace('&#x27;', '&rsquo;')}</li>" in page, f
    assert "Mansoura" not in page


def test_waiting_logs_of_higher_plans_go_first():
    import asyncio
    jobs = main._Jobs()
    assert jobs.try_start(1) and jobs.try_start(2)          # the server is full (MAX_JOBS = 2)
    order = []

    async def wait(user, prio):
        await jobs.start_when_free(user, wait=5, priority=prio)
        order.append(user)

    async def scenario():
        low = asyncio.create_task(wait(10, 0))                 # Free/Pro, waiting first
        await asyncio.sleep(0.05)
        high = asyncio.create_task(wait(20, plans.PRIORITY["ultra"]))
        await asyncio.sleep(0.05)
        jobs.end(1)                                            # one place frees up
        await asyncio.sleep(0.6)
        assert order == [20]                                   # Ultra took it, though Free/Pro waited longer
        jobs.end(2)
        await asyncio.wait_for(low, 2)
        await high
    asyncio.run(scenario())
    assert order == [20, 10]


def test_priority_of_plans():
    assert plans.PRIORITY == {"ultra": 2, "max": 1}


def test_server_limit_lowers_every_plan_but_never_raises_it(client, monkeypatch):
    # AAI_MAX_UPLOAD_MB on a small server: Ultra's 200 MB becomes the server's 50, Free's 10 stays 10.
    monkeypatch.setattr(main, "MAX_UPLOAD_MB", 50)
    set_plan(client, "ultra")
    assert client.get("/api/plan").json()["max_upload_mb"] == 50
    assert {p["id"]: p["max_upload_mb"] for p in client.get("/api/plans").json()["plans"]}["ultra"] == 200
    set_plan(client, "free")
    assert client.get("/api/plan").json()["max_upload_mb"] == 10
