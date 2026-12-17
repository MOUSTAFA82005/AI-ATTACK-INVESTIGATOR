"""Plans (Free / Pro / Partner): the limits the server enforces, the plan API and the database migration.

Detection itself never depends on the plan; these tests only check limits and bookkeeping.
"""
import sqlite3
import sys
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
    uid = user_id()
    get_auth().store.update_user(uid, plan=plan)
    main.app.dependency_overrides[main.require_user] = lambda: {"id": uid, "username": "tester", "plan": plan}


def investigate(client, text=COMBINED, save=True):
    return client.post(f"/investigate?save={'true' if save else 'false'}",
                       files={"file": ("a.log", text.encode(), "text/plain")})


# ---------- the plans themselves ----------

def test_three_plans_free_is_default():
    assert list(plans.PLANS) == ["free", "pro", "partner"]
    assert plans.DEFAULT_PLAN == "free"
    assert plans.plan_of({}) == "free" and plans.plan_of({"plan": "nonsense"}) == "free"
    assert plans.plan_of({"plan": "pro"}) == "pro"


def test_every_plan_has_limits_and_bigger_plans_get_more():
    free, pro, partner = (plans.PLANS[p] for p in ("free", "pro", "partner"))
    for p in (free, pro, partner):
        assert p["logs_per_5h"] > 0 and p["logs_per_week"] > p["logs_per_5h"]       # Pro has limits too
        assert p["max_upload_mb"] <= main.MAX_UPLOAD_MB and p["max_saved"] <= main.MAX_SAVED
    assert free["logs_per_5h"] < pro["logs_per_5h"] < partner["logs_per_5h"]
    assert free["logs_per_week"] < pro["logs_per_week"] < partner["logs_per_week"]


def test_wait_text():
    assert plans.wait_text(30) == "less than a minute"
    assert plans.wait_text(14 * 60) == "14 min"
    assert plans.wait_text(2 * 3600 + 14 * 60) == "2 h 14 min"
    assert plans.wait_text(3 * 86400 + 4 * 3600) == "3 days 4 h"


def use(store, uid, at=None):
    """Counts one log the way an upload does: it starts any window that is not running at that time."""
    at = time.time() if at is None else at
    for wid, length, _k, _l in plans.WINDOWS:
        start = store.window_start(uid, wid)
        if start is None or at >= start + length:
            store.start_window(uid, wid, at)
    return store.record_use(uid, at=at)


# ---------- limits on upload ----------

def test_free_plan_stops_when_the_5_hour_window_is_full(client):
    set_plan(client, "free")
    for _ in range(plans.PLANS["free"]["logs_per_5h"]):
        assert investigate(client, save=False).status_code == 200
    r = investigate(client, save=False)
    assert r.status_code == 429
    assert "per 5 hours" in r.json()["detail"] and "again in" in r.json()["detail"] and "Upgrade to Pro" in r.json()["detail"]
    assert post_log(client, COMBINED).status_code == 429      # /analyze counts against the same limit


def test_window_frees_up_as_old_uses_age_out(client):
    set_plan(client, "free")
    store, uid = get_auth().store, user_id()
    for _ in range(plans.PLANS["free"]["logs_per_5h"]):
        use(store, uid, at=time.time() - 5 * 3600 - 60)   # just over 5 hours ago: out of the short window
    assert investigate(client, save=False).status_code == 200


def test_weekly_limit(client):
    set_plan(client, "free")
    store, uid = get_auth().store, user_id()
    for _ in range(plans.PLANS["free"]["logs_per_week"]):
        use(store, uid, at=time.time() - 2 * 86400)        # two days ago: counts for the week only
    r = investigate(client, save=False)
    assert r.status_code == 429 and "per week" in r.json()["detail"]


def test_pro_has_limits_too(client):
    set_plan(client, "pro")
    store, uid = get_auth().store, user_id()
    for _ in range(plans.PLANS["free"]["logs_per_5h"] + 1):     # more than Free allows: Pro still fine
        use(store, uid)
    assert investigate(client, save=False).status_code == 200
    for _ in range(plans.PLANS["pro"]["logs_per_5h"]):
        use(store, uid)
    r = investigate(client, save=False)
    assert r.status_code == 429 and "Pro plan" in r.json()["detail"] and "Upgrade" not in r.json()["detail"]


def test_plan_comes_from_the_database(client):
    # The real session holds only id, name and e-mail: the plan must be read from the account.
    store = get_auth().store
    uid = user_id()
    store.update_user(uid, plan="partner")
    assert plans.account_plan({"id": uid, "username": "tester", "email": None}) == "partner"


def test_analyze_counts_as_one_log(client):
    set_plan(client, "free")
    assert post_log(client, COMBINED).status_code == 200
    assert get_auth().store.uses_since(user_id(), time.time() - 3600) == 1


def test_free_plan_file_size(client, monkeypatch):
    set_plan(client, "free")
    monkeypatch.setitem(plans.PLANS["free"], "max_upload_mb", 0)     # 0 MB: any real file is too big
    r = investigate(client)
    assert r.status_code == 413 and "Free plan" in r.json()["detail"]


def test_free_plan_saved_cases(client, monkeypatch):
    set_plan(client, "free")
    monkeypatch.setitem(plans.PLANS["free"], "max_saved", 1)
    assert investigate(client).status_code == 200
    r = investigate(client)
    assert r.status_code == 409 and "Free plan" in r.json()["detail"]
    assert investigate(client, save=False).status_code == 200          # not saving still works


def test_refused_upload_is_not_counted(client):
    set_plan(client, "free")
    store, uid = get_auth().store, user_id()
    limit = plans.PLANS["free"]["logs_per_5h"]
    for _ in range(limit):
        use(store, uid)
    investigate(client)
    assert store.uses_since(uid, time.time() - 3600) == limit


def test_failed_analysis_gives_the_use_back(client):
    set_plan(client, "free")
    r = client.post("/investigate?save=false", files={"file": ("a.log", b"not a log line at all\n", "text/plain")})
    assert r.status_code == 400                                          # unknown format
    assert get_auth().store.uses_since(user_id(), time.time() - 3600) == 0


def test_limit_holds_for_requests_at_the_same_moment(client):
    # Check and count happen in one step: many threads at once can never pass the limit.
    import threading
    set_plan(client, "free")
    store, uid = get_auth().store, user_id()
    limit = plans.PLANS["free"]["logs_per_5h"]
    for _ in range(limit - 1):
        use(store, uid)
    user = {"id": uid}
    passed = []

    def one():
        try:
            passed.append(plans.reserve_use(store, user))
        except Exception:
            pass

    threads = [threading.Thread(target=one) for _ in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(passed) == 1 and store.uses_since(uid, time.time() - 3600) == limit


def test_old_usage_rows_are_dropped(client):
    store, uid = get_auth().store, user_id()
    use(store, uid, at=time.time() - 30 * 86400)
    use(store, uid)        # recording a new use drops rows no window counts any more
    assert store.uses_since(uid, 0) == 1


def test_plan_does_not_change_detection(client):
    set_plan(client, "free")
    free = investigate(client, save=False).json()
    set_plan(client, "partner")
    partner = investigate(client, save=False).json()
    for r in (free, partner):
        r.pop("seconds", None)
    assert free == partner


# ---------- API ----------

def test_plans_list_is_public(client):
    main.app.dependency_overrides.pop(main.require_user, None)
    r = client.get("/api/plans")
    assert r.status_code == 200 and [p["id"] for p in r.json()["plans"]] == ["free", "pro", "partner"]


def test_my_plan_shows_usage(client):
    set_plan(client, "free")
    investigate(client)
    r = client.get("/api/plan").json()
    assert r["plan"] == "free" and r["logs_per_5h"] == 5 and r["logs_per_week"] == 20
    session, week = r["usage"]["windows"]
    assert (session["id"], session["used"], session["limit"]) == ("session", 1, 5)
    assert (week["id"], week["used"], week["limit"]) == ("week", 1, 20)
    assert session["frees_at"] and session["frees_in"] and r["usage"]["saved"] == 1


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


def test_cli_set_plan(tmp_path, monkeypatch, capsys):
    path = tmp_path / "cli.db"
    monkeypatch.setattr("backend.app.auth.Store", lambda: Store(path))
    s = Store(path)
    s.add_user("shop", make_record("x" * 12), email="shop@example.com", status="active")
    assert auth_cli(["set-plan", "shop", "partner"]) == 0
    assert Store(path).user_by_name("shop")["plan"] == "partner"
    with pytest.raises(SystemExit):
        auth_cli(["set-plan", "shop", "gold"])


# ---------- fixed windows (reset all at once, like a chat assistant's usage limit) ----------

def test_first_log_starts_the_window_and_it_resets_all_at_once(client):
    set_plan(client, "free")
    store, uid = get_auth().store, user_id()
    assert investigate(client, save=False).status_code == 200
    start = store.window_start(uid, "session")
    assert start is not None and abs(start - time.time()) < 60
    session = client.get("/api/plan").json()["usage"]["windows"][0]
    assert session["used"] == 1 and abs(session["frees_at"] - (start + 5 * 3600)) < 1


def test_logs_late_in_the_window_do_not_carry_over(client):
    set_plan(client, "free")
    store, uid = get_auth().store, user_id()
    start = time.time() - 4 * 3600                      # window started 4 hours ago
    store.start_window(uid, "session", start)
    store.start_window(uid, "week", start)
    for _ in range(plans.PLANS["free"]["logs_per_5h"]):
        use(store, uid, at=time.time() - 60)      # all used a minute ago: window full
    assert investigate(client, save=False).status_code == 429
    # One hour later the window (started 5 hours ago) resets fully, although those logs are only 1 hour old.
    store.start_window(uid, "session", start - 3600)
    assert investigate(client, save=False).status_code == 200
    session = client.get("/api/plan").json()["usage"]["windows"][0]
    assert session["used"] == 1                          # the new window counts only the new log
    assert store.window_start(uid, "session") > start   # and it started with that log


def test_no_window_means_zero_used(client):
    set_plan(client, "free")
    session, week = client.get("/api/plan").json()["usage"]["windows"]
    assert session["used"] == week["used"] == 0 and session["frees_in"] is None
