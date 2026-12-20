"""Subscription plans (Free / Pro / Partner) and their usage limits.

Every account has a plan, and the server enforces the plan's limits on uploads. Like the usage limits of
AI assistants, every plan has limits, Pro included, and they refill over time instead of once a month:

- a short window: a number of logs per 5-hour window;
- a weekly window: a number of logs per 7-day window.

Both windows work like a chat assistant's usage limit: the first log starts the window, every log in it counts,
and when the window ends (5 hours or 7 days after that first log) the whole count goes back to zero at once.
The next log after that starts a new window. The API tells the user when the current window resets.

There is no payment here: an administrator changes a plan on the server
(python -m backend.app.auth set-plan <account> pro). Detection never depends on the plan: every plan runs
the same models with the same thresholds.
"""

import threading
import time

from fastapi import APIRouter, Depends, HTTPException

from backend.app.auth import get_auth, require_user

HOUR, DAY = 3600, 86400
# (id, length in seconds, plan key with the limit, label shown to the user)
WINDOWS = [
    ("session", 5 * HOUR, "logs_per_5h", "5 hours"),
    ("week", 7 * DAY, "logs_per_week", "week"),
]

# max_upload_mb never goes above the server's own limit (main.MAX_UPLOAD_MB), max_saved never above MAX_SAVED.
PLANS = {
    "free": {
        "name": "Free",
        "price": "$0 / month",
        "for": "Try TALON on your own logs",
        "logs_per_5h": 5,
        "logs_per_week": 20,
        "max_upload_mb": 5,
        "max_saved": 10,
        "features": ["Full investigation report", "All detection models", "Fixes and block rules"],
    },
    "pro": {
        "name": "Pro",
        "price": "$20 / month",
        "for": "One website that wants every log checked",
        "logs_per_5h": 30,
        "logs_per_week": 150,
        "max_upload_mb": 50,
        "max_saved": 500,
        "features": ["6x the logs of Free", "Logs up to 50 MB", "Saved cases and attackers list",
                     "Ready block lists"],
    },
    "partner": {
        "name": "Partner",
        "price": "$100 / month",
        "for": "Hosting companies, agencies and universities",
        "logs_per_5h": 100,
        "logs_per_week": 500,
        "max_upload_mb": 50,
        "max_saved": 500,
        "features": ["About 3x the logs of Pro", "For teams that check logs from many sites"],
    },
}
DEFAULT_PLAN = "free"
UPGRADE = "Upgrade to Pro on the Account page."

router = APIRouter()


def plan_of(user):
    """The plan id of an account (unknown or missing values count as the default plan)."""
    plan = (user or {}).get("plan") or DEFAULT_PLAN
    return plan if plan in PLANS else DEFAULT_PLAN


def account_plan(user):
    """The plan of a logged-in account, read from the database (the session only holds id, name and e-mail)."""
    row = get_auth().store.user_by_id(user["id"]) if user and user.get("id") is not None else None
    return plan_of(row or user)


def wait_text(seconds):
    """'2 h 14 min', '3 days 4 h', 'less than a minute'."""
    s = max(0, int(seconds))
    d, h, m = s // DAY, s % DAY // HOUR, s % HOUR // 60
    if d:
        return f"{d} day{'s' if d > 1 else ''}" + (f" {h} h" if h else "")
    if h:
        return f"{h} h" + (f" {m} min" if m else "")
    return f"{m} min" if m else "less than a minute"


def _active_start(store, user_id, wid, length, now):
    """Start of the window that is running now, or None when no window is running (count is zero)."""
    start = store.window_start(user_id, wid)
    return start if start is not None and now < start + length else None


def windows(store, user, now=None):
    """Use of every window: how many logs, the limit, and when the window resets (if one is running).
    `frees_at` / `frees_in` = the reset time: the whole count goes back to zero then."""
    now = time.time() if now is None else now
    plan = PLANS[account_plan(user)]
    out = []
    for wid, length, key, label in WINDOWS:
        start = _active_start(store, user["id"], wid, length, now)
        used = store.uses_since(user["id"], start) if start is not None else 0
        frees_at = start + length if start is not None else None
        out.append({
            "id": wid, "label": label, "used": used, "limit": plan[key],
            "frees_at": frees_at, "frees_in": wait_text(frees_at - now) if frees_at else None,
        })
    return out


def check_can_upload(store, user, now=None):
    """Refuses (429) an upload when a usage window of the account's plan is full, and says when it frees up."""
    pid = account_plan(user)
    plan = PLANS[pid]
    for w in windows(store, user, now):
        if w["used"] >= w["limit"]:
            more = f" {UPGRADE}" if pid == "free" else ""
            raise HTTPException(
                429,
                f"You reached your {plan['name']} plan limit of {w['limit']} logs per {w['label']}. "
                f"You can upload again in {w['frees_in']}.{more}",
            )


_reserve_lock = threading.Lock()


def reserve_use(store, user):
    """Checks the limits and counts the log in one step, so requests sent at the same moment cannot all pass
    the check before any of them is counted. Returns the use id; give it back with store.remove_use() when the
    analysis fails (a log that was not analysed does not count)."""
    with _reserve_lock:
        now = time.time()
        check_can_upload(store, user, now)
        for wid, length, _key, _label in WINDOWS:
            if _active_start(store, user["id"], wid, length, now) is None:
                store.start_window(user["id"], wid, now)     # this log starts a new window
        return store.record_use(user["id"], at=now)


def upload_limit_mb(user, server_mb):
    return min(PLANS[account_plan(user)]["max_upload_mb"], server_mb)


def saved_limit(user, server_max):
    return min(PLANS[account_plan(user)]["max_saved"], server_max)


@router.get("/api/plans")
def plans():
    """The plans, for the pricing page (no login needed: it is public information)."""
    return {"default": DEFAULT_PLAN, "plans": [{"id": k, **v} for k, v in PLANS.items()]}


@router.get("/api/plan")
def my_plan(user=Depends(require_user)):
    store = get_auth().store
    u = store.user_by_id(user["id"])
    pid = plan_of(u)
    return {"plan": pid, **PLANS[pid],
            "usage": {"windows": windows(store, u), "saved": store.count_investigations(user["id"])}}
