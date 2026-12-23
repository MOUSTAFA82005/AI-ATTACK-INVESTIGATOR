"""Subscription plans (Free / Pro / Max / Ultra): what each plan opens, and its largest log.

Paid plans are never limited by time: no "logs per hour" or "per week", so an account under attack can always
analyse its next log. Free is for trying TALON: 10 analyses per calendar month (UTC), counted again from the 1st.
Plans differ in what the report shows and keeps:

- Free: try it, 10 analyses a month. The core report (which requests are attacks, their type, the attackers in this log).
  How to fix them starts at Pro: Free gets only the number of fixes ready.
  Nothing is saved.
- Pro: the full report for one site (how to fix every attack, stages, steps and the likely next step, block rules in every format, the trusted
  list, download as JSON) and unlimited saved investigations.
- Max: everything, including the Attackers page across all logs.
- Ultra: everything in Max, the largest logs, and the support terms on the pricing page.

The server enforces the plan (gate() below removes what a plan does not open from every result it sends), so a
locked part cannot be read through the API either. Detection never depends on the plan: every plan runs the
same models with the same thresholds, and the full result is what is saved.

Fair use instead of limits: a very busy account is slowed down and the server log gets an alert, but no log is
refused (main._counted). There is no payment here: an administrator changes a plan on the server
(python -m backend.app.auth set-plan <account> pro).
"""

import copy
import threading
import time
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException

from backend.app.auth import get_auth, require_user

# What a plan can open. Each name is one part of the product:
#   stages      attack stage, stage path, steps seen and the likely next step (per visitor and per request)
#   rules       block rules in every format: the WAF rules of each visitor (ModSecurity and Nginx), the log's
#               block list (Nginx, Apache, iptables, plain list) and a campaign's deny lines
#   trusted     the trusted-address list
#   download    "Save as JSON" of one investigation
#   save        saved investigations (History, Home, Search)
#   attackers   the Attackers page: one attacker followed across all saved logs, with its block list
#   fixes       how to fix each attack: the knowledge-base matches (title, OWASP/CWE, steps, similarity)
FEATURES = ("stages", "rules", "trusted", "download", "save", "attackers", "fixes")
_PRO = ("stages", "rules", "trusted", "download", "save", "fixes")
_ALL = FEATURES

PLANS = {
    "free": {
        "name": "Free",
        "price": "$0",
        "price_year": None,
        "for": "Try TALON on your own site",
        "max_upload_mb": 10,
        "per_month": 10,
        "opens": (),
        "features": ["10 analyses a month", "Logs up to 10 MB", "Attack requests and types", "Attackers in this log", "Alerts and account safety", "Reports are not saved"],
    },
    "pro": {
        "name": "Pro",
        "price": "$20 / month",
        "price_year": "$220 / year",
        "for": "The full report for one website",
        "max_upload_mb": 50,
        "per_month": None,
        "opens": _PRO,
        "features": ["Unlimited analyses", "Logs up to 50 MB", "How to fix every attack", "Attack stages and next step", "Block rules for all servers", "Saved reports, trusted IPs, JSON"],
    },
    "max": {
        "name": "Max",
        "price": "$80 / month",
        "price_year": "$880 / year",
        "for": "Everything open",
        "max_upload_mb": 100,
        "per_month": None,
        "opens": _ALL,
        "features": ["Everything in Pro", "Logs up to 100 MB", "Attackers across all logs", "Each attacker's history", "Faster when server is busy", "Priority support"],
    },
    "ultra": {
        "name": "Ultra",
        "price": "$200 / month",
        "price_year": "$2,200 / year",
        "for": "For agencies and many sites",
        "max_upload_mb": 200,
        "per_month": None,
        "opens": _ALL,
        "features": ["Everything in Max", "The largest logs", "First in line when busy", "Priority support", "20% off for your clients", "Early access to new models"],
    },
}
DEFAULT_PLAN = "free"
OLD_NAMES = {"partner": "ultra"}   # plans that were renamed; the database is migrated too (db.Store)
NEEDS = {f: next(p for p in PLANS if f in PLANS[p]["opens"]) for f in FEATURES}   # cheapest plan that opens f
LABEL = {"stages": "Attack stages", "rules": "Block rules",
         "trusted": "Trusted addresses", "download": "Download as JSON", "save": "Saving investigations",
         "attackers": "The Attackers page", "fixes": "How to fix"}

router = APIRouter()


def plan_of(user):
    """The plan id of an account (renamed plans map to their new name; unknown or missing values count as Free)."""
    plan = (user or {}).get("plan") or DEFAULT_PLAN
    plan = OLD_NAMES.get(plan, plan)
    return plan if plan in PLANS else DEFAULT_PLAN


def account_plan(user):
    """The plan of a logged-in account, read from the database (the session only holds id, name and e-mail)."""
    row = get_auth().store.user_by_id(user["id"]) if user and user.get("id") is not None else None
    return plan_of(row or user)


def opens(plan_id, feature):
    return feature in PLANS[plan_of({"plan": plan_id})]["opens"]


def can(user, feature):
    return opens(account_plan(user), feature)


def upgrade_text(feature):
    return f"{LABEL[feature]}: on the {PLANS[NEEDS[feature]]['name']} plan and above. Paid plans are coming soon."


def require(user, feature):
    """402 Payment Required when the account's plan does not open `feature`."""
    if not can(user, feature):
        raise HTTPException(402, upgrade_text(feature))


def month_start(now=None):
    """Unix time of the first moment of this calendar month (UTC)."""
    d = datetime.fromtimestamp(time.time() if now is None else now, timezone.utc)
    return datetime(d.year, d.month, 1, tzinfo=timezone.utc).timestamp()


def next_month_start(now=None):
    d = datetime.fromtimestamp(month_start(now), timezone.utc)
    return datetime(d.year + d.month // 12, d.month % 12 + 1, 1, tzinfo=timezone.utc).timestamp()


def free_use(store, user, now=None):
    """Analyses this calendar month (every analysis counts, on any plan), the plan's monthly number
    (None = unlimited), how many are left, and when the count starts again (the 1st, UTC)."""
    limit = PLANS[account_plan(user)]["per_month"]
    used = store.uses_since(user["id"], month_start(now))
    return {"used": used, "limit": limit, "left": None if limit is None else max(0, limit - used),
            "resets_at": next_month_start(now)}


def out_of_analyses_text(limit):
    return f"You've used your {limit} free analyses this month. More on the 1st. Unlimited analyses (Pro) are coming soon."


def check_left(store, user):
    """402 when a plan with a monthly number of analyses (Free) has used them all."""
    m = free_use(store, user)
    if m["limit"] is not None and m["used"] >= m["limit"]:
        raise HTTPException(402, out_of_analyses_text(m["limit"]))


_reserve_lock = threading.Lock()


def reserve_use(store, user):
    """Checks Free's monthly number and counts the log in one step, so requests sent at the same moment cannot all pass
    the check before any of them is counted. Returns the use id; give it back with give_back() when the
    analysis fails (a log that was not analysed does not count)."""
    with _reserve_lock:
        check_left(store, user)
        return store.record_use(user["id"])


def give_back(store, user, use_id):
    store.remove_use(use_id)


PRIORITY = {"ultra": 2, "max": 1}   # when logs wait for a place on a busy server (main._Jobs), higher goes first


def priority(user):
    return PRIORITY.get(account_plan(user), 0)


def upload_limit_mb(user, server_mb):
    return min(PLANS[account_plan(user)]["max_upload_mb"], server_mb)


def gate(result, plan_id):
    """A copy of an investigation result with the parts the plan does not open taken out. `locked` lists them
    (for the page's Upgrade boxes). Detection fields (labels, scores, risk, action, attack types, reasons) are
    never touched. Without "fixes" the fix texts are removed and only `fixes_count` is sent (for the locked view)."""
    plan_id = plan_of({"plan": plan_id})
    has = PLANS[plan_id]["opens"]
    # Copied whole only when something is taken out: a big report on a full plan is not doubled in memory.
    out = dict(result) if set(FEATURES) - {"attackers"} <= set(has) else copy.deepcopy(result)
    out["plan"] = plan_id
    out["locked"] = [f for f in ("stages", "rules", "download", "save", "fixes") if f not in has]
    if "fixes" not in has:
        out["fixes_count"] = fixes_count(out)
        strip_fixes(out)
    for s in out.get("sessions", []):
        if "stages" not in has:
            s["stage"], s["stage_path"], s["steps"], s["next_steps"] = None, [], [], []
            for t in s.get("timeline", []):
                t["stage"] = None
        if "rules" not in has:
            s["waf_rules"] = []
    return out


def fixes_count(result):
    """How many different fixes a result holds (one per knowledge-base title, as the Fixes tab lists them)."""
    titles = set()
    for s in result.get("sessions", []):
        for f in s.get("fixes") or []:
            m = (f.get("matches") or [None])[0]
            if m and m.get("title"):
                titles.add(m["title"])
    return len(titles)


def strip_fixes(result):
    """Take every fix text out of a result, in place (plans without "fixes")."""
    for s in result.get("sessions", []):
        s["fixes"] = []
    return result


def plan_info(pid):
    p = PLANS[pid]
    return {"id": pid, **{k: v for k, v in p.items() if k != "opens"}, "opens": list(p["opens"])}


@router.get("/api/plans")
def plans():
    """The plans, for the pricing page (no login needed: it is public information)."""
    return {"default": DEFAULT_PLAN, "plans": [plan_info(k) for k in PLANS]}


@router.get("/api/plan")
def my_plan(user=Depends(require_user)):
    store = get_auth().store
    pid = plan_of(store.user_by_id(user["id"]))
    info = plan_info(pid)
    from backend.app.main import MAX_UPLOAD_MB   # the server's own limit, which may be lower than the plan's
    info["max_upload_mb"] = min(info["max_upload_mb"], MAX_UPLOAD_MB)
    return {"plan": pid, **info,
            "usage": {"saved": store.count_investigations(user["id"]), "analyses": free_use(store, user)}}
