"""
Session layer: looks at what one client (IP) does over time.

Some attacks look normal one request at a time:
- brute force:    many failed logins (fast, slow, or one password on many accounts)
- ID enumeration: the same resource asked for with many different IDs
- scanning:       many probes for files/pages that should not be public

The per-request model cannot see these, so here we group requests per IP into
sessions and apply simple, explainable rules, then give every session a risk
score with the reasons behind it.

Thresholds were chosen on run3 and run4 (development data). Normal users there
include people who mistype their password once or twice, open a few product
IDs, and hit a missing page, so the thresholds sit above those.

Sites differ in how a login and an ID look, so both are read in a general way
(checked on the DVWA dev run too):
- a login attempt is a POST to a login-like path, or any request that sends a
  password field (some sites log in with GET and always answer 200)
- an ID is a number in the path (/api/Users/42) or in a query parameter (?id=42)
- a missing page is a 404, or a 200 that is the site's catch-all page (same
  answer size for many different paths), for sites that never answer 404

v5 (checked on a real shop log, zanbil): pictures, scripts and styles, and paging or
cache-busting numbers, are not object IDs; a scan needs its not-found answers to be at
least 10% of the session (crawlers meet dead links too); pages are compared by shape;
a session whose user agent is a search-engine crawler counts its page reading as low
risk (never hidden: the user agent can be faked, and its attack payloads still count).
"""

import json
import re
import zlib
from collections import Counter
from urllib.parse import parse_qsl

import pandas as pd

from ml.features import is_probe_path
from ml import graphql
from ml.webshell import web_shell_rows

SESSION_GAP = pd.Timedelta(minutes=30)  # a new session starts after 30 min of silence

LOGIN_PATH = re.compile(r"login|signin|sign-in|logon|auth|session|token", re.I)
MIN_FAILED_LOGINS = 3  # normal users in run3: at most 2 failures
MIN_LOGIN_ATTEMPTS = 4  # on one login form, for sites that answer a failed login with 200/302;
# normal users in run3/run4 (both sites): at most 3, so 4 is the
# lowest value that flags nobody normal. 5 missed the slow brute
# force on DVWA, which sends only 3 to 5 attempts.
CLEAR_LOGIN_ATTEMPTS = 6  # below this (4-5 attempts, no clear failures) a session looks like a
# user who mistyped a few times, so it stays medium risk: a warning
# for the investigator, not a verdict
# Safety net under the learned behaviour model (dashboard only, analyze_sessions(failed_login_rule=True)): the
# model misses some steady password guessing, e.g. 45 refused logins 5 s apart with answers of different sizes.
# Many refused logins (401/403) on one form with hardly any success need no model. People who mistype, and an
# office behind one address, get in after a try or two, so most of their attempts are not refused.
RULE_FAILED_LOGINS = 20
RULE_FAILED_SHARE = 0.8
# An app whose key ran out asks for a new one again and again, and is refused: not somebody guessing passwords.
_RENEWS_KEY = re.compile(r"token|session|refresh|renew", re.I)
MIN_IDS_PER_RESOURCE = 15  # normal users in run3: at most 4; leaves room for heavy shoppers
MIN_PROBES = 3  # requests for files like /.env, /.git, *.bak
MIN_NOT_FOUND = 10  # 404 answers (sites that return 404 for missing pages)
MIN_NOT_FOUND_SHARE = 0.10  # ... and at least this share of the session's requests: a crawler that
# reads thousands of real pages also meets some dead links (zanbil dev:
# search-engine bots at 1-7%); lab scanners are at 16% or more
MIN_SERVER_ERRORS = 3  # 5xx answers
MIN_COMMON_VISITS = 5  # a page opened this often by unflagged visitors is an ordinary page
CATCH_ALL_PATHS = 15  # a 200 answer of one size for this many different paths is the site's
# catch-all page ("not found" sent as 200, as single-page apps do);
# real pages of one size: at most 9 in the semicomplete log

_ID_SEGMENT = re.compile(r"/(\d+)(?=/|$)")
# Files the browser fetches by itself (pictures, scripts, styles, fonts). A shop page shows dozens
# of product pictures, so their numbers are not object IDs a visitor asks for.
_STATIC = re.compile(
    r"\.(jpe?g|png|gif|webp|svg|ico|bmp|css|js|map|woff2?|ttf|eot|mp4|webm|mp3)$"
    r"|/(images?|img|thumbs?|thumbnails?|static|assets|media|fonts?|css|js)(/|$)",
    re.I,
)
# Query parameters whose number is not an object: paging, sorting and cache-busting.
_NOT_ID_PARAMS = {
    "_",
    "page",
    "p",
    "pg",
    "offset",
    "start",
    "limit",
    "size",
    "per_page",
    "perpage",
    "sort",
    "order",
    "t",
    "ts",
    "v",
    "ver",
    "rnd",
    "rand",
    "cb",
}
_NUMBER = re.compile(r"\d+")
PASSWORD_FIELD = re.compile(r"pass|pwd", re.I)
# Search-engine crawlers say who they are in the user agent. They read thousands of pages and
# meet dead links, which looks like enumeration and scanning. The user agent can be faked, so a
# crawler is never hidden: its reading counts as low risk, and any attack payload still counts.
CRAWLER_AGENT = re.compile(
    r"googlebot|bingbot|msnbot|yandex(?:bot|images)|baiduspider|duckduckbot|applebot"
    r"|slurp|petalbot|seznambot|sogou",
    re.I,
)


def _id_of(path):
    """
    (resource, id) for a request that names an object by number, else (None, None).
    '/api/BasketItems/42'          -> ('/api/BasketItems/{id}', '42')
    '/vulnerabilities/sqli/?id=7'  -> ('/vulnerabilities/sqli/?id={id}', '7')
    """
    p, _, query = str(path or "").partition("?")
    if _STATIC.search(p):
        return None, None
    ids = _ID_SEGMENT.findall(p)
    if ids:
        return _ID_SEGMENT.sub("/{id}", p), "/".join(ids)
    for name, value in parse_qsl(query, keep_blank_values=True):
        if _NUMBER.fullmatch(value) and name.lower() not in _NOT_ID_PARAMS:
            return f"{p}?{name}={{id}}", value
    return None, None


def _shape(path):
    """Path without query, numbers -> {n}: /rest/basket/7 and /rest/basket/8 are one page."""
    return re.sub(r"\d+", "{n}", str(path or "").split("?", 1)[0])


def soft_not_found(d):
    """True for requests answered with the site's catch-all page: status 200 with a size
    that came back for >= CATCH_ALL_PATHS different pages, on a page that ordinary visitors
    (IPs with no model alarm) do not open often. Needs size; all False without it."""
    if "size" not in d:
        return pd.Series(False, index=d.index)
    size = pd.to_numeric(d["size"], errors="coerce").fillna(0)
    shape = d["path"].map(_shape)
    ok = (d["status"] == 200) & (size > 0)
    catch = set(shape[ok].groupby(size[ok]).nunique().loc[lambda n: n >= CATCH_ALL_PATHS].index)
    quiet_ip = ~d["pred"].astype(bool).groupby(d["ip"]).transform("any")
    seen = d[ok & quiet_ip].groupby(shape[ok & quiet_ip])["ip"].nunique()
    common = set(seen[seen >= MIN_COMMON_VISITS].index)
    return ok & size.isin(catch) & ~shape.isin(common)


def field_names(path, body=""):
    """Names of the fields a request sends, in the query string and in the body (form or JSON)."""
    query = str(path or "").partition("?")[2]
    names = [k for k, _ in parse_qsl(query, keep_blank_values=True)]
    b = str(body or "").strip()
    gql = graphql.field_names(b)
    if gql is not None:  # GraphQL: the query's argument names are its fields
        return names + gql
    if b.startswith("{"):
        try:
            obj = json.loads(b)
            names += list(obj) if isinstance(obj, dict) else []
        except (ValueError, RecursionError):
            pass
    elif "=" in b:
        names += [k for k, _ in parse_qsl(b, keep_blank_values=True)]
    return names


def is_login_attempt(method, path, body=""):
    path0 = str(path or "").split("?", 1)[0]
    if str(method).upper() == "POST" and LOGIN_PATH.search(path0):
        return True
    return any(PASSWORD_FIELD.search(n) for n in field_names(path, body))


def _is_probe(method, path):
    return is_probe_path(path)


# v10: one visitor = one IP + one user agent (when the log has user agents). Behind a proxy, a
# NAT or a company gateway, one IP carries many people; on the v9 sealed test, logs written behind a
# reverse proxy put all visitors of a site on 1-3 IPs and the session layer flagged 75-87% of normal
# requests there (results/final_v10/dev/SESSION_DIAG.md). A tool keeps one user agent, so it stays one
# visitor. A tool that changes its user agent on every request is split into many short visits
# (stated in the report as a limitation; v12 merges them back, see visitor_key).
SPLIT_BY_AGENT = True
_DIGITS = re.compile(r"\d+")
ROTATE_MIN_AGENTS = 4  # v12: at least this many agents on one IP ...
ROTATE_RATIO = 0.4  # ... and at least one new agent per 2.5 requests -> one visitor (the IP)


def visitor_key(df):
    """The visitor of each request: the IP, plus a short hash of the user agent when there is one."""
    ip = df["ip"].astype(str)
    if not SPLIT_BY_AGENT or "user_agent" not in df:
        return ip
    ua = df["user_agent"].fillna("").astype(str)
    # v10 Amendment 3: digits are removed first. Scanners such as nikto put a test number in
    # the user agent ("(Test:000123)"), which would make every request a new visitor.
    tag = ua.map(lambda u: format(zlib.crc32(_DIGITS.sub("", u).encode("utf-8", "replace")), "08x"))
    key = ip.where(ua.isin(["", "-"]), ip + "|" + tag)
    # v12: an IP that shows a new user agent every one or two requests is one tool that rotates its agent, not
    # many people (secrepo Nov 2026 dev: 14 HEAD requests /old /blog /wp /backup ... with 7 browser agents).
    # People behind one proxy each keep their agent for many requests, so their ratio stays low.
    agents = tag.groupby(ip).transform("nunique")
    count = ip.groupby(ip).transform("size")
    rotating = (agents >= ROTATE_MIN_AGENTS) & (agents >= ROTATE_RATIO * count)
    return key.where(~rotating, ip)


def add_session_ids(df):
    """Add `_visitor` and `session` columns: per visitor (IP + user agent), a new session after
    SESSION_GAP of silence."""
    d = df.copy()
    d["_visitor"] = visitor_key(d)
    d["_t"] = pd.to_datetime(d["timestamp"], utc=True, errors="coerce")
    d = d.sort_values(["_visitor", "_t"], kind="stable")
    new = d.groupby("_visitor")["_t"].diff().gt(SESSION_GAP).astype(int)
    d["session"] = d["_visitor"] + "#" + new.groupby(d["_visitor"]).cumsum().astype(str)
    return d


def _count(values):
    """{value: how often}, missing values left out, in sorted order (so the first of equal counts is always the same)."""
    counts = Counter(v for v in values if isinstance(v, str))
    return {k: counts[k] for k in sorted(counts)}


def _guesses_passwords(s, logins):
    """The failed-login rule on one session: the form that was refused again and again, or None."""
    tries = [i for i in logins if isinstance(s["_path0"][i], str) and not _RENEWS_KEY.search(s["_path0"][i])]
    if len(tries) < RULE_FAILED_LOGINS:
        return None
    total = _count(s["_path0"][i] for i in tries)
    refused = _count(s["_path0"][i] for i in tries if s["status"][i] in (401, 403))
    refused = {
        form: n for form, n in refused.items() if n >= RULE_FAILED_LOGINS and n / total[form] >= RULE_FAILED_SHARE
    }
    return max(refused, key=refused.get) if refused else None


def _session_columns(d):
    """The columns _one_session reads, as plain lists: a log can hold tens of thousands of short sessions, and a
    pandas operation on each of them costs far more than the work itself."""
    agents = d["user_agent"] if "user_agent" in d else pd.Series("", index=d.index)
    probe = [_is_probe(m, p) for m, p in zip(d["method"], d["path"])]
    cols = {c: d[c].tolist() for c in ("ip", "status", "pred", "_t", "_login", "_path0", "_res", "_id", "_soft404")}
    cols["_probe"] = probe
    cols["_crawler"] = agents.fillna("").astype(str).str.contains(CRAWLER_AGENT).tolist()
    if "known_probe" in d:
        cols["known_probe"] = d["known_probe"].tolist()
    return cols


def _one_session(s, learned=None, failed_login_rule=False):
    """s: {column: list} for the requests of one session, in time order (see _session_columns)."""
    status = s["status"]
    logins = [i for i, is_login in enumerate(s["_login"]) if is_login]
    per_form = _count(s["_path0"][i] for i in logins)
    n_failed, ok_after_fail = 0, False
    for i in logins:
        if status[i] in (401, 403):
            n_failed += 1
        elif n_failed and 200 <= status[i] <= 399:
            ok_after_fail = True  # a success after the first failure
    seen = {}
    for res, rid in zip(s["_res"], s["_id"]):
        if isinstance(res, str):
            seen.setdefault(res, set()).add(rid)
    ids = {res: len(seen[res]) for res in sorted(seen)}
    n_attacks = int(sum(s["pred"]))
    crawler = sum(s["_crawler"]) / len(status) > 0.5
    times = [t for t in s["_t"] if t is not pd.NaT]
    login_form = max(per_form, key=per_form.get) if per_form else ""
    top_resource = max(ids, key=ids.get) if ids else ""

    stats = {
        "ip": s["ip"][0],
        "start": min(times, default=pd.NaT),
        "end": max(times, default=pd.NaT),
        "requests": len(status),
        "attack_requests": n_attacks,
        "failed_logins": n_failed,
        "login_attempts": per_form.get(login_form, 0),
        "login_form": login_form,
        "login_after_failures": ok_after_fail,
        "max_ids_one_resource": ids.get(top_resource, 0),
        "enumerated_resource": top_resource,
        "enumerated_resources": [res for res, n in ids.items() if n >= MIN_IDS_PER_RESOURCE],
        "probes": sum(s["_probe"]),
        "not_found": sum(x == 404 for x in status),
        "soft_not_found": int(sum(s["_soft404"])),
        "server_errors": sum(x >= 500 for x in status),
        "crawler": crawler,
    }

    behaviours, reasons, score = [], [], 0
    if n_attacks:
        score += min(60, 15 * n_attacks)
        reasons.append(f"{n_attacks} requests carry an attack payload")
    rule_bf = stats["failed_logins"] >= MIN_FAILED_LOGINS or stats["login_attempts"] >= MIN_LOGIN_ATTEMPTS
    if learned is not None:  # the context model decided (ml/context_model.py)
        rule_bf = "bruteforce" in learned
        guessed_form = _guesses_passwords(s, logins) if failed_login_rule and not rule_bf else None
        if guessed_form is not None:
            rule_bf = True
            stats["login_form"], stats["login_attempts"] = guessed_form, int(per_form[guessed_form])
            stats["failed_login_rule"] = True
    if rule_bf:
        behaviours.append("bruteforce")
        clear = (
            stats["failed_logins"] >= MIN_FAILED_LOGINS
            or stats["login_attempts"] >= CLEAR_LOGIN_ATTEMPTS
            or learned is not None
        )
        score += 70 if clear else 40
        reasons.append(
            f"{stats['failed_logins']} failed logins, {stats['login_attempts']} login attempts on {stats['login_form']}"
            + ("" if clear else " (possible slow brute force, or a user who mistyped)")
        )
        if ok_after_fail:
            score += 30
            reasons.append("a login succeeded after the failures (possible compromised account)")
    missing = stats["not_found"] + stats["soft_not_found"]
    enumerates = stats["max_ids_one_resource"] >= MIN_IDS_PER_RESOURCE
    scans = stats["probes"] >= MIN_PROBES or (missing >= MIN_NOT_FOUND and missing >= MIN_NOT_FOUND_SHARE * len(status))
    if learned is not None:
        enumerates, scans, crawler = "enumeration" in learned, "scan" in learned, False
    if crawler and (enumerates or scans):
        score = max(score, 10)  # shown as low risk; never raises a risk the payloads gave
        reasons.append(
            f"a search-engine crawler by its user agent (can be faked) reading many pages: "
            f"{stats['max_ids_one_resource']} IDs of one resource, {missing} not-found answers"
        )
    else:
        if enumerates:
            behaviours.append("enumeration")
            score += 40
            reasons.append(f"{stats['max_ids_one_resource']} different IDs of {stats['enumerated_resource']}")
        if scans:
            behaviours.append("scan")
            score += 30
            reasons.append(
                f"{stats['probes']} probes for hidden files, {missing} not-found answers"
                + (f" ({stats['soft_not_found']} of them the site's catch-all page)" if stats["soft_not_found"] else "")
            )
    known = int(sum(s["known_probe"])) if "known_probe" in s else 0  # ml/probes.py
    if known and "scan" not in behaviours:
        behaviours.append("scan")
        score += 30
        reasons.append(
            f"{known} request{'s' if known > 1 else ''} for files that scanners look for "
            "(backups, dumps, config or version-control files) that the site does not have"
        )
    shell = [p for p, hit in zip(s["_path0"], s["web_shell"]) if hit] if "web_shell" in s else []  # ml/webshell.py
    if shell:
        behaviours.append("webshell")
        score += 70
        reasons.append(
            f"{len(shell)} request{'s' if len(shell) > 1 else ''} to what looks like a web shell, a script planted on "
            f"the site to run commands: {shell[0]}"
        )
    if stats["server_errors"] >= MIN_SERVER_ERRORS and score:
        score += 10
        reasons.append(f"{stats['server_errors']} server errors")

    score = min(100, score)
    stats.update(
        {
            "behaviours": behaviours,
            "risk_score": score,
            "risk_level": "high" if score >= 70 else "medium" if score >= 30 else "low" if score else "none",
            "reasons": reasons,
        }
    )
    return stats


def session_rows(session):
    """{session: positions of its requests}, sessions in the order they first appear."""
    where = {}
    for i, k in enumerate(session):
        where.setdefault(k, []).append(i)
    return where


def analyze_sessions(df, context_model=None, failed_login_rule=False, web_shell_rule=False):
    """
    context_model: the learned behaviour model (ml/context_model.py). With it, the model
    decides which requests are brute force / enumeration / scan and the thresholds above
    are not used; without it, the hand-written rules decide (kept as the baseline).
    failed_login_rule: also call it brute force when a login form refuses one visitor again and again and the
    model said nothing (RULE_FAILED_LOGINS). Off by default, so the sealed tests stay reproducible.
    web_shell_rule: also mark the use of a script planted on the site (ml/webshell.py). Off by default, same reason.

    df: one row per request with columns ip, timestamp, method, path, status,
    and pred (1 if the per-request model called it an attack).
    Returns (sessions DataFrame sorted by risk, request-level DataFrame with a
    `session` column and `session_attack` = 1 for requests that belong to a
    detected behaviour).
    """
    d = add_session_ids(df)
    bodies = d["body"] if "body" in d else pd.Series("", index=d.index)
    d["_path0"] = d["path"].str.split("?").str[0]
    d["_soft404"] = soft_not_found(d)
    d["_login"] = [is_login_attempt(m, p, b) for m, p, b in zip(d["method"], d["path"], bodies)]
    id_info = d["path"].map(_id_of)
    d["_res"], d["_id"] = id_info.str[0], id_info.str[1]
    learned = None
    if context_model is not None:
        from ml.context_model import context_features, predict_behaviours

        X, ordered = context_features(df.assign(proba=df["proba"] if "proba" in df else df["pred"].astype(float)))
        names, _ = predict_behaviours(context_model, X)
        d["_learned"] = pd.Series(names, index=ordered.index).reindex(d.index).values
        learned = d["_learned"].tolist()
    cols = _session_columns(d)
    if web_shell_rule:
        d["_shell"] = web_shell_rows(d.sort_values("_t", kind="stable"), d["_soft404"]).reindex(d.index)
        cols["web_shell"] = d["_shell"].tolist()
    rows = []
    for k, where in session_rows(d["session"]).items():
        s = {c: [v[i] for i in where] for c, v in cols.items()}
        behaviours = None if learned is None else {learned[i] for i in where} - {""}
        rows.append(_one_session(s, behaviours, failed_login_rule) | {"session": k})
    sessions = pd.DataFrame(rows)

    # Mark the requests that make up each detected behaviour.
    flags = sessions.set_index("session")["behaviours"]
    beh = d["session"].map(flags)
    # A brute force is the many attempts on one form, not the attacker's own login to the site.
    on_form = d["_login"] & (d["_path0"] == d["session"].map(sessions.set_index("session")["login_form"]))
    enum_res = d["session"].map(sessions.set_index("session")["enumerated_resources"])
    in_enum = pd.Series([r in e for r, e in zip(d["_res"], enum_res)], index=d.index)  # every resource swept
    # In a scan, the probes are plain GETs of a path (no query, no form): a
    # search or a login from the same IP is ordinary use and is not marked.
    scan_like = (
        ((d["method"] == "GET") & ~d["path"].str.contains(r"\?", regex=True)) | (d["status"] == 404) | d["_soft404"]
    )
    # Pages that ordinary visitors of this site open too (sessions with no detected
    # behaviour) are not probes: an attacker loading the login page is not scanning it.
    quiet = d["session"].map(flags.map(len)) == 0
    # Pages are compared by shape (numbers -> {n}), so /filter/b12,b40 and /filter/b7 are one page.
    shape = d["path"].map(_shape)
    common = set(shape[quiet].value_counts().loc[lambda c: c >= MIN_COMMON_VISITS].index)
    scan_like &= ~shape.isin(common)
    marks = {
        "bruteforce": beh.map(lambda b: "bruteforce" in b) & on_form,
        "enumeration": beh.map(lambda b: "enumeration" in b) & in_enum,
        "scan": beh.map(lambda b: "scan" in b) & scan_like,
    }
    # `behaviour`: which detected behaviour each request is part of ("" if none).
    d["behaviour"] = ""
    if learned is not None:
        d["behaviour"] = d.pop("_learned")
        if "failed_login_rule" in sessions:
            by_rule = d["session"].map(sessions.set_index("session")["failed_login_rule"].eq(True))
            d.loc[by_rule & on_form & (d["behaviour"] == ""), "behaviour"] = "bruteforce"
            sessions = sessions.drop(columns="failed_login_rule")
    else:
        for name in reversed(list(marks)):  # bruteforce wins over enumeration over scan
            d.loc[marks[name], "behaviour"] = name
    if "known_probe" in d:  # a known scanner target is part of the scan
        d.loc[d["known_probe"].astype(bool) & (d["behaviour"] == ""), "behaviour"] = "scan"
    if web_shell_rule:  # the most serious one: it wins over the other behaviours
        d.loc[d.pop("_shell"), "behaviour"] = "webshell"
    d["session_attack"] = (d["behaviour"] != "").astype(int)
    d = d.drop(columns=["_t", "_path0", "_soft404", "_login", "_res", "_id", "_visitor"])
    return sessions.sort_values("risk_score", ascending=False, kind="stable").reset_index(drop=True), d
