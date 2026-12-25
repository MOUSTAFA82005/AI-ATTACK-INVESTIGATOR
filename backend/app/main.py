"""FastAPI backend for the AI Attack Investigator."""

import asyncio
import logging
import os
import re
import sys
import threading
import time
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

import joblib
import numpy as np
import pandas as pd
from fastapi import Depends, FastAPI, File, HTTPException, Query, Request, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.exception_handlers import http_exception_handler
from starlette.exceptions import HTTPException as StarletteHTTPException

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

# Settings kept on this machine only (e-mail, admin bootstrap): config/mail.env, never committed.
from backend.app.mailer import load_settings  # noqa: E402

_loaded = load_settings()
if _loaded:
    print(f"[settings] read {', '.join(sorted(_loaded))} from config/mail.env", file=sys.stderr, flush=True)

from backend.app.log_parser import FORMATS, decode, parse_log_detailed  # noqa: E402
from ml.detector import MODES, MODEL_PATH, attack_proba, served_files, to_frame  # noqa: E402
from ml.sessions import analyze_sessions, session_rows  # noqa: E402
from ml.context_model import load_context_model  # noqa: E402
from ml.attack_type import attack_types, load_type_model  # noqa: E402
from ml.stage import add_stages  # noqa: E402
from ml.next_step import NextStepModel, add_next_steps  # noqa: E402
from ml.defense import FixFinder, add_defense, load_block_rules  # noqa: E402
from ml.outliers import unusual_requests  # noqa: E402
from ml.explain import reasons  # noqa: E402
from ml.probes import PROBE_REASON, probe_rows  # noqa: E402
from ml.webshell import REASON as WEB_SHELL_REASON  # noqa: E402
from backend.app.privacy import mask_path, mask_secrets  # noqa: E402
from backend.app.auth import COOKIE, bootstrap_from_env, get_auth, is_https, require_user  # noqa: E402
from backend.app import accounts, campaigns, feedback, history, plans, sample, social, trusted, unpack  # noqa: E402

# The API description pages (/docs, /redoc, /openapi.json) are off: they map every endpoint
# for a stranger. Set AAI_API_DOCS=1 on your own laptop to see them.
_DOCS = os.environ.get("AAI_API_DOCS") == "1"
app = FastAPI(
    title="TALON INVESTIGATOR",
    docs_url="/docs" if _DOCS else None,
    redoc_url="/redoc" if _DOCS else None,
    openapi_url="/openapi.json" if _DOCS else None,
)
FRONTEND = ROOT / "frontend"
MAX_UPLOAD_MB = 200  # the largest plan's log (plans.PLANS: Ultra); each plan has its own, smaller or equal
MAX_UPLOAD_BYTES = MAX_UPLOAD_MB * 1024 * 1024
MAX_FILENAME = 120  # characters of the uploaded file's name that are kept
MAX_JOBS = 2  # log analyses that may run at the same time (they use the CPU) ...
JOB_WAIT = 300  # ... a log waits for a free place this many seconds before the server says it is busy
MAX_SAVED = 100_000  # saved investigations per account: plans save without limit; this only guards the disk
# Fair use: no plan has a time limit, but an account that sends more than this many logs in a minute is
# slowed down (each further log waits FAIR_DELAY seconds) and the server log gets an alert. Nothing is refused.
FAIR_PER_MINUTE = 10
FAIR_DELAY = 5
log = logging.getLogger("talon")

# Loaded once at startup. Train it first with: python -m ml.train_detector
detector = joblib.load(MODEL_PATH) if MODEL_PATH.exists() else None
type_model = load_type_model()
# The learned behaviour model (brute force / enumeration / scan). It is the "sessions" part of the
# system that every results table measured ("model + sessions", eval/final_test.py); without the
# file the hand-written session rules (the baseline) decide.
_CONTEXT_PATH = ROOT / "models" / "context.joblib"
context_model = load_context_model(_CONTEXT_PATH) if _CONTEXT_PATH.exists() else None
# Both are None when the model file is missing; the endpoints still work without them.
next_step_model = NextStepModel.load()  # models/next_step.json
block_tree = load_block_rules()  # models/block_rules.joblib
fix_finder = FixFinder()  # k-NN over the knowledge base, built once


if os.environ.get("AAI_ADMIN_EMAIL"):  # hosted demo only; on a laptop use: python -m backend.app.auth create
    bootstrap_from_env(get_auth().store)


# ------------------------------------------------------------------ pages and security headers
# The pages hold no data: they ask the API, which checks the login on every call.
PAGES = {"/": "index.html", "/login": "login.html", "/signup": "login.html", "/app": "app.html",
         "/privacy": "privacy.html", "/terms": "terms.html", "/sample": "sample.html"}
# How-to guides: public pages for people who search for the problem, not for our name.
# Written by tools/guides/build.py: frontend/guides/<name>.html is /guides/<name>.
GUIDES = {"/guides": "guides/index.html",
          **{f"/guides/{p.stem}": f"guides/{p.name}" for p in sorted((FRONTEND / "guides").glob("*.html")) if p.stem != "index"}}
PAGES.update(GUIDES)
for _path, _file in PAGES.items():
    app.add_api_route(_path, (lambda f=_file: FileResponse(FRONTEND / f)), methods=["GET"], include_in_schema=False)
app.mount("/static", StaticFiles(directory=FRONTEND / "static"), name="static")


@app.api_route("/favicon.ico", methods=["GET", "HEAD"], include_in_schema=False)
def favicon():
    """Search engines and old browsers ask for this address without reading the page."""
    return FileResponse(FRONTEND / "static" / "img" / "favicon.ico", media_type="image/x-icon",
                        headers={"Cache-Control": "public, max-age=86400"})


# Search engines: what to read (the public pages) and what to leave alone (the API, sign-in steps). The dashboard
# stays readable on purpose: it carries noindex, which Google only sees if it may open the page.
PUBLIC_PAGES = ("/", *GUIDES, "/signup", "/privacy", "/terms")


def _site(request: Request) -> str:
    return (os.environ.get("AAI_PUBLIC_URL", "").strip().rstrip("/") or str(request.base_url).rstrip("/"))


@app.get("/robots.txt", include_in_schema=False)
def robots(request: Request):
    return PlainTextResponse("User-agent: *\nDisallow: /api/\nDisallow: /auth/\n"
                             f"Allow: /\n\nSitemap: {_site(request)}/sitemap.xml\n")


@app.get("/sitemap.xml", include_in_schema=False)
def sitemap(request: Request):
    site = _site(request)
    urls = "".join(f"<url><loc>{site}{p}</loc><priority>{'1.0' if p == '/' else '0.5'}</priority></url>" for p in PUBLIC_PAGES)
    return Response('<?xml version="1.0" encoding="UTF-8"?>'
                    f'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">{urls}</urlset>', media_type="application/xml")


@app.exception_handler(StarletteHTTPException)
async def not_found_page(request: Request, exc: StarletteHTTPException):
    """A browser that opens a page that does not exist gets the 404 page; API callers keep the JSON error."""
    wants_page = (
        exc.status_code == 404
        and request.method == "GET"
        and not request.url.path.startswith("/static/")
        and "text/html" in request.headers.get("accept", "")
    )
    if wants_page:
        return FileResponse(FRONTEND / "404.html", status_code=404)
    return await http_exception_handler(request, exc)


app.include_router(accounts.router)
app.include_router(history.router)
app.include_router(trusted.router)
app.include_router(plans.router)
app.include_router(feedback.router)
app.include_router(social.router)

SECURITY_HEADERS = {
    # Only this server's own files: no inline scripts, no other sites, no framing.
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; "
        "form-action 'self'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}
HSTS = "max-age=31536000"  # sent only over HTTPS: the browser then refuses plain HTTP for a year
# A request that changes something is refused when the browser says it came from another site.
SAME_SITE = {"same-origin", "none"}  # "none" = typed in the address bar or a bookmark


UPLOADS = {"/investigate", "/analyze"}
MAX_FORM_BYTES = 64 * 1024  # every other request is a small form (a login, a comment)
UPLOAD_EXTRA = 64 * 1024  # what a browser adds around the file


def _refuse_early(request):
    """Refuse a request by its headers, before its body is read. FastAPI reads the whole body first and checks
    the login after, so without this anybody could fill the server's disk without an account."""
    size = request.headers.get("content-length")
    if size is None:
        if "transfer-encoding" in request.headers:
            return JSONResponse({"detail": "Send the size of the request (Content-Length)."}, status_code=411)
        return None
    size = int(size) if size.isdigit() else 0
    if request.url.path not in UPLOADS:
        return JSONResponse({"detail": "That request is too large."}, status_code=413) if size > MAX_FORM_BYTES else None
    a = get_auth()
    user = a.user_for(request.cookies.get(COOKIE)) if a.configured else None
    if user is None:
        return None if size <= MAX_FORM_BYTES else JSONResponse({"detail": "Please log in."}, status_code=401)
    limit_mb = plans.upload_limit_mb(user, MAX_UPLOAD_MB)
    if size > limit_mb * 1024 * 1024 + UPLOAD_EXTRA:
        return JSONResponse({"detail": _too_large(user, limit_mb)}, status_code=413)
    return None


def _too_large(user, limit_mb, what="File"):
    more = ""
    if limit_mb < MAX_UPLOAD_MB:
        more = f" Your {plans.PLANS[plans.account_plan(user)]['name']} plan allows {limit_mb} MB. Bigger plans take bigger logs (Account page)."
    return f"{what} is larger than {limit_mb} MB. Upload a smaller log or split it into parts.{more}"


@app.middleware("http")
async def security(request: Request, call_next):
    # A request that changes something must come from this site's own pages (the cookie is
    # SameSite=Strict already; this also stops other local pages from posting to us).
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        origin = request.headers.get("origin")
        fetch_site = request.headers.get("sec-fetch-site")
        if (origin is not None and urlsplit(origin).netloc != request.url.netloc) or (
            fetch_site is not None and fetch_site not in SAME_SITE
        ):
            return JSONResponse({"detail": "Cross-site request refused."}, status_code=403)
    response = await run_in_threadpool(_refuse_early, request) or await call_next(request)
    for k, v in SECURITY_HEADERS.items():
        response.headers.setdefault(k, v)
    if is_https(request):
        response.headers.setdefault("Strict-Transport-Security", HSTS)
    if request.url.path.startswith(("/api/", "/me", "/investigate", "/analyze", "/login", "/signup", "/auth/")):
        response.headers["Cache-Control"] = "no-store"  # results never stay in the browser cache
    elif request.url.path.startswith("/static/") and response.status_code == 200:
        # CSS and JS carry ?v=<tag>, which changes with every release: the browser keeps them for a year.
        # Pictures without a tag are kept for a day, so a new logo still shows up the next day.
        versioned = "v" in request.query_params
        response.headers["Cache-Control"] = "public, max-age=31536000, immutable" if versioned else "public, max-age=86400"
    return response


@app.get("/health")
def health():
    return {"status": "ok", "model_loaded": detector is not None}


def _threshold(mode):
    if mode not in MODES:
        raise HTTPException(400, f"Unknown mode '{mode}'. Use one of: {', '.join(MODES)}.")
    return MODES[mode]


def _filename(name):
    """The uploaded file's name as shown and saved: no folders, no control characters, not too long."""
    name = re.split(r"[\\/]", name or "")[-1]
    name = re.sub(r"[\x00-\x1f\x7f]", "", name).strip()
    return name[:MAX_FILENAME] or "log"


class _Jobs:
    """At most MAX_JOBS analyses at once, and one per account, so one person (or a stolen
    login) cannot keep the server busy for everybody else. A log that cannot start yet waits
    for its turn (start_when_free) instead of being refused. When logs wait, the higher plan goes
    first (plans.priority: Ultra, then Max, then Free and Pro); detection is the same for all."""

    def __init__(self):
        self._lock = threading.Lock()
        self._running = set()
        self._waiting = {}  # ticket -> (account, priority) of a log waiting for a place

    def try_start(self, user_id, priority=0, ticket=None):
        """True when the analysis may start now (and it is then counted as running). A log does not take a free
        place while a log of a higher priority is waiting for one. A log that waits only because its own account is
        busy holds nobody back: otherwise one account with a queue of logs would stop everybody else."""
        with self._lock:
            if user_id in self._running or len(self._running) >= MAX_JOBS:
                return False
            if any(p > priority and u not in self._running for t, (u, p) in self._waiting.items() if t != ticket):
                return False
            self._running.add(user_id)
            return True

    async def start_when_free(self, user_id, wait=None, priority=0):
        """Waits until this account has no other log running and the server has a free place.
        Only after `wait` seconds (JOB_WAIT) does it give up with 503."""
        give_up = time.monotonic() + (JOB_WAIT if wait is None else wait)
        ticket = object()
        with self._lock:
            self._waiting[ticket] = (user_id, priority)
        try:
            while not self.try_start(user_id, priority, ticket):
                if time.monotonic() >= give_up:
                    raise HTTPException(
                        503, "The server is busy with other logs. Try again in a minute.", headers={"Retry-After": "30"}
                    )
                await asyncio.sleep(0.25)
        finally:
            with self._lock:
                self._waiting.pop(ticket, None)

    def end(self, user_id):
        with self._lock:
            self._running.discard(user_id)


jobs = _Jobs()


async def _run(user, work, *args):
    """Run CPU-heavy work in a worker thread (the server keeps answering other requests)."""
    await jobs.start_when_free(user["id"], priority=plans.priority(user))
    try:
        return await run_in_threadpool(work, *args)
    finally:
        jobs.end(user["id"])


async def _read_upload(file: UploadFile, user=None):
    """Checks the model and the file size of the account's plan; returns the log's bytes (a .gz is unpacked)."""
    if detector is None:
        raise HTTPException(
            503,
            "The detection model is not loaded. Put models/detector.joblib in place "
            "(python -m ml.train_detector, or get it from Safi) and restart the server.",
        )

    limit_bytes, limit_mb = MAX_UPLOAD_BYTES, MAX_UPLOAD_MB
    if user is not None:
        plans.check_left(get_auth().store, user)  # early, before the file is read; counted in _counted
        plan_mb = plans.upload_limit_mb(user, MAX_UPLOAD_MB)
        if plan_mb < MAX_UPLOAD_MB:
            limit_bytes, limit_mb = min(plan_mb * 1024 * 1024, MAX_UPLOAD_BYTES), plan_mb
    # Read at most limit + 1 bytes, so a huge file is never fully loaded into memory.
    raw = await file.read(limit_bytes + 1)
    if len(raw) > limit_bytes:
        raise HTTPException(413, _too_large(user, limit_mb))
    try:
        raw = await run_in_threadpool(unpack.unpack, raw, limit_bytes)
    except unpack.TooLarge:
        raise HTTPException(413, _too_large(user, limit_mb, "The log inside this .gz file")) from None
    except unpack.Unreadable as e:
        raise HTTPException(400, str(e)) from None
    if not raw.strip():
        raise HTTPException(400, "The file is empty. Upload an access log that contains at least one line.")
    return raw


async def _counted(user, work):
    """Runs `work` (an awaitable) as one analysed log. No plan limits the number of logs; the count is only
    used for fair use: past FAIR_PER_MINUTE logs in a minute the log is slowed down and an alert is logged,
    never refused. Free has 10 analyses a calendar month (plans.reserve_use). A log whose analysis fails is
    not counted."""
    store = get_auth().store
    try:
        use_id = plans.reserve_use(store, user)
    except BaseException:
        work.close()  # never started: close it so Python does not warn about an un-awaited coroutine
        raise
    try:
        recent = store.uses_since(user["id"], time.time() - 60)
        if recent > FAIR_PER_MINUTE:
            log.warning("[fair-use] account %s sent %d logs in the last minute: slowed down by %d s",
                        user["id"], recent, FAIR_DELAY)
            await asyncio.sleep(FAIR_DELAY)
        return await work
    except BaseException:
        plans.give_back(store, user, use_id)
        raise


def _predict(raw, threshold=MODES["sensitive"]):
    """Shared by /analyze and /investigate: parses the log and runs the model.

    Returns (rows, skipped, fmt). The rows are NOT masked yet: each endpoint masks
    what it returns, after it has finished its own analysis.

    Every row gets: attack_prob, label, unusual (review mark) and reasons (why the
    detector called it an attack). unusual and reasons never change the label.
    """
    rows, skipped, fmt = parse_log_detailed(decode(raw))
    if fmt is None:
        raise HTTPException(
            400,
            f"Unknown log format. Upload a web server access log in one of these formats: {', '.join(FORMATS)}.",
        )
    if rows:
        # Everything below works on the ORIGINAL (unmasked) text.
        X = to_frame([r["method"] for r in rows], [r["path"] for r in rows], [r["body"] for r in rows])
        probs = attack_proba(
            detector, X, [r["method"] for r in rows], [r["path"] for r in rows], [r["body"] for r in rows]
        )
        pred = (probs >= threshold).astype(int)

        # A real file that the site served to a visitor is not a probe (same as eval/final_test.py).
        frame = pd.DataFrame(
            {"ip": [r["ip"] for r in rows], "path": [r["path"] for r in rows], "status": [r["status"] for r in rows]}
        )
        served = np.asarray(served_files(frame, X, pred), dtype=bool)
        pred[served] = 0
        # Known scanner targets the site does not have (ml/probes.py): no payload, so the session layer
        # marks them as a scan (they never become payload attacks).
        probe = probe_rows(frame["path"], frame["status"], [r["method"] for r in rows])

        unusual = np.asarray(unusual_requests(X), dtype=bool) | served  # one call per log
        why = reasons(detector, X)  # one call per log

        for r, p, is_attack, odd, sentences, was_served, is_probe in zip(
            rows, probs, pred, unusual, why, served, probe
        ):
            r["attack_prob"] = round(float(p), 3)
            r["_proba"] = float(p)  # unrounded, for the session and defence layers (not returned)
            r["label"] = "attack" if is_attack else "normal"
            r["unusual"] = bool(odd)
            r["known_probe"] = bool(is_probe)
            r["reasons"] = [] if was_served else list(sentences)  # a request called normal has no reasons
            if is_probe:
                r["reasons"].append(PROBE_REASON)
    return rows, skipped, fmt


@app.post("/analyze")
async def analyze(file: UploadFile = File(...), mode: str = Query("sensitive"), user=Depends(require_user)):
    """Read an access log and mark each request as normal or attack.

    mode: "sensitive" (default, threshold 0.7) or "quiet" (0.8: fewer false alarms, misses more)."""
    threshold = _threshold(mode)
    raw = await _read_upload(file, user)
    rows, skipped, fmt = await _counted(user, _run(user, _predict, raw, threshold))

    # Mask AFTER the model has seen the original text, so detection does not change.
    for r in rows:
        r.pop("_proba", None)
        r["body"] = mask_secrets(r["body"])
        r["path"] = mask_path(r["path"])

    attacks = sum(r["label"] == "attack" for r in rows)
    return {
        "filename": _filename(file.filename),
        "format": fmt,
        "mode": mode,
        "threshold": threshold,
        "has_body": any(r["body"] for r in rows),
        "lines": len(rows) + skipped,
        "parsed": len(rows),
        "skipped": skipped,
        "attacks": attacks,
        "normal": len(rows) - attacks,
        "results": rows,
    }


def _clean(value):
    """Make one value safe for JSON: Timestamp -> ISO text, numpy -> Python, NaN/NaT -> None."""
    if isinstance(value, (list, tuple, np.ndarray)):
        return [_clean(v) for v in value]
    if isinstance(value, dict):
        return {k: _clean(v) for k, v in value.items()}
    if value is None or value is pd.NaT:
        return None
    if isinstance(value, pd.Timestamp):
        return value.isoformat()
    if isinstance(value, np.bool_):
        return bool(value)
    if isinstance(value, np.integer):
        return int(value)
    if isinstance(value, (float, np.floating)):
        return None if value != value else float(value)  # NaN is the only value not equal to itself
    return value


# "row" = the position of the request in `rows`; it lets us find the unusual mark and the
# reasons of a request again after analyze_sessions has re-ordered everything.
# user_agent: a visitor is IP + user agent (v10, ml/sessions.py visitor_key) and crawlers are told apart
# by it; without this column every visitor behind one IP was merged into one session.
_REQUEST_COLUMNS = [
    "ip",
    "timestamp",
    "method",
    "path",
    "status",
    "size",
    "body",
    "user_agent",
    "attack_prob",
    "_proba",
    "label",
    "known_probe",
    "row",
]


_TIMELINE_COLUMNS = [
    "timestamp",
    "method",
    "path",
    "status",
    "body",
    "attack_prob",
    "label",
    "session_attack",
    "attack_type",
    "behaviour",
    "stage",
    "row",
]


@app.post("/investigate")
async def investigate(
    file: UploadFile = File(...), mode: str = Query("sensitive"), save: bool = Query(True), user=Depends(require_user)
):
    """Group the requests of a log into sessions (one IP, gaps under 30 min) and score each one.

    mode: "sensitive" (default, threshold 0.7) or "quiet" (0.8), as in /analyze."""
    threshold = _threshold(mode)
    store = get_auth().store
    plan = plans.account_plan(user)
    save = save and plans.opens(plan, "save")  # Free: never saved on the server
    if save and store.count_investigations(user["id"]) >= MAX_SAVED:
        raise HTTPException(409, f"You have {MAX_SAVED} saved investigations. Delete some old ones first.")
    started = time.monotonic()
    raw = await _read_upload(file, user)
    return await _counted(
        user, _run(user, _report, raw, threshold, _filename(file.filename), mode, user, save, started)
    )


def _report(raw, threshold, filename, mode, user, save, started):
    """Everything after the upload, in one worker thread and one job: a big result is saved and written as JSON
    here, because doing that on the main thread would stop the whole site for seconds."""
    result = _investigate(raw, threshold, filename, mode)
    # After the analysis, so detection (and the sealed-test path, _investigate) is unchanged.
    plan = plans.account_plan(user)
    if plans.opens(plan, "trusted"):
        trusted.apply_trusted(result, trusted.networks(get_auth().store.trusted(user["id"])))
    campaigns.find_campaigns(result, raw)  # report only: never changes a verdict
    # The full result is saved; only the plan's part is sent.
    return JSONResponse(plans.gate(_finish(result, user, save, started), plan))


sample_report = sample.Sample()


@app.get("/api/sample")
async def sample_log(request: Request, guest: bool = Query(False)):
    """The report on the made-up sample log (backend/app/sample.py). Works without an account and never counts.

    guest: the public page /sample, which always shows the Free plan's report, also to somebody who is logged in."""
    if detector is None:
        raise HTTPException(503, "The sample report is not available right now. Try again in a minute.")
    a = get_auth()
    user = a.user_for(request.cookies.get(COOKIE)) if a.configured and not guest else None
    plan = await run_in_threadpool(plans.account_plan, user) if user else plans.DEFAULT_PLAN
    body = await sample_report.answer(plan, lambda: run_in_threadpool(_sample_result))
    return Response(body, media_type="application/json")


def _sample_result():
    started = time.monotonic()
    raw = sample.LOG.read_bytes()
    result = _investigate(raw, MODES["sensitive"], sample.NAME, "sensitive")
    campaigns.find_campaigns(result, raw)
    result["seconds"] = round(time.monotonic() - started, 1)
    return result


def _investigate(raw, threshold, filename, mode):
    """The work behind /investigate (runs in a worker thread)."""
    rows, skipped, fmt = _predict(raw, threshold)
    result = {
        "filename": filename,
        "format": fmt,
        "mode": mode,
        "threshold": threshold,
        "has_body": any(r["body"] for r in rows),
        "parsed": len(rows),
        "skipped": skipped,
        "sessions_total": 0,
        "sessions_flagged": 0,
        "sessions": [],
    }
    if not rows:
        return result

    # Input for analyze_sessions: one row per request, pred = the model's decision.
    df = pd.DataFrame(rows).assign(row=range(len(rows)))[_REQUEST_COLUMNS]
    df["pred"] = (df["label"] == "attack").astype(int)
    df["proba"] = df.pop("_proba")  # input of the behaviour model, as in eval/final_test.py
    df["attack_prob"] = df["proba"]  # defence rules use the unrounded value too
    sessions, reqs = analyze_sessions(df, context_model, failed_login_rule=True, web_shell_rule=True)

    # Requests in time order. Rows without a readable time go last; ties keep file order.
    reqs = reqs.assign(_t=pd.to_datetime(reqs["timestamp"], utc=True, errors="coerce"))
    reqs = reqs.sort_values("_t", kind="stable").reset_index(drop=True)

    # Attack type for the rows the model called attacks: ONE call, on the ORIGINAL
    # (unmasked) method/path/body of all of them. Masking happens later.
    reqs["attack_type"] = None
    is_attack = reqs["label"] == "attack"
    if is_attack.any():
        sub = reqs[is_attack]
        reqs.loc[is_attack, "attack_type"] = list(
            attack_types(sub["method"].tolist(), sub["path"].tolist(), sub["body"].tolist(), type_model)
        )
    # The next-step and defence modules want "" (not None) for requests that are not payload attacks.
    reqs["type_pred"] = [t if isinstance(t, str) else "" for t in reqs["attack_type"]]

    # Stage first: defence needs the stage (and a critical session is always blocked).
    reqs, sessions = add_stages(reqs, sessions)
    sessions = add_next_steps(reqs, sessions, next_step_model)  # empty lists if no model
    sessions = add_defense(reqs, sessions, fix_finder, block_tree)  # risk-level fallback if no tree

    # Plain lists: one pandas table per visitor is slow when a log has tens of thousands of them.
    timelines = session_rows(reqs["session"])
    cols = {c: _clean(reqs[c].tolist()) for c in _TIMELINE_COLUMNS}

    out = []
    for s in sessions.to_dict("records"):
        s = {k: _clean(v) for k, v in s.items()}
        behaviours = s["behaviours"]
        timeline = []
        for i in timelines.get(s["session"], ()):
            r = {c: values[i] for c, values in cols.items()}
            source = rows[r["row"]]  # the row as parsed (has unusual + reasons)
            shell = r["behaviour"] == "webshell"
            if shell:
                attack_type = "webshell"  # says more than the payload inside the command
            elif r["label"] == "attack":
                attack_type = r["attack_type"]
            elif r["session_attack"] == 1 and behaviours:
                attack_type = r["behaviour"]  # part of a behaviour, not a single-request attack
            else:
                attack_type = None
            timeline.append(
                {
                    "timestamp": r["timestamp"],
                    "method": r["method"],
                    "path": mask_path(r["path"]),  # mask AFTER prediction and analysis
                    "status": r["status"],
                    "body": mask_secrets(r["body"]),
                    "attack_prob": round(r["attack_prob"], 3),
                    "label": r["label"],
                    "session_attack": r["session_attack"],
                    "is_attack": r["label"] == "attack" or r["session_attack"] == 1,
                    "attack_type": attack_type,
                    "stage": r["stage"],
                    "unusual": source["unusual"],
                    "reasons": list(source["reasons"]) + ([WEB_SHELL_REASON] if shell else []),
                }
            )
        s["timeline"] = timeline
        # Distinct types in this session, most frequent first.
        counts = Counter(t["attack_type"] for t in timeline if t["attack_type"])
        s["attack_types"] = [name for name, _ in counts.most_common()]
        s["unusual_requests"] = sum(t["unusual"] for t in timeline)  # a review mark, not a risk input
        out.append(s)

    result["sessions_total"] = len(out)
    result["sessions_flagged"] = sum(s["risk_score"] > 0 for s in out)
    result["sessions"] = out
    return result


def _finish(result, user, save, started):
    """Save the (already masked) result for this user, so it appears in History and on Home.
    `saved` says whether it was (Free never saves)."""
    seconds = time.monotonic() - started
    result["seconds"] = round(seconds, 1)
    if save:
        result["id"] = get_auth().store.save_investigation(
            user["id"], result["filename"], history.summarize(result, seconds), result
        )
    result["saved"] = bool(save)
    return result
