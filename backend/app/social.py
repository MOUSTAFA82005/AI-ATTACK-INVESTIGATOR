"""Sign in with Google or GitHub (OAuth 2.0 authorization code flow with PKCE).

  GET  /auth/providers              -> which buttons to show (only providers with keys in the settings)
  GET  /auth/{provider}/start       -> sends the browser to Google or GitHub
  GET  /auth/{provider}/callback    -> comes back with a one-time code; this server swaps it for the profile
  GET  /auth/pending                -> what is left to do before the account opens (see below)
  POST /auth/finish {username, accept_terms, invite}  -> first visit: makes the account
  POST /auth/link {password}        -> the e-mail already has an account here: its password connects the two

Rules:
- Only the provider's id, e-mail address and (GitHub) user name are read, once. Its tokens are never stored.
- The e-mail must be verified by the provider.
- An existing account is never opened because the e-mail matches. Its password is asked for once.
- The second step is never skipped: every way in ends with the code we e-mail (POST /login/code).
- `state` works once, for 10 minutes, and only in the browser that started (HttpOnly cookie).

Settings (config/mail.env on a laptop, talon.env on the server):
  AAI_GOOGLE_CLIENT_ID, AAI_GOOGLE_CLIENT_SECRET, AAI_GITHUB_CLIENT_ID, AAI_GITHUB_CLIENT_SECRET
  AAI_PUBLIC_URL   the address people open, e.g. https://talon-investigator.me (required behind a proxy)
"""

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field

from backend.app import accounts, auth as auth_module, mailer
from backend.app.auth import (
    client_address,
    email_problem,
    get_auth,
    is_https,
    make_record,
    masked,
    normal_email,
    normal_username,
    username_problem,
)

router = APIRouter()

STATE_COOKIE = "aai_oauth"  # ties the trip to Google/GitHub to this browser
PENDING_COOKIE = "aai_pending"  # a proven identity that still needs a user name or a password
WAIT_SECONDS = 600  # both cookies, and what they point to, end after 10 minutes
MAX_WAITING = 5000  # trips kept in memory at once
STARTS_MAX = 20  # trips one address may start ...
STARTS_WINDOW = 60  # ... in this many seconds
HTTP_TIMEOUT = 10
MAX_ANSWER = 256 * 1024

PROVIDERS = {
    "google": {
        "name": "Google",
        "authorize": "https://accounts.google.com/o/oauth2/v2/auth",
        "token": "https://oauth2.googleapis.com/token",
        "scope": "openid email",
        "extra": {"prompt": "select_account"},
    },
    "github": {
        "name": "GitHub",
        "authorize": "https://github.com/login/oauth/authorize",
        "token": "https://github.com/login/oauth/access_token",
        "scope": "user:email",
        "extra": {},
    },
}


class ProviderError(Exception):
    """Google or GitHub did not answer as expected."""


# ------------------------------------------------------------------ settings
def _keys(provider):
    name = provider.upper()
    return os.environ.get(f"AAI_{name}_CLIENT_ID", ""), os.environ.get(f"AAI_{name}_CLIENT_SECRET", "")


def _base_url(request):
    """The site's own address, for the return link. Behind a proxy it must come from the settings,
    because the Host header is written by the visitor."""
    url = os.environ.get("AAI_PUBLIC_URL", "").strip().rstrip("/")
    if url:
        return url
    return None if auth_module.BEHIND_PROXY else str(request.base_url).rstrip("/")


def enabled(request):
    return [p for p in PROVIDERS if all(_keys(p))] if _base_url(request) else []


def _provider(provider, request):
    if provider not in enabled(request):
        raise HTTPException(404, "This sign-in method is not available.")
    return PROVIDERS[provider]


# ------------------------------------------------------------------ short-lived memory
class _Waiting:
    """Random key -> value, used once or until it ends. Only a hash of the key is kept."""

    def __init__(self):
        self._items = {}
        self._lock = threading.Lock()

    @staticmethod
    def _id(key):
        return hashlib.sha256((key or "").encode()).hexdigest()

    def put(self, value, now=None):
        now = time.time() if now is None else now
        key = secrets.token_urlsafe(32)
        with self._lock:
            self._items = {k: v for k, v in self._items.items() if v[1] > now}
            if len(self._items) >= MAX_WAITING:
                raise HTTPException(503, "The server is busy. Try again in a few minutes.")
            self._items[self._id(key)] = (value, now + WAIT_SECONDS)
        return key

    def get(self, key, now=None):
        now = time.time() if now is None else now
        with self._lock:
            item = self._items.get(self._id(key))
        return item[0] if item and item[1] > now else None

    def pop(self, key, now=None):
        now = time.time() if now is None else now
        with self._lock:
            item = self._items.pop(self._id(key), None)
        return item[0] if item and item[1] > now else None


_trips = _Waiting()  # state -> provider, PKCE verifier, return link
_pending = _Waiting()  # pending cookie -> proven identity


# ------------------------------------------------------------------ talking to Google and GitHub
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # a redirect would carry the token somewhere else


_opener = urllib.request.build_opener(_NoRedirect)


def fetch_json(url, form=None, token=None):
    """One HTTPS call to a provider: POST when `form` is given, else GET with the access token."""
    headers = {"Accept": "application/json", "User-Agent": "TALON-INVESTIGATOR"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = urllib.parse.urlencode(form).encode() if form is not None else None
    try:
        with _opener.open(urllib.request.Request(url, data=data, headers=headers), timeout=HTTP_TIMEOUT) as r:
            return json.loads(r.read(MAX_ANSWER))
    except urllib.error.HTTPError as e:
        raise ProviderError(f"{urllib.parse.urlsplit(url).netloc} answered {e.code}") from None
    except (OSError, ValueError) as e:
        raise ProviderError(f"{urllib.parse.urlsplit(url).netloc}: {type(e).__name__}") from None


def _profile(provider, token):
    """(id, verified e-mail or None, name to suggest) of the person who just agreed."""
    if provider == "google":
        me = fetch_json("https://openidconnect.googleapis.com/v1/userinfo", token=token)
        email = me.get("email") if me.get("email_verified") is True else None
        return me.get("sub"), email, (email or "").split("@")[0]
    me = fetch_json("https://api.github.com/user", token=token)
    mails = fetch_json("https://api.github.com/user/emails", token=token)
    email = next((m.get("email") for m in mails if m.get("primary") and m.get("verified") is True), None)
    return me.get("id"), email, me.get("login") or ""


def _identity(provider, code, trip):
    client_id, client_secret = _keys(provider)
    answer = fetch_json(
        PROVIDERS[provider]["token"],
        form={
            "grant_type": "authorization_code",
            "code": code,
            "client_id": client_id,
            "client_secret": client_secret,
            "redirect_uri": trip["redirect_uri"],
            "code_verifier": trip["verifier"],
        },
    )
    token = answer.get("access_token")
    if not token:  # GitHub reports a bad code with status 200
        raise ProviderError(f"{provider}: no access token ({str(answer.get('error'))[:60]})")
    try:
        subject, email, name = _profile(provider, token)
    except (AttributeError, TypeError):
        raise ProviderError(f"{provider}: unexpected profile") from None
    if not subject:
        raise ProviderError(f"{provider}: no account id")
    return {"provider": provider, "subject": str(subject), "email": normal_email(email), "name": name}


# ------------------------------------------------------------------ endpoints
def _cookie(response, request, name, value, samesite):
    response.set_cookie(
        name, value, max_age=WAIT_SECONDS, httponly=True, samesite=samesite, secure=is_https(request), path="/auth"
    )


def _second_step(user):
    """The same last step as a password login: a code goes to the account's e-mail, and only
    POST /login/code with that code opens the session."""
    auth = get_auth()
    auth.end_tickets_of(user["id"], "login")
    ticket, code = auth.start_ticket(user["id"], "login")
    accounts._send(user["email"], code, "login")
    return {"status": "code", "ticket": ticket, "sent_to": masked(user["email"])}


def _back(error):
    """Back to the login page, which has a sentence for each of these words (frontend/static/js/auth.js)."""
    response = RedirectResponse(f"/login?problem={error}", 303)
    response.delete_cookie(STATE_COOKIE, path="/auth")
    return response


@router.get("/auth/providers")
def providers(request: Request):
    return {"providers": enabled(request)}


@router.get("/auth/{provider}/start")
def start(provider: str, request: Request):
    p = _provider(provider, request)
    auth = get_auth()
    key = f"oauth:{client_address(request)}"
    if auth.retry_after(key, limit=STARTS_MAX, window=STARTS_WINDOW):
        return _back("busy")
    auth.record_failure(key, window=STARTS_WINDOW)
    verifier = secrets.token_urlsafe(48)
    redirect_uri = f"{_base_url(request)}/auth/{provider}/callback"
    state = _trips.put({"provider": provider, "verifier": verifier, "redirect_uri": redirect_uri})
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    query = {
        "response_type": "code",
        "client_id": _keys(provider)[0],
        "redirect_uri": redirect_uri,
        "scope": p["scope"],
        "state": state,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        **p["extra"],
    }
    response = RedirectResponse(f"{p['authorize']}?{urllib.parse.urlencode(query)}", 303)
    # Lax, not Strict: the browser must send it when Google or GitHub sends the person back.
    _cookie(response, request, STATE_COOKIE, state, "lax")
    return response


@router.get("/auth/{provider}/callback")
def callback(provider: str, request: Request, code: str = "", state: str = "", error: str = ""):
    _provider(provider, request)
    cookie = request.cookies.get(STATE_COOKIE, "")
    if not state or not hmac.compare_digest(cookie.encode(), state.encode()):
        return _back("expired")  # not the browser that started, or too old
    trip = _trips.pop(state)
    if trip is None or trip["provider"] != provider:
        return _back("expired")
    if error or not code:
        return _back("cancelled" if error == "access_denied" else "failed")
    try:
        who = _identity(provider, code, trip)
    except ProviderError as e:
        print(f"[social] {e}", file=sys.stderr, flush=True)
        return _back("failed")

    auth = get_auth()
    user = auth.store.user_by_identity(provider, who["subject"])
    if user is not None:
        if user["status"] != "active":
            return _back("waiting" if user["status"] == "pending" else "disabled")
        try:
            step = _second_step(user)
        except HTTPException as e:
            return _back("mails" if e.status_code == 429 else "mail")
        response = RedirectResponse("/login?finish=1", 303)
        response.delete_cookie(STATE_COOKIE, path="/auth")
        _cookie(response, request, PENDING_COOKIE, _pending.put(step), "strict")
        return response

    if not who["email"] or email_problem(who["email"]):
        return _back("email")
    user = auth.store.user_by_email(who["email"])
    who["link"] = None
    if user is not None and user["totp_confirmed"]:
        if not user["has_password"]:
            return _back("other")  # made with the other provider: go in the same way as before
        who["link"] = user["id"]
    response = RedirectResponse("/login?finish=1" if who["link"] else "/signup?finish=1", 303)
    response.delete_cookie(STATE_COOKIE, path="/auth")
    _cookie(response, request, PENDING_COOKIE, _pending.put(who), "strict")
    return response


def _who(request):
    who = _pending.get(request.cookies.get(PENDING_COOKIE))
    if who is None or "ticket" in who:  # a known person only has the e-mailed code left
        raise HTTPException(401, "This sign-in has expired. Start again.")
    return who


def _done(request, response):
    _pending.pop(request.cookies.get(PENDING_COOKIE))
    response.delete_cookie(PENDING_COOKIE, path="/auth")


def _free_name(store, wanted):
    """A user name built from the provider's name that nobody has yet."""
    name = re.sub(r"[^A-Za-z0-9_.-]", "", wanted or "").lstrip("_.-")[:24]
    name = name if len(name) >= 3 else "user"
    if name != "user" and store.user_by_name(name) is None:
        return name
    for _ in range(20):
        tried = f"{name}{secrets.randbelow(9000) + 1000}"
        if store.user_by_name(tried) is None:
            return tried
    return ""


@router.get("/auth/pending")
def pending(request: Request, response: Response):
    step = _pending.get(request.cookies.get(PENDING_COOKIE))
    if step is not None and "ticket" in step:  # handed over once, to the page that asks for the code
        _done(request, response)
        return {"action": "code", "ticket": step["ticket"], "sent_to": step["sent_to"]}
    who = _who(request)
    return {
        "action": "link" if who["link"] else "create",
        "provider": PROVIDERS[who["provider"]]["name"],
        "email": who["email"],
        "username": None if who["link"] else _free_name(get_auth().store, who["name"]),
        "invite_only": accounts.invite_only(),
    }


class Finish(BaseModel):
    username: str = Field(max_length=64)
    accept_terms: bool = False
    invite: str = Field(default="", max_length=64)


class Link(BaseModel):
    password: str = Field(max_length=512)


@router.post("/auth/finish")
def finish(body: Finish, request: Request, response: Response):
    """The first visit makes the account; the e-mailed code then opens it, like every login. The account
    has no password until its owner sets one on the Account page."""
    auth = get_auth()
    client = accounts._limited(request)
    who = _who(request)
    if who["link"]:
        raise HTTPException(409, "This e-mail already has an account. Type its password to connect it.")
    if not body.accept_terms:
        raise HTTPException(400, "Please agree to the Terms and the Privacy Policy.")
    if accounts.invite_only() and not auth.store.invite_usable(body.invite):
        auth.record_failure(client)
        raise HTTPException(400, "Sign-up is by invitation for now. Enter a valid invite code.")
    name = normal_username(body.username)
    problem = username_problem(name)
    if problem:
        raise HTTPException(400, problem)
    auth.store.delete_unconfirmed(time.time() - accounts.UNCONFIRMED_SECONDS)
    old = auth.store.user_by_email(who["email"])
    if old is not None and old["totp_confirmed"]:
        raise HTTPException(409, "This e-mail has just got an account. Start again.")
    holder = auth.store.user_by_name(name)
    if holder is not None and (old is None or holder["id"] != old["id"]):
        auth.record_failure(client)
        raise HTTPException(409, "This user name is taken. Choose another one.")
    if old is not None:
        # Somebody typed this address on the sign-up page and never proved it is theirs. That row
        # and its password go away, so they cannot get into the real owner's account.
        auth.end_tickets_of(old["id"], "verify")
        auth.store.delete_user(old["id"])
    if accounts.invite_only() and not auth.store.use_invite(body.invite.strip().upper()):
        raise HTTPException(400, "This invite code has just been used up. Ask for a new one.")
    waits = accounts.SIGNUP_NEEDS_APPROVAL
    uid = auth.store.add_social_user(
        name, make_record(secrets.token_urlsafe(32)), who["email"], who["provider"], who["subject"],
        status="pending" if waits else "active",
    )
    if uid is None:
        raise HTTPException(409, "This user name or e-mail is taken. Choose another one.")
    auth.record_failure(client)  # like every sign-up, so nobody can create accounts in bulk
    _done(request, response)
    if waits:
        return {"status": "pending", "message": "You can log in after the project team approves the account."}
    return _second_step(auth.store.user_by_id(uid))


@router.post("/auth/link")
def link(body: Link, request: Request, response: Response):
    """Connects Google or GitHub to the account that already has this e-mail. The password
    proves the account; the e-mailed code then opens it, like every login."""
    auth = get_auth()
    who = _who(request)
    if not who["link"]:
        raise HTTPException(409, "There is no account to connect. Start again.")
    account = f"account:{who['link']}"
    client = accounts._limited(request, account)
    user = auth.check_password(who["email"], body.password)
    if user is None or user["id"] != who["link"]:
        accounts._fail(client, account)
        raise HTTPException(400, "The password is wrong.")
    if user["status"] != "active":
        raise HTTPException(403, "This account cannot log in now. Ask the project team.")
    if not auth.store.add_identity(user["id"], who["provider"], who["subject"]):
        raise HTTPException(409, "This account is already connected to another one. Log in with your password.")
    auth.clear_failures(client)
    _done(request, response)
    mailer.send_notice(user["email"], "linked")
    return _second_step(user)
