"""Sign-up, two-step login, logout and account endpoints (rules in backend/app/auth.py).

Sign-up:  POST /signup {username, email, password} -> account waiting for its e-mail + ticket; code e-mailed
          POST /signup/verify {ticket, code}      -> e-mail confirmed; the account can log in
                                                     (or waits for approval when AAI_SIGNUP_APPROVAL=1)
Login:    POST /login {login, password}           -> ticket (login = user name or e-mail) (password was right); code e-mailed
          POST /login/code {ticket, code}         -> session cookie
Forgot:   POST /login/forgot {login}              -> ticket; a code is e-mailed when the account exists (the answer never says)
          POST /login/forgot/code {ticket, code}  -> a second ticket, for the new password
          POST /login/forgot/password {ticket, password} -> password set, every session ended; then a normal login
All:      POST /code/resend {ticket, purpose}     -> a new code for the same ticket (once per 30 s)
Account:  POST /api/account/code                  -> e-mails a code for the password change
          POST /api/account/password {...}        -> needs the current password and that code
          POST /api/account/username {username, password} -> new user name
          POST /api/account/email/code {email, password}  -> e-mails a code to the NEW address
          POST /api/account/email {code}          -> the new address is confirmed and used; the old one gets a notice
          POST /api/account/logout-all            -> ends every session of this account (all devices)
          GET/POST /api/account/settings {retention_days} -> auto-delete saved investigations after 30/90/365 days, or never (0)
          GET  /api/account/export                -> everything stored for this account, as one JSON file
          DELETE /api/account {password}          -> deletes the account and everything saved in it
          POST /api/account/disconnect {provider, password} -> Google/GitHub no longer opens this account
Google and GitHub sign-in: backend/app/social.py. An account made that way has no password; the owner sets
one with an e-mailed code (POST /api/account/password), and the actions above that need a password need that first.
"""

import json
import os
import time

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, Response
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from backend.app import mailer, plans
from backend.app.auth import (
    ACCOUNT_MAX_FAILURES,
    ACCOUNT_WINDOW,
    COOKIE,
    MAIL_MAX,
    MAIL_WINDOW,
    RESEND_SECONDS,
    SESSION_SECONDS,
    account_key,
    client_address,
    email_problem,
    get_auth,
    is_https,
    make_record,
    masked,
    normal_email,
    normal_login,
    normal_username,
    password_problem,
    require_user,
    username_problem,
)

# Open sign-up by default: an account works as soon as its e-mail is confirmed. Set
# AAI_SIGNUP_APPROVAL=1 to make new accounts wait until someone runs:
#     python -m backend.app.auth approve <email>
SIGNUP_NEEDS_APPROVAL = os.environ.get("AAI_SIGNUP_APPROVAL") == "1"

router = APIRouter()
NOT_READY = "No account yet. Create one on the sign-up page."


SIGNUPS_MAX = 20  # accounts one address may ask for ...
SIGNUPS_WINDOW = 3600  # ... per hour: each one sends an e-mail, and the mail account has a daily limit
EMAIL_CHANGES_MAX = 5  # codes to new addresses one account may ask for per hour (MAIL_WINDOW)
RESETS_MAX = 20  # "forgot password" codes one address may ask for per hour (MAIL_WINDOW) ...
RESETS_PER_LOGIN = 5  # ... and codes for one user name or e-mail, counted apart from login codes, so that
# asking for resets on somebody else's account cannot use up the codes the owner needs to log in
UNCONFIRMED_SECONDS = 24 * 3600  # a sign-up that never confirmed its e-mail frees its name after a day


class SignUp(BaseModel):
    username: str = Field(max_length=64)
    email: str = Field(max_length=254)
    password: str = Field(max_length=512)
    accept_terms: bool = False  # must be true: the sign-up form asks for it
    invite: str = Field(default="", max_length=64)  # needed only when the server runs with AAI_INVITE_ONLY=1


class Credentials(BaseModel):
    login: str = Field(max_length=254)  # user name or e-mail
    password: str = Field(max_length=512)


class Code(BaseModel):
    ticket: str = Field(max_length=128)
    code: str = Field(max_length=16)


class Resend(BaseModel):
    ticket: str = Field(max_length=128)
    purpose: str = Field(pattern="^(login|verify|reset)$")


class Forgot(BaseModel):
    login: str = Field(min_length=1, max_length=254)  # user name or e-mail


class ForgotPassword(BaseModel):
    ticket: str = Field(max_length=128)
    password: str = Field(max_length=512)


class NewUsername(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=512)


class NewEmail(BaseModel):
    email: str = Field(max_length=254)
    password: str = Field(max_length=512)


class EmailCode(BaseModel):
    code: str = Field(max_length=16)


RETENTION_CHOICES = (0, 30, 90, 365)


class Settings(BaseModel):
    retention_days: int = Field(0, ge=0, le=365)


class DeleteAccount(BaseModel):
    password: str = Field(max_length=512)


class Disconnect(BaseModel):
    provider: str = Field(pattern="^(google|github)$")
    password: str = Field(max_length=512)


class PasswordChange(BaseModel):
    current_password: str = Field(default="", max_length=512)  # not needed when the account has no password yet
    new_password: str = Field(max_length=512)
    code: str = Field(max_length=16)


def _too_many(wait):
    return HTTPException(429, f"Too many attempts. Try again in {wait} seconds.", headers={"Retry-After": str(wait)})


def _limited(request, account=None):
    """Refuse with 429 when this address, or the account being tried, has too many recent
    failures; return the address. The account limit answers the same for an unknown name,
    so it does not tell anyone which accounts exist."""
    auth = get_auth()
    client = client_address(request)
    wait = auth.retry_after(client)
    if not wait and account:
        wait = auth.retry_after(account, limit=ACCOUNT_MAX_FAILURES, window=ACCOUNT_WINDOW)
    if wait:
        raise _too_many(wait)
    return client


def _fail(client, account=None):
    auth = get_auth()
    auth.record_failure(client)
    if account:
        auth.record_failure(account, window=ACCOUNT_WINDOW)


def _mail_allowed(email):
    """Refuse with 429 when this address already got MAIL_MAX e-mails in the last hour."""
    wait = get_auth().retry_after(f"mail:{email}", limit=MAIL_MAX, window=MAIL_WINDOW)
    if wait:
        raise HTTPException(
            429,
            f"Too many e-mails were sent to this address. Try again in {(wait + 59) // 60} minutes.",
            headers={"Retry-After": str(wait)},
        )


def _send(email, code, purpose):
    _mail_allowed(email)
    get_auth().record_failure(f"mail:{email}", window=MAIL_WINDOW)
    try:
        if code is None:
            mailer.send_notice(email, purpose)
        else:
            mailer.send_code(email, code, purpose)
    except mailer.MailError as e:
        raise HTTPException(503, str(e)) from None


def _code_result(result, client, expired_message, account=None):
    if result == "expired":
        _fail(client, account)
        raise HTTPException(401, expired_message)
    if result == "wrong":
        _fail(client, account)
        raise HTTPException(400, "That code is not right. Use the newest code we sent.")


# ------------------------------------------------------------------ sign-up
def invite_only():
    """Closed beta: sign-up needs an invite code (python -m backend.app.auth invite). Read on every call."""
    return os.environ.get("AAI_INVITE_ONLY") == "1"


@router.get("/api/signup-info")
def signup_info():
    return {"invite_only": invite_only()}


@router.post("/signup", status_code=201)
def signup(body: SignUp, request: Request):
    """Ask for an account. A code goes to the address; the account works once it is typed."""
    auth = get_auth()
    client = _limited(request)
    if not body.accept_terms:
        raise HTTPException(400, "Please agree to the Terms and the Privacy Policy.")
    if invite_only() and not auth.store.invite_usable(body.invite):
        raise HTTPException(400, "Sign-up is by invitation for now. Enter a valid invite code.")
    name, email = normal_username(body.username), normal_email(body.email)
    problem = username_problem(name) or email_problem(email) or password_problem(body.password, name, email)
    if problem:
        raise HTTPException(400, problem)
    signups = f"signup:{client}"
    wait = auth.retry_after(signups, limit=SIGNUPS_MAX, window=SIGNUPS_WINDOW)
    if wait:
        raise _too_many(wait)
    auth.record_failure(signups, window=SIGNUPS_WINDOW)
    auth.record_failure(client)  # every sign-up counts, so nobody can create accounts in bulk
    auth.store.delete_unconfirmed(time.time() - UNCONFIRMED_SECONDS)
    user = auth.store.user_by_email(email)
    confirmed = user is not None and bool(user["totp_confirmed"])
    holder = auth.store.user_by_name(name)
    # A name is free only when nobody has it, or when it is this address's own unconfirmed sign-up.
    if holder is not None and (user is None or confirmed or holder["id"] != user["id"]):
        raise HTTPException(409, "This user name is taken. Choose another one.")
    if confirmed:
        # The address already has an account. Answer exactly as for a new one (so nobody can test
        # which addresses have accounts here) and tell the owner by e-mail instead.
        make_record(body.password)  # same time cost as a real sign-up
        ticket, _ = auth.start_ticket(None, "verify", decoy_email=email)
        _send(email, None, "exists")
        return {"ticket": ticket, "sent_to": masked(email)}
    if user is None:
        uid = auth.store.add_user(name, make_record(body.password), email=email)
        if uid is None:  # taken a moment ago by another sign-up
            raise HTTPException(409, "This user name or e-mail is taken. Choose another one.")
        auth.store.update_user(uid, invite=body.invite.strip().upper() or None)
    else:  # signed up before but never confirmed: start again
        uid = user["id"]
        auth.store.update_user(uid, username=name, password=make_record(body.password),
                               invite=body.invite.strip().upper() or None)
        auth.end_tickets_of(uid, "verify")
    ticket, code = auth.start_ticket(uid, "verify")
    _send(email, code, "verify")
    return {"ticket": ticket, "sent_to": masked(email)}


@router.post("/signup/verify")
def signup_verify(body: Code, request: Request):
    auth = get_auth()
    client = _limited(request)
    user = auth.ticket_user(body.ticket, "verify")
    _code_result(
        auth.check_ticket_code(body.ticket, "verify", body.code),
        client,
        "This code has expired. Start the sign-up again.",
    )
    if user is None:
        raise HTTPException(401, "This code has expired. Start the sign-up again.")
    if invite_only() and not auth.store.use_invite(user.get("invite")):
        # Used up between the sign-up and now (someone else confirmed first): nothing is activated.
        raise HTTPException(400, "This invite code has just been used up. Ask for a new one.")
    if SIGNUP_NEEDS_APPROVAL:
        auth.store.update_user(user["id"], totp_confirmed=1)
        return {
            "status": "pending",
            "message": "Your e-mail is confirmed. You can log in after the project team approves the account.",
        }
    auth.store.update_user(user["id"], totp_confirmed=1, status="active")
    return {"status": "active", "message": "Your e-mail is confirmed. You can log in now."}


# ------------------------------------------------------------------ login (two steps)
def open_session(response, request, user_id):
    """The last step of every way to log in: notes the time and sets the session cookie."""
    auth = get_auth()
    auth.store.update_user(user_id, last_login=time.time())
    response.set_cookie(
        COOKIE,
        auth.start_session(user_id),
        max_age=SESSION_SECONDS,
        httponly=True,
        samesite="strict",
        secure=is_https(request),
        path="/",
    )


@router.post("/login")
def login(body: Credentials, request: Request):
    auth = get_auth()
    if not auth.configured:
        raise HTTPException(503, NOT_READY)
    account = account_key(body.login)
    client = _limited(request, account)
    user = auth.check_password(body.login, body.password)
    if user is None:
        _fail(client, account)
        raise HTTPException(401, "Wrong user name, e-mail or password.")
    if not user["email"]:
        raise HTTPException(403, "This account has no e-mail address yet. Ask the project team.")
    if not user["totp_confirmed"]:
        raise HTTPException(403, "This e-mail is not confirmed yet. Create the account again to get a new code.")
    if user["status"] == "pending":
        raise HTTPException(403, "Your account is waiting for approval by the project team.")
    if user["status"] != "active":
        raise HTTPException(403, "This account cannot log in now. Ask the project team.")
    auth.end_tickets_of(user["id"], "login")
    ticket, code = auth.start_ticket(user["id"], "login")
    _send(user["email"], code, "login")
    return {"ticket": ticket, "sent_to": masked(user["email"])}


@router.post("/login/code", status_code=204)
def login_code(body: Code, request: Request, response: Response):
    auth = get_auth()
    user = auth.ticket_user(body.ticket, "login")
    account = f"account:{user['id']}" if user else None
    client = _limited(request, account)
    _code_result(
        auth.check_ticket_code(body.ticket, "login", body.code),
        client,
        "The login has expired. Log in again.",
        account,
    )
    if user is None or user["status"] != "active":
        raise HTTPException(401, "The login has expired. Log in again.")
    auth.clear_failures(client)
    open_session(response, request, user["id"])


@router.post("/code/resend")
def resend_code(body: Resend, request: Request, tasks: BackgroundTasks):
    auth = get_auth()
    client = _limited(request)
    user, code = auth.resend(body.ticket, body.purpose)
    if user is None:
        raise HTTPException(401, "This code has expired. Start again.")
    if code is None:
        raise HTTPException(
            429,
            f"Wait {RESEND_SECONDS} seconds before asking for a new code.",
            headers={"Retry-After": str(RESEND_SECONDS)},
        )
    if body.purpose == "reset":  # says nothing about the account, like the first request
        _count_reset(client, user["email"] if user.get("decoy") else f"account:{user['id']}")
        _send_reset(tasks, user, code)
        return {"sent_to": None}
    if user.get("decoy"):  # an address that already has an account: no code exists
        _mail_allowed(user["email"])
        return {"sent_to": masked(user["email"])}
    _send(user["email"], code, body.purpose)
    return {"sent_to": masked(user["email"])}


# ------------------------------------------------------------------ forgot password
RESET_EXPIRED = "This code has expired. Start again."


def _count_reset(client, login):
    """Refuse with 429 after too many reset codes asked from this address or for this login. The same
    for a login that does not exist, so the limit does not tell which accounts do."""
    auth = get_auth()
    for key, limit in ((f"reset-from:{client}", RESETS_MAX), (f"reset:{login}", RESETS_PER_LOGIN)):
        wait = auth.retry_after(key, limit=limit, window=MAIL_WINDOW)
        if wait:
            raise HTTPException(
                429,
                f"Too many codes were asked for. Try again in {(wait + 59) // 60} minutes.",
                headers={"Retry-After": str(wait)},
            )
        auth.record_failure(key, window=MAIL_WINDOW)


def _send_reset(tasks, user, code):
    """E-mail a reset code after the answer has gone out: the time the mail server takes, or an error
    from it, would tell a stranger that the account exists. Nothing is sent for a decoy ticket."""
    if not user.get("decoy"):
        tasks.add_task(_mail_reset, user["email"], code)


def _mail_reset(email, code):
    try:
        mailer.send_code(email, code, "reset")
    except mailer.MailError:
        pass  # already in the server's log; the person can ask for a new code


@router.post("/login/forgot")
def forgot(body: Forgot, request: Request, tasks: BackgroundTasks):
    """Step 1: a code goes to the account's address. The answer is the same whether or not there is an account."""
    auth = get_auth()
    if not (mailer.smtp_ready() or mailer.console_mode_allowed()):
        raise HTTPException(503, "E-mail is not set up on this server yet. Ask the project team.")
    # Not _limited(): people come here right after several wrong passwords.
    client = client_address(request)
    _count_reset(client, account_key(body.login))
    user = auth.store.user_by_login(normal_login(body.login))
    if user is None or not user["email"] or not user["totp_confirmed"] or user["status"] != "active":
        ticket, _ = auth.start_ticket(None, "reset", decoy_email=account_key(body.login))
        return {"ticket": ticket}
    ticket, code = auth.start_ticket(user["id"], "reset")
    _send_reset(tasks, user, code)
    return {"ticket": ticket}


@router.post("/login/forgot/code")
def forgot_code(body: Code, request: Request):
    """Step 2: the code proves the e-mail is theirs. The ticket in the answer is good for one new password."""
    auth = get_auth()
    client = client_address(request)
    wait = auth.retry_after(f"reset-try:{client}", limit=ACCOUNT_MAX_FAILURES, window=ACCOUNT_WINDOW)
    if wait:
        raise _too_many(wait)
    user = auth.ticket_user(body.ticket, "reset")
    result = auth.check_ticket_code(body.ticket, "reset", body.code)
    if result != "ok":
        auth.record_failure(f"reset-try:{client}", window=ACCOUNT_WINDOW)
    if result == "wrong":
        raise HTTPException(400, "That code is not right. Use the newest code we sent.")
    if result == "expired" or user is None:
        raise HTTPException(401, RESET_EXPIRED)
    ticket, _ = auth.start_ticket(user["id"], "new-password")
    return {"ticket": ticket, "username": user["username"], "email": user["email"]}


@router.post("/login/forgot/password", status_code=204)
def forgot_password(body: ForgotPassword):
    """Step 3: the new password. It ends every session and every half-finished login, and does not log
    in by itself: that still takes the new password and a code."""
    auth = get_auth()
    user = auth.ticket_user(body.ticket, "new-password")
    if user is None or user["status"] != "active":
        raise HTTPException(401, "This took too long. Start again.")
    problem = password_problem(body.password, user["username"], user["email"])
    if problem:
        raise HTTPException(400, problem)  # the ticket stays: they can try another password
    for purpose in ("new-password", "reset", "login", "change", "email"):
        auth.end_tickets_of(user["id"], purpose)
    _change_tickets.pop(user["id"], None)
    _email_changes.pop(user["id"], None)
    auth.store.update_user(user["id"], password=make_record(body.password))
    auth.end_sessions_of(user["id"])
    auth.clear_failures(f"account:{user['id']}")  # the owner is back: earlier wrong passwords no longer count
    try:
        _send(user["email"], None, "changed")
    except HTTPException:
        pass  # the change itself is done; the notice is a courtesy


@router.post("/logout", status_code=204)
def logout(request: Request, response: Response):
    get_auth().end_session(request.cookies.get(COOKIE))
    response.delete_cookie(COOKIE, path="/")


@router.get("/me")
def me(user=Depends(require_user)):
    u = get_auth().store.user_by_id(user["id"])
    return {
        "username": u["username"],
        "email": u["email"],
        "created_at": u["created_at"],
        "last_login": u["last_login"],
        "plan": plans.plan_of(u),
        "has_password": bool(u["has_password"]),
        "tour": not u["tour_done"],  # true = show the first-visit tour
        "connected": get_auth().store.identities(user["id"]),
    }


# ------------------------------------------------------------------ password change
# One live 'change' ticket per account, kept here by user id so the page only sends the code.
_change_tickets = {}


@router.post("/api/account/code")
def account_code(request: Request, user=Depends(require_user)):
    auth = get_auth()
    _limited(request)
    old = _change_tickets.get(user["id"])
    if old:
        u, code = auth.resend(old, "change")
        if u is not None:
            if code is None:
                raise HTTPException(
                    429,
                    f"Wait {RESEND_SECONDS} seconds before asking for a new code.",
                    headers={"Retry-After": str(RESEND_SECONDS)},
                )
            _send(user["email"], code, "change")
            return {"sent_to": masked(user["email"])}
    ticket, code = auth.start_ticket(user["id"], "change")
    _change_tickets[user["id"]] = ticket
    _send(user["email"], code, "change")
    return {"sent_to": masked(user["email"])}


@router.post("/api/account/password", status_code=204)
def change_password(body: PasswordChange, request: Request, response: Response, user=Depends(require_user)):
    """Needs the current password (when there is one) AND an e-mailed code. Logs out every session of this account."""
    auth = get_auth()
    account = f"account:{user['id']}"
    client = _limited(request, account)
    problem = password_problem(body.new_password, user["username"], user.get("email") or "")
    if problem:
        raise HTTPException(400, problem)
    has_password = auth.store.user_by_id(user["id"])["has_password"]
    if has_password and auth.check_password(user["email"] or user["username"], body.current_password) is None:
        _fail(client, account)
        raise HTTPException(400, "The current password is wrong.")
    ticket = _change_tickets.get(user["id"])
    result = auth.check_ticket_code(ticket, "change", body.code) if ticket else "expired"
    if result != "ok":
        _fail(client, account)
        if result == "expired":
            _change_tickets.pop(user["id"], None)
        # 400, not 401: a 401 would send the page to the login screen.
        raise HTTPException(
            400,
            "The code has expired. Send a new code."
            if result == "expired"
            else "That code is not right. Use the newest code we sent.",
        )
    _change_tickets.pop(user["id"], None)
    auth.store.update_user(user["id"], password=make_record(body.new_password))
    auth.end_sessions_of(user["id"])
    response.delete_cookie(COOKIE, path="/")
    if user.get("email"):
        try:
            _send(user["email"], None, "changed")  # tell the owner, in case it was not them
        except HTTPException:
            pass  # the change itself is done; the notice is a courtesy


@router.delete("/api/account", status_code=204)
def delete_account(body: DeleteAccount, request: Request, response: Response, user=Depends(require_user)):
    """The user deletes their own account, all saved investigations, usage and trusted addresses
    (they go with the account row). Needs the current password, so a stolen session cannot do it."""
    auth = get_auth()
    _check_password(user, body.password, request)
    auth.end_sessions_of(user["id"])
    _change_tickets.pop(user["id"], None)
    auth.store.delete_user(user["id"])
    response.delete_cookie(COOKIE, path="/")


def _check_password(user, password, request):
    auth = get_auth()
    if not auth.store.user_by_id(user["id"])["has_password"]:
        raise HTTPException(400, "Set a password first, in the Password tab.")
    account = f"account:{user['id']}"
    client = _limited(request, account)
    if auth.check_password(user["email"] or user["username"], password) is None:
        _fail(client, account)
        raise HTTPException(400, "The password is wrong.")  # 400, not 401: a 401 would send the page to the login screen


@router.post("/api/account/username")
def change_username(body: NewUsername, request: Request, user=Depends(require_user)):
    """A new user name. Needs the current password; the name must be free (upper/lower case ignored)."""
    auth = get_auth()
    name = normal_username(body.username)
    problem = username_problem(name)
    if problem:
        raise HTTPException(400, problem)
    _check_password(user, body.password, request)
    holder = auth.store.user_by_name(name)
    if holder is not None and holder["id"] != user["id"]:
        raise HTTPException(409, "This user name is taken. Choose another one.")
    auth.store.update_user(user["id"], username=name)
    return {"username": name}


_email_changes = {}  # user id -> (new e-mail, ticket)


@router.post("/api/account/email/code")
def email_change_code(body: NewEmail, request: Request, user=Depends(require_user)):
    """Step 1 of a new e-mail: the password is checked and a code goes to the NEW address, which proves it is yours."""
    auth = get_auth()
    email = normal_email(body.email)
    problem = email_problem(email)
    if problem:
        raise HTTPException(400, problem)
    if email == (user.get("email") or "").lower():
        raise HTTPException(400, "This is already your e-mail address.")
    _check_password(user, body.password, request)
    changes = f"email-change:{user['id']}"
    wait = auth.retry_after(changes, limit=EMAIL_CHANGES_MAX, window=MAIL_WINDOW)
    if wait:  # otherwise one account could send our e-mails to any number of strangers
        raise _too_many(wait)
    auth.record_failure(changes, window=MAIL_WINDOW)
    old = _email_changes.pop(user["id"], None)
    if old:
        auth.end_tickets_of(user["id"], "email")
    other = auth.store.user_by_email(email)
    if other is not None and other["id"] != user["id"]:
        # The same answer as for a free address, as on the sign-up page: nobody can test who has an account here.
        ticket, _ = auth.start_ticket(None, "email", decoy_email=email)
        _send(email, None, "exists")
        _email_changes[user["id"]] = (email, ticket)
        return {"sent_to": masked(email)}
    ticket, code = auth.start_ticket(user["id"], "email")
    _send(email, code, "email")
    _email_changes[user["id"]] = (email, ticket)
    return {"sent_to": masked(email)}


@router.post("/api/account/email")
def change_email(body: EmailCode, request: Request, user=Depends(require_user)):
    """Step 2: the code from the new address. The old address is told, in case it was not the owner."""
    auth = get_auth()
    account = f"account:{user['id']}"
    client = _limited(request, account)
    pending = _email_changes.get(user["id"])
    result = auth.check_ticket_code(pending[1], "email", body.code) if pending else "expired"
    if result != "ok":
        _fail(client, account)
        if result == "expired":
            _email_changes.pop(user["id"], None)
        raise HTTPException(400, "The code has expired. Ask for a new one." if result == "expired"
                            else "That code is not right. Use the newest code we sent.")
    email = _email_changes.pop(user["id"])[0]
    other = auth.store.user_by_email(email)
    if other is not None and other["id"] != user["id"]:
        raise HTTPException(409, "Another account uses this e-mail address.")
    old = user.get("email")
    auth.store.update_user(user["id"], email=email, totp_confirmed=1)
    if old:
        try:
            _send(old, None, "email_changed")
        except HTTPException:
            pass  # the change is done; the notice is a courtesy
    return {"email": email}


@router.post("/api/account/disconnect", status_code=204)
def disconnect(body: Disconnect, request: Request, user=Depends(require_user)):
    """Google or GitHub no longer opens this account. The password is needed, so there is always a way in."""
    _check_password(user, body.password, request)
    if not get_auth().store.remove_identity(user["id"], body.provider):
        raise HTTPException(404, "This account is not connected.")


@router.post("/api/account/logout-all", status_code=204)
def logout_everywhere(response: Response, user=Depends(require_user)):
    """Sign out on every device (this one too), e.g. after using a shared computer."""
    get_auth().end_sessions_of(user["id"])
    response.delete_cookie(COOKIE, path="/")


@router.post("/api/account/tour-done", status_code=204)
def tour_done(user=Depends(require_user)):
    """The first-visit tour was finished or skipped: it does not open by itself again, on any device."""
    get_auth().store.update_user(user["id"], tour_done=1)


@router.get("/api/account/settings")
def get_settings(user=Depends(require_user)):
    return {"retention_days": get_auth().store.retention_days(user["id"]), "choices": list(RETENTION_CHOICES)}


@router.post("/api/account/settings")
def save_settings(body: Settings, user=Depends(require_user)):
    """Server-side settings. Auto-delete runs at once, then whenever the history is read."""
    if body.retention_days not in RETENTION_CHOICES:
        raise HTTPException(400, "Choose 30, 90 or 365 days, or never.")
    store = get_auth().store
    store.update_user(user["id"], retention_days=body.retention_days)
    removed = store.purge_old(user["id"])
    return {"retention_days": body.retention_days, "removed": removed}


@router.get("/api/account/export")
def export_my_data(user=Depends(require_user)):
    """A copy of everything stored for this account (the right to a copy, see the Privacy Policy). The parts of a
    report that the plan does not open are left out, as everywhere else. Saved investigations have no limit, so
    they are read and sent one at a time: the whole copy is never in memory."""
    store = get_auth().store
    row = store.user_by_id(user["id"])
    plan = plans.plan_of(row)
    rest = {
        "account": {**{k: row.get(k) for k in ("username", "email", "status", "created_at", "last_login")}, "plan": plan},
        "connected_sign_in": store.identities(user["id"]),
        "trusted_addresses": [dict(t) for t in store.trusted(user["id"])],
        "feedback": store.feedback_of_user(user["id"]),
        "exported_at": time.time(),
    }
    ids = [i["id"] for i in store.investigations(user["id"])]

    def parts():
        yield json.dumps(rest)[:-1] + ', "investigations": ['
        first = True
        for inv_id in ids:
            item = store.investigation(user["id"], inv_id)
            if item is None:  # deleted since the list was read
                continue
            yield ("" if first else ",") + json.dumps(plans.gate(item, plan))
            first = False
        yield "]}"

    return StreamingResponse(
        parts(), media_type="application/json",
        headers={"Content-Disposition": 'attachment; filename="talon-my-data.json"'},
    )
