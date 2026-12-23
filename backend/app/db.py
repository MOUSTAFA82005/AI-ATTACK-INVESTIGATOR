"""Local storage for the dashboard: user accounts and saved investigations (SQLite, stdlib only).

The database lives in var/app.db (ignored by git). Override the place with the
AAI_DB environment variable, or pass ":memory:" in tests.

Saved results are the /investigate answers after masking (paths and bodies already
masked), stored zlib-compressed. Every query on investigations is scoped to one user,
so a user can never read another user's results.
"""

import json
import os
import sqlite3
import threading
import time
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DB_PATH = Path(os.environ.get("AAI_DB", ROOT / "var" / "app.db"))

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    username   TEXT NOT NULL UNIQUE COLLATE NOCASE,   -- the name shown in the dashboard; can log in with it
    email      TEXT,                       -- where codes are sent; can log in with it (unique, see below)
    password   TEXT NOT NULL,              -- JSON: salt, scrypt parameters, hash (never the password)
    status     TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'active', 'disabled')),
    totp_secret     TEXT NOT NULL,         -- unused since codes come by e-mail (kept so older databases open)
    totp_confirmed  INTEGER NOT NULL DEFAULT 0,   -- 1 once the e-mail address is confirmed with a code
    totp_last_step  INTEGER NOT NULL DEFAULT 0,   -- unused (kept so older databases open)
    created_at REAL NOT NULL,
    last_login REAL
);
CREATE TABLE IF NOT EXISTS investigations (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at REAL NOT NULL,
    filename   TEXT,
    summary    TEXT NOT NULL,              -- JSON, small: what the lists and statistics need
    result     BLOB NOT NULL               -- zlib(JSON) of the full masked result
);
CREATE INDEX IF NOT EXISTS inv_user ON investigations(user_id, created_at);
CREATE TABLE IF NOT EXISTS usage (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    at         REAL NOT NULL               -- one row per analysed log (/investigate or /analyze), for plan limits
);
CREATE INDEX IF NOT EXISTS usage_user ON usage(user_id, at);
CREATE TABLE IF NOT EXISTS usage_windows (
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    wid        TEXT NOT NULL,              -- 'session' (5 hours) or 'week' (see backend/app/plans.py)
    started_at REAL NOT NULL,              -- the first log of the current window; the window resets at start + length
    PRIMARY KEY (user_id, wid)
);
CREATE TABLE IF NOT EXISTS invites (
    code       TEXT PRIMARY KEY,           -- what the invited person types at sign-up (stored in upper case)
    note       TEXT NOT NULL DEFAULT '',   -- who it is for, for the owner only
    max_uses   INTEGER NOT NULL DEFAULT 1,
    uses       INTEGER NOT NULL DEFAULT 0, -- counted when the e-mail of a sign-up is confirmed
    disabled   INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS feedback (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    investigation_id INTEGER REFERENCES investigations(id) ON DELETE CASCADE,  -- gone with its investigation
    visitor    TEXT,                       -- the address of the flagged visitor this verdict is about
    verdict    TEXT NOT NULL CHECK (verdict IN ('attack', 'false_alarm', 'comment')),
    rating     INTEGER CHECK (rating BETWEEN 1 AND 5),
    note       TEXT NOT NULL DEFAULT '',
    consent    INTEGER NOT NULL DEFAULT 0, -- 1 = the user allows this to be used to improve the models
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS feedback_inv ON feedback(user_id, investigation_id);
CREATE TABLE IF NOT EXISTS identities (
    provider   TEXT NOT NULL,              -- 'google' or 'github' (backend/app/social.py)
    subject    TEXT NOT NULL,              -- the provider's own id of the person; never changes, unlike the e-mail
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at REAL NOT NULL,
    PRIMARY KEY (provider, subject),
    UNIQUE (user_id, provider)
);
CREATE TABLE IF NOT EXISTS trusted_addresses (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    address    TEXT NOT NULL,              -- one IP or a network (CIDR), stored in normal form
    note       TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    UNIQUE (user_id, address)
);
"""
# Older databases had no email column (the user name held the address); add it on open.
EMAIL_INDEX = "CREATE UNIQUE INDEX IF NOT EXISTS users_email ON users(email COLLATE NOCASE)"


class Store:
    """One SQLite connection shared by the server threads, guarded by a lock."""

    def __init__(self, path=DB_PATH):
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(str(path), check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA foreign_keys = ON")
        self._db.executescript(SCHEMA)
        if "email" not in [r[1] for r in self._db.execute("PRAGMA table_info(users)")]:
            with self._db:
                self._db.execute("ALTER TABLE users ADD COLUMN email TEXT")
                self._db.execute("UPDATE users SET email = lower(username) WHERE username LIKE '%_@_%'")
        self._db.execute(EMAIL_INDEX)
        # Plans came later: accounts made before them keep working without limits (Pro); new ones start on Free.
        if "plan" not in [r[1] for r in self._db.execute("PRAGMA table_info(users)")]:
            with self._db:
                self._db.execute("ALTER TABLE users ADD COLUMN plan TEXT NOT NULL DEFAULT 'free'")
                self._db.execute("UPDATE users SET plan = 'pro'")
        # The Partner plan was renamed Ultra (backend/app/plans.py).
        with self._db:
            self._db.execute("UPDATE users SET plan = 'ultra' WHERE plan = 'partner'")
        # Invite codes came later: the code a sign-up used is kept on its row until the e-mail is confirmed.
        if "invite" not in [r[1] for r in self._db.execute("PRAGMA table_info(users)")]:
            with self._db:
                self._db.execute("ALTER TABLE users ADD COLUMN invite TEXT")
        # Auto-delete: saved investigations older than this many days are removed (0 = keep).
        if "retention_days" not in [r[1] for r in self._db.execute("PRAGMA table_info(users)")]:
            with self._db:
                self._db.execute("ALTER TABLE users ADD COLUMN retention_days INTEGER NOT NULL DEFAULT 0")
        # Accounts made with Google or GitHub have no password until the owner sets one.
        if "has_password" not in [r[1] for r in self._db.execute("PRAGMA table_info(users)")]:
            with self._db:
                self._db.execute("ALTER TABLE users ADD COLUMN has_password INTEGER NOT NULL DEFAULT 1")
        # The first-visit tour is for new accounts: everybody who was here before it has "seen" it.
        if "tour_done" not in [r[1] for r in self._db.execute("PRAGMA table_info(users)")]:
            with self._db:
                self._db.execute("ALTER TABLE users ADD COLUMN tour_done INTEGER NOT NULL DEFAULT 0")
                self._db.execute("UPDATE users SET tour_done = 1")
        self._lock = threading.Lock()

    def _q(self, sql, args=(), one=False):
        with self._lock, self._db:
            cur = self._db.execute(sql, args)
            rows = cur.fetchall()
            return (rows[0] if rows else None) if one else rows

    def _exec(self, sql, args=()):
        with self._lock, self._db:
            return self._db.execute(sql, args).lastrowid

    # ------------------------------------------------------------------ users
    @staticmethod
    def _user(row):
        if row is None:
            return None
        u = dict(row)
        u["password"] = json.loads(u["password"])
        return u

    def add_user(self, username, password_record, email=None, status="pending"):
        """Returns the new id, or None when the user name or e-mail is taken (both ignore upper/lower case)."""
        try:
            return self._exec(
                "INSERT INTO users (username, email, password, totp_secret, status, created_at) "
                "VALUES (?, ?, ?, '', ?, ?)",
                (username, email, json.dumps(password_record), status, time.time()),
            )
        except sqlite3.IntegrityError:
            return None

    def add_social_user(self, username, password_record, email, provider, subject, status="active"):
        """An account made with Google or GitHub, together with its identity (both or neither).
        Returns the new id, or None when the user name, e-mail or identity is taken."""
        now = time.time()
        try:
            with self._lock, self._db:
                uid = self._db.execute(
                    "INSERT INTO users (username, email, password, totp_secret, totp_confirmed, status, created_at, "
                    "has_password) VALUES (?, ?, ?, '', 1, ?, ?, 0)",
                    (username, email, json.dumps(password_record), status, now),
                ).lastrowid
                self._db.execute(
                    "INSERT INTO identities (provider, subject, user_id, created_at) VALUES (?, ?, ?, ?)",
                    (provider, subject, uid, now),
                )
                return uid
        except sqlite3.IntegrityError:
            return None

    def add_identity(self, user_id, provider, subject):
        """False when this Google/GitHub account, or this provider for this user, is already connected."""
        try:
            self._exec(
                "INSERT INTO identities (provider, subject, user_id, created_at) VALUES (?, ?, ?, ?)",
                (provider, subject, user_id, time.time()),
            )
            return True
        except sqlite3.IntegrityError:
            return False

    def remove_identity(self, user_id, provider):
        with self._lock, self._db:
            return self._db.execute(
                "DELETE FROM identities WHERE user_id = ? AND provider = ?", (user_id, provider)
            ).rowcount > 0

    def identities(self, user_id):
        return [r["provider"] for r in self._q(
            "SELECT provider FROM identities WHERE user_id = ? ORDER BY created_at", (user_id,))]

    def user_by_identity(self, provider, subject):
        return self._user(self._q(
            "SELECT u.* FROM users u JOIN identities i ON i.user_id = u.id WHERE i.provider = ? AND i.subject = ?",
            (provider, subject), one=True))

    def user_by_name(self, username):
        return self._user(self._q("SELECT * FROM users WHERE username = ?", (username,), one=True))

    def user_by_email(self, email):
        return self._user(self._q("SELECT * FROM users WHERE email = ? COLLATE NOCASE", (email,), one=True))

    def user_by_login(self, login):
        """The account for what was typed in the login box: an e-mail address (has '@') or a user name."""
        return self.user_by_email(login) if "@" in login else self.user_by_name(login)

    def delete_unconfirmed(self, older_than):
        """Drop sign-ups that never confirmed their e-mail, so they do not hold a name or address forever."""
        with self._lock, self._db:
            return self._db.execute(
                "DELETE FROM users WHERE totp_confirmed = 0 AND created_at < ?", (older_than,)
            ).rowcount

    def user_by_id(self, user_id):
        return self._user(self._q("SELECT * FROM users WHERE id = ?", (user_id,), one=True))

    def users(self):
        rows = self._q(
            "SELECT u.id, u.username, u.email, u.status, u.plan, u.totp_confirmed, u.created_at, u.last_login, "
            "(SELECT COUNT(*) FROM investigations i WHERE i.user_id = u.id) AS investigations "
            "FROM users u ORDER BY u.status = 'pending' DESC, u.created_at"
        )
        return [dict(r) for r in rows]

    def update_user(self, user_id, **fields):
        allowed = {"username", "email", "status", "plan", "invite", "retention_days", "tour_done", "last_login", "totp_secret", "totp_confirmed", "totp_last_step"}
        sets = {k: v for k, v in fields.items() if k in allowed}
        if "password" in fields:
            sets["password"] = json.dumps(fields["password"])
            sets["has_password"] = 1
        if not sets:
            return
        cols = ", ".join(f"{k} = ?" for k in sets)
        self._exec(f"UPDATE users SET {cols} WHERE id = ?", (*sets.values(), user_id))

    def delete_user(self, user_id):
        self._exec("DELETE FROM users WHERE id = ?", (user_id,))

    def active_users(self):
        return self._q("SELECT COUNT(*) AS n FROM users WHERE status = 'active'", one=True)["n"]

    # ------------------------------------------------------------------ investigations
    def retention_days(self, user_id):
        row = self._q("SELECT retention_days FROM users WHERE id = ?", (user_id,), one=True)
        return int(row["retention_days"] or 0) if row else 0

    def purge_old(self, user_id, now=None):
        """Delete this account's saved investigations older than its auto-delete setting.
        Returns how many were removed (their feedback goes with them)."""
        days = self.retention_days(user_id)
        if days <= 0:
            return 0
        cutoff = (now if now is not None else time.time()) - days * 86400
        with self._lock, self._db:
            cur = self._db.execute("DELETE FROM investigations WHERE user_id = ? AND created_at < ?", (user_id, cutoff))
            return cur.rowcount

    def save_investigation(self, user_id, filename, summary, result):
        blob = zlib.compress(json.dumps(result, separators=(",", ":")).encode("utf-8"), 6)
        return self._exec(
            "INSERT INTO investigations (user_id, created_at, filename, summary, result) VALUES (?, ?, ?, ?, ?)",
            (user_id, time.time(), filename, json.dumps(summary), blob),
        )

    def count_investigations(self, user_id):
        return self._q("SELECT COUNT(*) AS n FROM investigations WHERE user_id = ?", (user_id,), one=True)["n"]

    def investigations(self, user_id, limit=None):
        sql = "SELECT id, created_at, filename, summary FROM investigations WHERE user_id = ? ORDER BY created_at DESC, id DESC"
        rows = self._q(sql + (" LIMIT ?" if limit else ""), (user_id, limit) if limit else (user_id,))
        return [
            {"id": r["id"], "created_at": r["created_at"], "filename": r["filename"], **json.loads(r["summary"])}
            for r in rows
        ]

    def investigation(self, user_id, inv_id):
        row = self._q(
            "SELECT id, created_at, result FROM investigations WHERE id = ? AND user_id = ?",
            (inv_id, user_id),
            one=True,
        )
        if row is None:
            return None
        result = json.loads(zlib.decompress(row["result"]))
        return {**result, "id": row["id"], "created_at": row["created_at"]}

    def delete_investigation(self, user_id, inv_id):
        with self._lock, self._db:
            return self._db.execute(
                "DELETE FROM investigations WHERE id = ? AND user_id = ?", (inv_id, user_id)
            ).rowcount

    # ------------------------------------------------------------------ invite codes
    def add_invite(self, code, note="", max_uses=1):
        try:
            self._exec("INSERT INTO invites (code, note, max_uses, created_at) VALUES (?, ?, ?, ?)",
                       (code.upper(), note, max_uses, time.time()))
        except sqlite3.IntegrityError:
            return False
        return True

    def invite_usable(self, code):
        row = self._q("SELECT * FROM invites WHERE code = ?", ((code or "").strip().upper(),), one=True)
        return bool(row) and not row["disabled"] and row["uses"] < row["max_uses"]

    def use_invite(self, code):
        """Count one use. False when the code is unknown, switched off or used up (checked in one statement)."""
        with self._lock, self._db:
            return self._db.execute(
                "UPDATE invites SET uses = uses + 1 WHERE code = ? AND disabled = 0 AND uses < max_uses",
                ((code or "").strip().upper(),),
            ).rowcount == 1

    def invites(self):
        return [dict(r) for r in self._q("SELECT * FROM invites ORDER BY created_at")]

    def disable_invite(self, code):
        with self._lock, self._db:
            return self._db.execute("UPDATE invites SET disabled = 1 WHERE code = ?", ((code or "").strip().upper(),)).rowcount

    # ------------------------------------------------------------------ feedback
    def save_feedback(self, user_id, investigation_id, visitor, verdict, rating, note, consent):
        """One verdict per user, investigation and visitor (a new one replaces the old); comments are all kept."""
        with self._lock, self._db:
            if verdict != "comment":
                self._db.execute(
                    "DELETE FROM feedback WHERE user_id = ? AND investigation_id IS ? AND visitor IS ? AND verdict != 'comment'",
                    (user_id, investigation_id, visitor),
                )
            return self._db.execute(
                "INSERT INTO feedback (user_id, investigation_id, visitor, verdict, rating, note, consent, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (user_id, investigation_id, visitor, verdict, rating, note, int(bool(consent)), time.time()),
            ).lastrowid

    def feedback_count_today(self, user_id):
        return self._q("SELECT COUNT(*) AS n FROM feedback WHERE user_id = ? AND created_at > ?",
                       (user_id, time.time() - 86400), one=True)["n"]

    def feedback_for(self, user_id, investigation_id):
        return [dict(r) for r in self._q(
            "SELECT visitor, verdict, note FROM feedback WHERE user_id = ? AND investigation_id = ? AND verdict != 'comment'",
            (user_id, investigation_id))]

    def feedback_of_user(self, user_id):
        return [dict(r) for r in self._q(
            "SELECT investigation_id, visitor, verdict, rating, note, consent, created_at FROM feedback WHERE user_id = ? ORDER BY id",
            (user_id,))]

    def feedback_export(self):
        """Only what users allowed (consent = 1): the verdicts, with the saved result they refer to."""
        return [dict(r) for r in self._q(
            "SELECT f.id, f.verdict, f.rating, f.note, f.visitor, f.created_at, f.investigation_id, i.result "
            "FROM feedback f LEFT JOIN investigations i ON i.id = f.investigation_id WHERE f.consent = 1 ORDER BY f.id")]

    # ------------------------------------------------------------------ plan usage
    USAGE_KEEP = 40 * 86400  # Free counts analyses per calendar month (plans.free_use); older rows count for nothing

    def record_use(self, user_id, at=None):
        """Counts one analysed log; returns its id (so a failed analysis can give it back). Drops this
        account's rows that no window counts any more, so the table never grows without end."""
        at = at if at is not None else time.time()
        with self._lock, self._db:
            self._db.execute("DELETE FROM usage WHERE user_id = ? AND at < ?", (user_id, time.time() - self.USAGE_KEEP))
            return self._db.execute("INSERT INTO usage (user_id, at) VALUES (?, ?)", (user_id, at)).lastrowid

    def remove_use(self, use_id):
        self._exec("DELETE FROM usage WHERE id = ?", (use_id,))

    def uses_since(self, user_id, since):
        return self._q("SELECT COUNT(*) AS n FROM usage WHERE user_id = ? AND at >= ?", (user_id, since), one=True)["n"]

    def window_start(self, user_id, wid):
        """When the account's current usage window `wid` started (None if it never started)."""
        row = self._q("SELECT started_at FROM usage_windows WHERE user_id = ? AND wid = ?", (user_id, wid), one=True)
        return row["started_at"] if row else None

    def start_window(self, user_id, wid, at):
        self._exec("INSERT INTO usage_windows (user_id, wid, started_at) VALUES (?, ?, ?) "
                   "ON CONFLICT(user_id, wid) DO UPDATE SET started_at = excluded.started_at", (user_id, wid, at))

    # ------------------------------------------------------------------ trusted addresses
    # Addresses an account trusts (an office NAT, its own proxy, a monitoring service). Visitors from them are
    # still scored and shown, but never blocked or rate-limited for that account (see backend/app/trusted.py).
    def trusted(self, user_id):
        rows = self._q(
            "SELECT id, address, note, created_at FROM trusted_addresses WHERE user_id = ? ORDER BY created_at, id",
            (user_id,),
        )
        return [dict(r) for r in rows]

    def count_trusted(self, user_id):
        return self._q("SELECT COUNT(*) AS n FROM trusted_addresses WHERE user_id = ?", (user_id,), one=True)["n"]

    def add_trusted(self, user_id, address, note=""):
        """Returns the new id, or None when this account already trusts that address."""
        try:
            return self._exec(
                "INSERT INTO trusted_addresses (user_id, address, note, created_at) VALUES (?, ?, ?, ?)",
                (user_id, address, note, time.time()),
            )
        except sqlite3.IntegrityError:
            return None

    def delete_trusted(self, user_id, item_id):
        with self._lock, self._db:
            return self._db.execute(
                "DELETE FROM trusted_addresses WHERE id = ? AND user_id = ?", (item_id, user_id)
            ).rowcount
