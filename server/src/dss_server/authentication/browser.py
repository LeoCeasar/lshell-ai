"""Browser sessions and transaction-scoped TOTP challenges for the console."""

from dataclasses import dataclass
import hashlib
import hmac
import re
import secrets

from dss_server.audit.records import record
from dss_server.errors import ServiceError


COOKIE = "__Host-dss-session"
SESSION_LIFETIME = 900
_WINDOW = 300
_FAILURE_LIMIT = 8
_CODE = re.compile(r"[0-9]{6}")


def authenticator_code(secret, counter):
    digest = hmac.digest(secret, counter.to_bytes(8, "big"), hashlib.sha1)
    start = digest[-1] & 0x0f
    value = int.from_bytes(digest[start:start + 4], "big") & 0x7fffffff
    return f"{value % 1_000_000:06d}"


def csrf_token(token):
    return hashlib.sha256(b"dss-browser-csrf-v1\0" + token.encode("ascii")).hexdigest()


@dataclass(frozen=True)
class BrowserSession:
    actor: str
    username: str


class BrowserAuthentication:
    def __init__(self, administrators):
        self.administrators = administrators

    def _attempt(self, db, scope, now):
        row = db.execute("SELECT window,failures FROM browser_auth_limits WHERE scope=?", (scope,)).fetchone()
        if row is not None and now < row["window"] + _WINDOW:
            if row["failures"] >= _FAILURE_LIMIT:
                raise ServiceError("ADMIN_AUTHENTICATION_THROTTLED", 429)
            return row["window"], row["failures"]
        return now, 0

    @staticmethod
    def _denied(db, scope, now, attempt, code, status, actor=None):
        window, failures = attempt
        db.execute("INSERT INTO browser_auth_limits VALUES(?,?,?) ON CONFLICT(scope) DO UPDATE SET "
                   "window=excluded.window,failures=excluded.failures", (scope, window, failures + 1))
        record(db, now, "administrator_browser_authentication_denied", "administrator", actor=actor,
               details={"stage": scope})
        raise ServiceError(code, status, commit=True)

    @staticmethod
    def _verify_code(db, actor, supplied, now):
        if not isinstance(supplied, str) or not _CODE.fullmatch(supplied):
            return False
        row = db.execute("SELECT secret,last_counter FROM administrator_totp WHERE administrator_id=?", (actor,)).fetchone()
        if row is None:
            return False
        current = now // 30
        # Allow a delayed submission from the immediately preceding time step.
        for counter in (current, current - 1):
            if counter >= 0 and counter > row["last_counter"] and hmac.compare_digest(
                    authenticator_code(row["secret"], counter), supplied):
                db.execute("UPDATE administrator_totp SET last_counter=? WHERE administrator_id=?", (counter, actor))
                return True
        return False

    def login(self, db, username, password, otp):
        now = int(self.administrators.clock())
        scope = "login"
        attempt = self._attempt(db, scope, now)
        try:
            actor = self.administrators.verify_password(db, username, password)
        except ServiceError:
            self._denied(db, scope, now, attempt, "ADMIN_IDENTITY_DENIED", 401)
        if not self._verify_code(db, actor, otp, now):
            self._denied(db, scope, now, attempt, "ADMIN_IDENTITY_DENIED", 401, actor)
        token = secrets.token_urlsafe(32)
        db.execute("DELETE FROM browser_sessions WHERE expires<=?", (now,))
        db.execute("INSERT INTO browser_sessions VALUES(?,?,?)", (self.administrators._digest(token), actor, now + SESSION_LIFETIME))
        db.execute("DELETE FROM browser_auth_limits WHERE scope=?", (scope,))
        record(db, now, "administrator_browser_login", "administrator", actor=actor)
        return token

    def authenticate(self, db, token):
        row = db.execute("SELECT a.id,a.username FROM browser_sessions s JOIN administrators a ON a.id=s.administrator_id "
                         "WHERE s.digest=? AND s.expires>? AND a.enabled=1",
                         (self.administrators._digest(token), int(self.administrators.clock()))).fetchone()
        if row is None:
            raise ServiceError("ADMIN_IDENTITY_DENIED", 401)
        return BrowserSession(*row)

    def step_up(self, db, actor, otp):
        if otp is None:
            raise ServiceError("SECOND_FACTOR_REQUIRED", 403)
        now = int(self.administrators.clock())
        scope = "step_up"
        attempt = self._attempt(db, scope, now)
        if not self._verify_code(db, actor, otp, now):
            self._denied(db, scope, now, attempt, "SECOND_FACTOR_DENIED", 403, actor)
        db.execute("DELETE FROM browser_auth_limits WHERE scope=?", (scope,))

    def logout(self, db, actor, token):
        db.execute("DELETE FROM browser_sessions WHERE digest=?", (self.administrators._digest(token),))
        record(db, int(self.administrators.clock()), "administrator_browser_logout", "administrator", actor=actor)
