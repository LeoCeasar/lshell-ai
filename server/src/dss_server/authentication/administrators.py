"""Single-administrator credentials and short-lived opaque API sessions."""

import hashlib
import hmac
import re
import secrets
from time import time

from dss_shared.authorization import identifier

from dss_server.audit.records import record
from dss_server.errors import ServiceError


_TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")


def _password_hash(password, salt):
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=1 << 15, r=8, p=1, maxmem=64 * 1024 * 1024)


class Administrators:
    def __init__(self, *, clock=time):
        self.clock = clock

    def create(self, db, username, password):
        if not identifier(username) or not isinstance(password, str) or not 12 <= len(password) <= 256:
            raise ServiceError("INVALID_ADMINISTRATOR_CREDENTIALS")
        if db.execute("SELECT 1 FROM administrators WHERE enabled=1 OR username=? LIMIT 1", (username,)).fetchone():
            raise ServiceError("ADMINISTRATOR_ALREADY_CONFIGURED", 409)
        salt = secrets.token_bytes(16)
        stored = f"{salt.hex()}:{_password_hash(password, salt).hex()}"
        actor = secrets.token_hex(16)
        db.execute("INSERT INTO administrators(id,username,password_hash) VALUES(?,?,?)", (actor, username, stored))
        record(db, int(self.clock()), "administrator_created", "administrator", actor=actor)
        return actor

    @staticmethod
    def verify_password(db, username, password):
        if not identifier(username) or not isinstance(password, str) or not 1 <= len(password) <= 256:
            raise ServiceError("ADMIN_IDENTITY_DENIED", 401)
        row = db.execute("SELECT * FROM administrators WHERE username=? AND enabled=1", (username,)).fetchone()
        salt, expected = row["password_hash"].split(":", 1) if row else ("00" * 16, "00" * 64)
        actual = _password_hash(password, bytes.fromhex(salt))
        if not hmac.compare_digest(actual, bytes.fromhex(expected)) or row is None:
            raise ServiceError("ADMIN_IDENTITY_DENIED", 401)
        return row["id"]

    def configure_totp(self, db, username, password, secret):
        actor = self.verify_password(db, username, password)
        if not isinstance(secret, bytes) or len(secret) != 20:
            raise ValueError("invalid authenticator seed")
        db.execute("INSERT INTO administrator_totp VALUES (?,?,-1) ON CONFLICT(administrator_id) DO UPDATE "
                   "SET secret=excluded.secret,last_counter=-1", (actor, secret))
        db.execute("DELETE FROM browser_sessions WHERE administrator_id=?", (actor,))
        record(db, int(self.clock()), "administrator_totp_configured", "administrator", actor=actor)

    def sign_in(self, db, username, password, *, ttl=900):
        actor = self.verify_password(db, username, password)
        if type(ttl) is not int or not 1 <= ttl <= 1800:
            raise ServiceError("INVALID_SESSION_LIFETIME")
        now = int(self.clock())
        token = secrets.token_urlsafe(32)
        db.execute("DELETE FROM admin_sessions WHERE expires<=?", (now,))
        db.execute("INSERT INTO admin_sessions VALUES(?,?,?)", (self._digest(token), actor, now + ttl))
        record(db, now, "administrator_session_created", "administrator", actor=actor)
        return token

    @staticmethod
    def _digest(token):
        if not isinstance(token, str) or not _TOKEN.fullmatch(token):
            raise ServiceError("ADMIN_IDENTITY_DENIED", 401)
        return hashlib.sha256(token.encode("ascii")).digest()

    def authenticate(self, db, token):
        row = db.execute("SELECT a.id FROM admin_sessions s JOIN administrators a ON a.id=s.administrator_id "
                         "WHERE s.digest=? AND s.expires>? AND a.enabled=1",
                         (self._digest(token), int(self.clock()))).fetchone()
        if row is None:
            raise ServiceError("ADMIN_IDENTITY_DENIED", 401)
        return row["id"]
