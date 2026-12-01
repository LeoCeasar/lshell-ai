"""Protected SQLite transactions for local approval and execution state."""

from contextlib import contextmanager
import hashlib
import hmac
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
from time import time

from dss_shared.authorization import OperationBinding, RequestState, can_transition, identifier
from dss_shared.canonical import MAX_EXACT_INTEGER, canonical_bytes, decode_canonical


STORE_DIRECTORY = Path("/var/lib/dss/authorization")
_CODE = re.compile(r"[0-9]{8}")
_WAITING = ("PENDING", "CODE_ISSUED", "APPROVED")
_SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1), provider TEXT NOT NULL, epoch INTEGER NOT NULL,
    clock INTEGER NOT NULL, generation INTEGER NOT NULL, secret BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS requests (
    id TEXT PRIMARY KEY, uid INTEGER NOT NULL, pid INTEGER, resource TEXT NOT NULL, generation INTEGER NOT NULL,
    binding BLOB NOT NULL, digest TEXT NOT NULL, created INTEGER NOT NULL, expires INTEGER NOT NULL,
    state TEXT NOT NULL, reason TEXT, code BLOB, grant_expires INTEGER, approved_at INTEGER,
    mistakes INTEGER NOT NULL DEFAULT 0,
    issued INTEGER NOT NULL DEFAULT 0, result BLOB, log_missing INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS requests_dispatch ON requests(state, uid, resource);
CREATE TABLE IF NOT EXISTS previous_codes (
    request TEXT NOT NULL REFERENCES requests(id), verifier BLOB NOT NULL, PRIMARY KEY(request, verifier)
);
CREATE TABLE IF NOT EXISTS redemption_limits (scope TEXT PRIMARY KEY, window INTEGER NOT NULL, used INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS submitted_resources (resource TEXT PRIMARY KEY, last_submission INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp INTEGER NOT NULL, request TEXT REFERENCES requests(id),
    actor INTEGER, event TEXT NOT NULL, state TEXT, reason TEXT, details BLOB
);
CREATE TABLE IF NOT EXISTS managed_binding (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1), serial TEXT NOT NULL,
    phase TEXT NOT NULL CHECK(phase IN ('joining','managed','retiring')),
    machine_id TEXT NOT NULL, binding_generation INTEGER NOT NULL,
    trust BLOB NOT NULL, credential BLOB NOT NULL, retirement_token TEXT NOT NULL, lease BLOB NOT NULL,
    generation_floor INTEGER NOT NULL, local_generation INTEGER
);
CREATE TABLE IF NOT EXISTS binding_retirements (
    event_id TEXT PRIMARY KEY, machine_id TEXT NOT NULL, binding_generation INTEGER NOT NULL,
    trust BLOB NOT NULL, proof TEXT NOT NULL, created INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS binding_generations (
    authority TEXT NOT NULL, machine_id TEXT NOT NULL, generation INTEGER NOT NULL,
    PRIMARY KEY(authority,machine_id)
);
CREATE TABLE IF NOT EXISTS binding_rotation (
    singleton INTEGER PRIMARY KEY REFERENCES managed_binding(singleton) ON DELETE CASCADE,
    csr TEXT NOT NULL, private_key TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS binding_previous_policy (
    singleton INTEGER PRIMARY KEY REFERENCES managed_binding(singleton) ON DELETE CASCADE,
    document BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS binding_sync_sources (
    singleton INTEGER PRIMARY KEY REFERENCES managed_binding(singleton) ON DELETE CASCADE,
    config BLOB NOT NULL, registry BLOB NOT NULL, defaults BLOB NOT NULL, boundary BLOB NOT NULL, overrides BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS binding_policy_progress (
    singleton INTEGER PRIMARY KEY REFERENCES managed_binding(singleton) ON DELETE CASCADE,
    observed BLOB, acknowledgement BLOB, sequence INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS binding_active_stamp (
    singleton INTEGER PRIMARY KEY REFERENCES managed_binding(singleton) ON DELETE CASCADE,
    stamp BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS remote_requests (
    request_id TEXT PRIMARY KEY REFERENCES requests(id), serial TEXT NOT NULL,
    policy_version INTEGER NOT NULL, consumption_confirmed INTEGER NOT NULL DEFAULT 0
        CHECK(consumption_confirmed IN (0,1)),
    summary_closed INTEGER NOT NULL DEFAULT 0 CHECK(summary_closed IN (0,1))
);
CREATE INDEX IF NOT EXISTS remote_requests_binding ON remote_requests(serial);
CREATE TABLE IF NOT EXISTS remote_outbox (
    request_id TEXT PRIMARY KEY REFERENCES remote_requests(request_id), payload BLOB NOT NULL,
    disposition TEXT NOT NULL CHECK(disposition IN ('new','retry')),
    attempted_at INTEGER NOT NULL DEFAULT 0
);
"""


def local_machine_id():
    from dss_client.policy.snapshot import read_protected_file

    machine_id = read_protected_file(Path("/etc/machine-id"), 33).decode("ascii").strip()
    if not re.fullmatch(r"[0-9a-f]{32}", machine_id) or machine_id == "0" * 32:
        raise OSError("local machine identity is unavailable")
    return machine_id


class ApprovalError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


class LocalStore:
    def __init__(self, directory=STORE_DIRECTORY, *, machine_id, clock=time, owner=0):
        self.directory = Path(directory)
        self.path = self.directory / "local.sqlite3"
        self.machine_id = machine_id
        self.clock = clock
        self.owner = owner
        if not identifier(machine_id) or not self.directory.is_absolute() or ".." in self.directory.parts:
            raise ValueError("invalid local approval storage configuration")
        self._initialize()

    def _check_directory(self, directory):
        for path in (directory, *directory.parents):
            info = path.lstat()
            sticky_system = path != self.directory and info.st_uid == 0 and info.st_mode & stat.S_ISVTX
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, self.owner)
                    or (info.st_mode & 0o022 and not sticky_system)
                    or (path == self.directory and (info.st_mode & 0o077 or info.st_uid != self.owner))):
                raise OSError("local approval directory is not protected")

    def _initialize(self):
        self._check_directory(self.directory.parent)
        self.directory.mkdir(mode=0o700, exist_ok=True)
        self._check_directory(self.directory)
        try:
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            pass
        else:
            os.close(fd)
        database = self._connect()
        try:
            database.executescript("BEGIN IMMEDIATE;\n" + _SCHEMA)
            version = database.execute("PRAGMA user_version").fetchone()[0]
            if version not in (0, 1, 2, 3, 4):
                raise OSError("unsupported local approval database")
            if version == 1:
                requests = {row["name"] for row in database.execute("PRAGMA table_info(requests)")}
                audit = {row["name"] for row in database.execute("PRAGMA table_info(audit)")}
                if "pid" not in requests:
                    database.execute("ALTER TABLE requests ADD COLUMN pid INTEGER")
                if "approved_at" not in requests:
                    database.execute("ALTER TABLE requests ADD COLUMN approved_at INTEGER")
                if "details" not in audit:
                    database.execute("ALTER TABLE audit ADD COLUMN details BLOB")
                database.execute("UPDATE requests SET approved_at=COALESCE(approved_at, created)*1000 WHERE state='APPROVED'")
            if version < 4:
                remote = {row["name"] for row in database.execute("PRAGMA table_info(remote_requests)")}
                if "summary_closed" not in remote:
                    database.execute("ALTER TABLE remote_requests ADD COLUMN summary_closed INTEGER NOT NULL DEFAULT 0 "
                                     "CHECK(summary_closed IN (0,1))")
                database.execute("UPDATE remote_requests SET summary_closed=1 WHERE request_id IN "
                                 "(SELECT request_id FROM remote_outbox WHERE disposition='delivered')")
                database.execute("DELETE FROM remote_outbox WHERE disposition='delivered'")
            database.execute("INSERT OR IGNORE INTO settings VALUES (1, 'disabled', 1, 0, 0, ?)",
                             (secrets.token_bytes(32),))
            database.execute("PRAGMA user_version=4")
            database.commit()
        finally:
            database.close()

    def _connect(self):
        self._check_directory(self.directory)
        info = self.path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != self.owner or info.st_mode & 0o177 or info.st_nlink != 1:
            raise OSError("local approval database is not protected")
        database = sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True, timeout=1, isolation_level=None)
        try:
            database.row_factory = sqlite3.Row
            database.execute("PRAGMA trusted_schema=OFF")
            database.execute("PRAGMA synchronous=FULL")
            database.execute("PRAGMA foreign_keys=ON")
        except sqlite3.Error:
            database.close()
            raise
        return database

    @contextmanager
    def _transaction(self):
        database = self._connect()
        try:
            database.execute("BEGIN IMMEDIATE")
            config = database.execute("SELECT * FROM settings WHERE singleton=1").fetchone()
            now = max(config["clock"], int(self.clock()))
            if now > config["clock"]:
                database.execute("UPDATE settings SET clock=? WHERE singleton=1", (now,))
            try:
                yield database, config, now
            except ApprovalError:
                # Expected denials can carry an expiry, attempt counter or audit event.
                database.commit()
                raise
            else:
                database.commit()
        finally:
            database.close()

    @staticmethod
    def _event(db, now, *, event, request=None, state=None, actor=None, reason=None, details=None):
        db.execute("INSERT INTO audit(timestamp, request, actor, event, state, reason, details) VALUES (?, ?, ?, ?, ?, ?, ?)",
                   (now, request, actor, event, state, reason, canonical_bytes(details) if details else None))

    def _transition(self, db, now, row, state, event, *, reason=None, actor=None):
        if not can_transition(RequestState(row["state"]), RequestState(state)):
            raise ApprovalError("INVALID_STATE")
        db.execute("UPDATE requests SET state=?, reason=?, code=NULL WHERE id=?", (state, reason, row["id"]))
        self._event(db, now, event=event, request=row["id"], state=state, actor=actor, reason=reason)

    def access_denied(self, uid):
        with self._transaction() as (db, _, now):
            self._event(db, now, event="admin_access_denied", actor=uid, reason="ADMIN_IDENTITY_DENIED")

    def observe_dispatch(self, binding, *, started=False):
        with self._transaction() as (db, config, now):
            row = self._get(db, now, binding.request_id)
            self._match(row, config, binding)
            if row["state"] != "APPROVED":
                return False
            if row["approved_at"] + 2000 < self._timestamp_ms(now):
                self._transition(db, now, row, "FAILED", "execution_denied", reason="DISPATCH_DEADLINE")
                return False
            event = "dispatch_started" if started else "approval_observed"
            self._event(db, now, event=event, request=row["id"], state="APPROVED")
            return True

    def _timestamp_ms(self, now):
        return int(max(now, self.clock()) * 1000)

    def _expire(self, db, now):
        for row in db.execute(
            "SELECT * FROM requests WHERE state IN ('PENDING','CODE_ISSUED','APPROVED') "
            "AND (expires<=? OR (state='APPROVED' AND grant_expires<=?))", (now, now),
        ).fetchall():
            self._transition(db, now, row, "EXPIRED", "expired", reason="REQUEST_EXPIRED")

    def _get(self, db, now, request_id):
        if not identifier(request_id):
            raise ApprovalError("REQUEST_NOT_FOUND")
        self._expire(db, now)
        row = db.execute("SELECT * FROM requests WHERE id=?", (request_id,)).fetchone()
        if row is None:
            raise ApprovalError("REQUEST_NOT_FOUND")
        return row

    @staticmethod
    def _binding(row):
        binding = OperationBinding(**decode_canonical(row["binding"]))
        if (not hmac.compare_digest(binding.digest, row["digest"]) or binding.request_id != row["id"]
                or binding.requester_uid != row["uid"] or binding.resource_id != row["resource"]
                or binding.policy_generation != row["generation"]):
            raise OSError("local approval binding drift")
        return binding

    def _match(self, row, config, binding):
        stored = self._binding(row)
        if (stored != binding or binding.machine_id != self.machine_id
                or binding.binding_generation != config["epoch"] or binding.policy_generation != config["generation"]):
            raise ApprovalError("BINDING_CHANGED")
        if config["provider"] != "local":
            raise ApprovalError("AUTHORIZATION_UNAVAILABLE")

    def _administer(self, row, config, actor):
        if type(actor) is not int or actor < 0 or row["uid"] == actor:
            raise ApprovalError("ADMIN_IDENTITY_DENIED")
        if row["state"] == "EXPIRED":
            raise ApprovalError("REQUEST_EXPIRED")
        self._match(row, config, self._binding(row))

    def _revoke_waiting(self, db, now, reason, actor=None):
        for row in db.execute("SELECT * FROM requests WHERE state IN ('PENDING','CODE_ISSUED','APPROVED')").fetchall():
            self._transition(db, now, row, "REVOKED", "invalidated", reason=reason, actor=actor)

    def configure(self, provider, *, actor):
        if provider not in ("local", "disabled"):
            raise ApprovalError("INVALID_PROVIDER")
        with self._transaction() as (db, config, now):
            if provider == "local" and db.execute("SELECT 1 FROM managed_binding").fetchone() is not None:
                raise ApprovalError("MANAGED_BINDING_PRESENT")
            if config["provider"] != provider:
                self._revoke_waiting(db, now, "PROVIDER_CHANGED", actor)
                db.execute("UPDATE settings SET provider=?, epoch=epoch+1 WHERE singleton=1", (provider,))
                self._event(db, now, event="provider_changed", actor=actor, details={
                    "previous": config["provider"], "provider": provider, "policy_generation": config["generation"],
                    "binding_generation": config["epoch"] + 1, "result": "applied",
                })
        return provider

    def provider(self):
        with self._transaction() as (_, config, _now):
            return config["provider"]

    def has_managed_binding(self):
        return self.binding_publication() is not None

    def binding_publication(self):
        with self._transaction() as (db, _, _now):
            row = db.execute("SELECT serial,phase,local_generation FROM managed_binding").fetchone()
            return tuple(row) if row else None

    def policy_generation(self):
        with self._transaction() as (_, config, _now):
            return config["generation"]

    def advance_policy(self, generation):
        if type(generation) is not int or not 1 <= generation <= MAX_EXACT_INTEGER:
            raise ApprovalError("INVALID_GENERATION")
        with self._transaction() as (db, config, now):
            if generation < config["generation"]:
                raise ApprovalError("POLICY_GENERATION_REVERSED")
            if generation > config["generation"]:
                self._expire(db, now)
                self._revoke_waiting(db, now, "POLICY_CHANGED")
                db.execute("UPDATE settings SET generation=? WHERE singleton=1", (generation,))

    def create(self, uid, operation, parameters, *, generation, resource_id, pid=None):
        if pid is not None and (type(pid) is not int or not 0 < pid < (1 << 31)):
            raise ValueError("invalid audited peer PID")
        self.advance_policy(generation)
        with self._transaction() as (db, config, now):
            if config["provider"] != "local" or generation != config["generation"]:
                raise ApprovalError("AUTHORIZATION_UNAVAILABLE")
            self._expire(db, now)
            counts = db.execute("SELECT COUNT(*), SUM(uid=?) FROM requests "
                                "WHERE state IN ('PENDING','CODE_ISSUED','APPROVED')", (uid,)).fetchone()
            if counts[0] >= 128 or (counts[1] or 0) >= 16:
                raise ApprovalError("REQUEST_LIMIT_REACHED")
            binding = OperationBinding(secrets.token_hex(16), self.machine_id, uid, operation, parameters,
                                       resource_id, generation, config["epoch"])
            db.execute("INSERT INTO requests(id, uid, pid, resource, generation, binding, digest, created, expires, state) "
                       "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING')", (binding.request_id, uid, pid, resource_id, generation,
                        canonical_bytes(binding.as_data()), binding.digest, now, now + 300))
            self._event(db, now, event="requested", request=binding.request_id, actor=uid, state="PENDING")
            return binding

    @staticmethod
    def _verifier(secret, request_id, code):
        return hmac.digest(secret, request_id.encode("ascii") + b":" + code.encode("ascii"), hashlib.sha256)

    def issue(self, request_id, *, actor):
        with self._transaction() as (db, config, now):
            row = self._get(db, now, request_id)
            self._administer(row, config, actor)
            if row["state"] not in ("PENDING", "CODE_ISSUED"):
                raise ApprovalError("INVALID_STATE")
            if row["issued"] >= 8:
                raise ApprovalError("ISSUANCE_LIMIT_REACHED")
            for _ in range(10):
                code = f"{secrets.randbelow(100_000_000):08d}"
                verifier = self._verifier(config["secret"], request_id, code)
                inserted = db.execute("INSERT OR IGNORE INTO previous_codes VALUES (?, ?)", (request_id, verifier))
                if inserted.rowcount:
                    break
            else:
                raise ApprovalError("CREDENTIAL_UNAVAILABLE")
            self._transition(db, now, row, "CODE_ISSUED", "code_issued", actor=actor)
            db.execute("UPDATE requests SET code=?, grant_expires=?, issued=issued+1 WHERE id=?",
                       (verifier, min(row["expires"], now + 120), request_id))
            return code

    def approve(self, request_id, *, actor):
        with self._transaction() as (db, config, now):
            row = self._get(db, now, request_id)
            self._administer(row, config, actor)
            self._transition(db, now, row, "APPROVED", "approved", actor=actor)
            db.execute("UPDATE requests SET grant_expires=?, approved_at=? WHERE id=?",
                       (min(row["expires"], now + 120), self._timestamp_ms(now), request_id))

    def redeem(self, request_id, code, *, actor):
        with self._transaction() as (db, config, now):
            row = self._get(db, now, request_id)
            self._administer(row, config, actor)
            if row["state"] != "CODE_ISSUED":
                raise ApprovalError("INVALID_STATE")
            if row["grant_expires"] <= now:
                self._event(db, now, event="code_denied", request=request_id, actor=actor, reason="CODE_EXPIRED")
                raise ApprovalError("CODE_EXPIRED")
            throttled = False
            for scope, threshold, seconds in ((f"user:{row['uid']}", 8, 60),
                                              (f"machine:{self.machine_id}", 20, 60), ("global", 80, 600)):
                db.execute("INSERT INTO redemption_limits VALUES (?, ?, 1) ON CONFLICT(scope) DO UPDATE SET "
                           "used=CASE WHEN window=excluded.window THEN used+1 ELSE 1 END, window=excluded.window",
                           (scope, now // seconds))
                if db.execute("SELECT used FROM redemption_limits WHERE scope=?", (scope,)).fetchone()[0] > threshold:
                    throttled = True
            if throttled:
                self._transition(db, now, row, "REVOKED", "code_denied", reason="RATE_LIMITED", actor=actor)
                raise ApprovalError("RATE_LIMITED")
            probe = self._verifier(config["secret"], request_id, code) if isinstance(code, str) and _CODE.fullmatch(code) else b""
            if not hmac.compare_digest(probe, row["code"]):
                db.execute("UPDATE requests SET mistakes=mistakes+1 WHERE id=?", (request_id,))
                if row["mistakes"] >= 2:
                    self._transition(db, now, row, "REVOKED", "code_denied", reason="RATE_LIMITED", actor=actor)
                    raise ApprovalError("RATE_LIMITED")
                self._event(db, now, event="code_denied", request=request_id, actor=actor, reason="INVALID_CODE")
                raise ApprovalError("INVALID_CODE")
            self._transition(db, now, row, "APPROVED", "code_redeemed", actor=actor)
            db.execute("UPDATE requests SET approved_at=? WHERE id=?", (self._timestamp_ms(now), request_id))

    def terminate(self, request_id, state, *, actor):
        if state not in ("REJECTED", "REVOKED"):
            raise ApprovalError("INVALID_STATE")
        with self._transaction() as (db, config, now):
            row = self._get(db, now, request_id)
            self._administer(row, config, actor)
            self._transition(db, now, row, state, state.lower(), actor=actor)

    def ready(self):
        with self._transaction() as (db, config, now):
            self._expire(db, now)
            if config["provider"] != "local":
                return []
            return [self._binding(row) for row in db.execute(
                "SELECT * FROM requests WHERE state='APPROVED' "
                "AND id NOT IN (SELECT request_id FROM remote_requests) ORDER BY created,id")]

    def _claim(self, db, now, row, binding, cooldown):
        if row["state"] != "APPROVED":
            raise ApprovalError("INVALID_STATE")
        if db.execute("SELECT 1 FROM requests WHERE resource=? AND state IN ('CONSUMED','EXECUTING')",
                      (binding.resource_id,)).fetchone():
            reason = "RESOURCE_BUSY"
        else:
            last = db.execute("SELECT last_submission FROM submitted_resources WHERE resource=?",
                              (binding.resource_id,)).fetchone()
            reason = "RESOURCE_COOLDOWN" if last and now - last[0] < cooldown else None
        if reason:
            self._transition(db, now, row, "FAILED", "execution_denied", reason=reason)
            raise ApprovalError(reason)
        self._transition(db, now, row, "CONSUMED", "consumed")

    def consume(self, binding, *, cooldown):
        with self._transaction() as (db, config, now):
            row = self._get(db, now, binding.request_id)
            self._match(row, config, binding)
            self._claim(db, now, row, binding, cooldown)

    def _submit_claim(self, db, now, row, resource_id):
        self._transition(db, now, row, "EXECUTING", "submitted")
        db.execute("INSERT INTO submitted_resources VALUES (?, ?) ON CONFLICT(resource) "
                   "DO UPDATE SET last_submission=excluded.last_submission", (resource_id, now))

    def mark_submitted(self, binding):
        with self._transaction() as (db, config, now):
            row = self._get(db, now, binding.request_id)
            self._match(row, config, binding)
            self._submit_claim(db, now, row, binding.resource_id)

    def fail_before_submission(self, request_id, reason):
        with self._transaction() as (db, _, now):
            row = self._get(db, now, request_id)
            self._fail_before_submission(db, now, row, reason)

    def _fail_before_submission(self, db, now, row, reason):
        if row["state"] in ("APPROVED", "CONSUMED"):
            state = "FAILED" if row["state"] == "APPROVED" else "UNKNOWN"
            self._transition(db, now, row, state, "execution_denied", reason=reason)

    def complete(self, request_id, *, state, reason=None, result=None, log_missing=False):
        if state not in ("SUCCESS", "FAILED", "UNKNOWN"):
            raise ApprovalError("INVALID_STATE")
        payload = canonical_bytes(result) if result is not None else None
        if payload is not None and len(payload) > 4096:
            raise ValueError("execution state summary too large")
        with self._transaction() as (db, _, now):
            row = self._get(db, now, request_id)
            if row["state"] == state and row["reason"] == reason and row["result"] == payload:
                return
            self._transition(db, now, row, state, "execution_result", reason=reason)
            db.execute("UPDATE requests SET result=?, log_missing=? WHERE id=?", (payload, int(log_missing), request_id))

    def mark_log_recorded(self, request_id):
        with self._transaction() as (db, _, now):
            row = self._get(db, now, request_id)
            if row["state"] not in ("SUCCESS", "FAILED", "UNKNOWN") or row["result"] is None:
                raise ApprovalError("INVALID_STATE")
            db.execute("UPDATE requests SET log_missing=0 WHERE id=?", (request_id,))

    def finalize_result(self, request_id, *, log_recorded, elapsed_ms):
        if log_recorded:
            self.mark_log_recorded(request_id)

    def recover(self):
        with self._transaction() as (db, _, now):
            self._expire(db, now)
            rows = db.execute("SELECT * FROM requests WHERE state IN ('APPROVED','CONSUMED','EXECUTING')").fetchall()
            for row in rows:
                state = "FAILED" if row["state"] == "APPROVED" else "UNKNOWN"
                self._transition(db, now, row, state, "broker_recovery", reason="BROKER_INTERRUPTED")
                if row["state"] == "EXECUTING":
                    db.execute("UPDATE requests SET log_missing=1 WHERE id=?", (row["id"],))

    def _view(self, row):
        binding = self._binding(row)
        return {"request_id": row["id"], "requester_uid": row["uid"], "requester_pid": row["pid"],
                "operation": binding.operation,
                "parameters": dict(binding.parameters), "resource_id": binding.resource_id, "state": row["state"],
                "policy_generation": row["generation"], "expires": row["expires"], "reason": row["reason"],
                "output_log_missing": bool(row["log_missing"]),
                "result": decode_canonical(row["result"]) if row["result"] is not None else None}

    def lookup(self, request_id, *, uid=None):
        with self._transaction() as (db, _, now):
            try:
                row = self._get(db, now, request_id)
            except ApprovalError as exc:
                if exc.code == "REQUEST_NOT_FOUND":
                    return None
                raise
            return self._view(row) if uid is None or row["uid"] == uid else None

    def list_recent(self):
        with self._transaction() as (db, _, now):
            self._expire(db, now)
            return [self._view(row) for row in db.execute("SELECT * FROM requests ORDER BY created DESC, id LIMIT 32")]
