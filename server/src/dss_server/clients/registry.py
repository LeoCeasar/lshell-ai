"""Transaction-bound enrollment, certificate lifecycle and retirement receipts."""

from dataclasses import dataclass
import hashlib
import hmac
import re
import secrets
from time import time

from cryptography.hazmat.primitives.serialization import Encoding

from dss_shared.authorization import identifier
from dss_shared.canonical import MAX_EXACT_INTEGER

from dss_server.audit.records import record
from dss_server.authentication.certificates import client_csr, fingerprint
from dss_server.errors import ServiceError


_MACHINE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}")
_TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")


@dataclass(frozen=True)
class Machine:
    machine_id: str
    generation: int


def invalidate_pending(db, now, machine, reason):
    rows = db.execute("SELECT id FROM operation_requests WHERE machine_id=? AND generation=? "
                      "AND state IN ('PENDING','CODE_ISSUED','APPROVED')", (machine.machine_id, machine.generation)).fetchall()
    for row in rows:
        db.execute("UPDATE operation_requests SET state='REVOKED' WHERE id=?", (row["id"],))
        db.execute("UPDATE authorization_grants SET code_digest=NULL WHERE request_id=?", (row["id"],))
        record(db, now, "authorization_invalidated", "center", machine_id=machine.machine_id,
               generation=machine.generation, request_id=row["id"], details={"reason": reason})


class Registry:
    def __init__(self, authority, *, secret, clock=time):
        if not isinstance(secret, bytes) or len(secret) < 32:
            raise ValueError("enrollment verifier key requires at least 32 bytes")
        self.authority = authority
        self.secret = secret
        self.clock = clock

    def _token_digest(self, token):
        if not isinstance(token, str) or not _TOKEN.fullmatch(token):
            raise ServiceError("ENROLLMENT_DENIED", 401)
        return hmac.digest(self.secret, b"dss-enrollment-v1\0" + token.encode("ascii"), "sha256")

    def _retirement_digest(self, token):
        if not isinstance(token, str) or not _TOKEN.fullmatch(token):
            raise ServiceError("RETIREMENT_PROOF_DENIED", 401)
        return hmac.digest(self.secret, b"dss-retirement-v1\0" + token.encode("ascii"), "sha256")

    def _next_generation(self, db, machine_id):
        previous = db.execute("SELECT MAX(generation) FROM clients WHERE machine_id=?", (machine_id,)).fetchone()[0]
        return (previous or 0) + 1

    def enroll(self, db, machine_id, lifetime, *, actor=None):
        if not isinstance(machine_id, str) or not _MACHINE.fullmatch(machine_id):
            raise ServiceError("INVALID_MACHINE_ID")
        if type(lifetime) is not int or not 1 <= lifetime <= 600:
            raise ServiceError("INVALID_ENROLLMENT_LIFETIME")
        now = int(self.clock())
        if self._active(db, machine_id) is not None:
            raise ServiceError("MACHINE_ALREADY_BOUND", 409)
        token = secrets.token_urlsafe(32)
        db.execute("DELETE FROM enrollments WHERE expires<=?", (now,))
        generation = self._next_generation(db, machine_id)
        db.execute("INSERT INTO enrollments(digest,machine_id,generation,expires) VALUES(?,?,?,?)",
                   (self._token_digest(token), machine_id, generation, now + lifetime))
        record(db, now, "enrollment_created", "administrator", actor=actor, machine_id=machine_id)
        return token

    def _active(self, db, machine_id):
        row = db.execute("SELECT generation FROM clients WHERE machine_id=? AND active=1", (machine_id,)).fetchone()
        return Machine(machine_id, row["generation"]) if row else None

    def active(self, db, machine_id):
        current = self._active(db, machine_id)
        if current is None:
            raise ServiceError("MACHINE_NOT_FOUND", 404)
        return current

    def _new_certificate(self, db, machine, csr, now):
        certificate, end = self.authority.issue(machine.machine_id, csr, now)
        db.execute("INSERT INTO client_certificates(fingerprint,machine_id,generation,certificate,expires) VALUES(?,?,?,?,?)",
                   (fingerprint(certificate), machine.machine_id, machine.generation, certificate, end))
        return {"machine_id": machine.machine_id, "binding_generation": machine.generation,
                "certificate": certificate, "certificate_expires_at": end}

    def register(self, db, token, csr):
        now = int(self.clock())
        digest = self._token_digest(token)
        enrollment = db.execute("SELECT * FROM enrollments WHERE digest=? AND used_at IS NULL AND expires>?",
                                (digest, now)).fetchone()
        if enrollment is None:
            raise ServiceError("ENROLLMENT_DENIED", 401)
        parsed = client_csr(csr)
        machine_id = enrollment["machine_id"]
        if self._active(db, machine_id) is not None:
            raise ServiceError("MACHINE_ALREADY_BOUND", 409)
        machine = Machine(machine_id, self._next_generation(db, machine_id))
        if machine.generation != enrollment["generation"]:
            raise ServiceError("ENROLLMENT_DENIED", 401)
        if machine.generation > MAX_EXACT_INTEGER:
            raise ServiceError("BINDING_GENERATION_EXHAUSTED", 409)
        retirement_token = secrets.token_urlsafe(32)
        db.execute("INSERT INTO clients(machine_id,generation,created,retirement_digest) VALUES(?,?,?,?)",
                   (machine_id, machine.generation, now, self._retirement_digest(retirement_token)))
        result = self._new_certificate(db, machine, parsed, now)
        db.execute("UPDATE enrollments SET used_at=? WHERE digest=?", (now, digest))
        record(db, now, "machine_registered", "machine", machine_id=machine_id, generation=machine.generation)
        return {**result, "retirement_token": retirement_token}

    def _certificate(self, db, credential, now):
        row = db.execute("SELECT cert.*, cli.active FROM client_certificates cert JOIN clients cli "
                         "USING(machine_id,generation) WHERE cert.fingerprint=? AND cert.expires>?", (credential, now)).fetchone()
        if row is None:
            raise ServiceError("MACHINE_IDENTITY_DENIED", 401)
        return row

    def authenticate(self, db, credential):
        row = self._certificate(db, credential, int(self.clock()))
        if not row["active"] or row["status"] != "active":
            raise ServiceError("MACHINE_IDENTITY_DENIED", 401)
        return Machine(row["machine_id"], row["generation"])

    def rotate(self, db, credential, csr):
        now = int(self.clock())
        old = self._certificate(db, credential, now)
        parsed = client_csr(csr)
        digest = hashlib.sha256(parsed.public_bytes(Encoding.DER)).hexdigest()
        if not old["active"]:
            raise ServiceError("MACHINE_IDENTITY_DENIED", 401)
        machine = Machine(old["machine_id"], old["generation"])
        if old["status"] == "rotated" and old["rotation_csr"] == digest:
            # An unexpired predecessor may retrieve only its completed CSR's
            # public certificate, while every ordinary route still rejects it.
            successor = self._certificate(db, old["rotated_to"], now)
            if successor["status"] == "active":
                return {"machine_id": machine.machine_id, "binding_generation": machine.generation,
                        "certificate": successor["certificate"], "certificate_expires_at": successor["expires"]}
        if old["status"] != "active":
            raise ServiceError("MACHINE_IDENTITY_DENIED", 401)
        db.execute("UPDATE client_certificates SET status='rotated' WHERE fingerprint=?", (credential,))
        result = self._new_certificate(db, machine, parsed, now)
        db.execute("UPDATE client_certificates SET rotated_to=?,rotation_csr=?,rotation_time=? WHERE fingerprint=?",
                   (fingerprint(result["certificate"]), digest, now, credential))
        record(db, now, "machine_certificate_rotated", "machine", machine_id=machine.machine_id, generation=machine.generation)
        return result

    def _retire(self, db, machine, now, reason, *, actor=None):
        db.execute("UPDATE clients SET active=0,retired_at=?,retired_reason=? WHERE machine_id=? AND generation=?",
                   (now, reason, machine.machine_id, machine.generation))
        db.execute("UPDATE client_certificates SET status='revoked' WHERE machine_id=? AND generation=?",
                   (machine.machine_id, machine.generation))
        db.execute("DELETE FROM enrollments WHERE machine_id=? AND generation<=? AND used_at IS NULL",
                   (machine.machine_id, machine.generation))
        invalidate_pending(db, now, machine, reason.upper())
        record(db, now, "machine_" + reason, "administrator" if actor is not None else "machine", actor=actor,
               machine_id=machine.machine_id, generation=machine.generation)

    def revoke(self, db, machine_id, generation, *, actor):
        active = self.active(db, machine_id)
        if type(generation) is not int or active.generation != generation:
            raise ServiceError("STALE_BINDING", 409)
        self._retire(db, active, int(self.clock()), "revoked", actor=actor)

    def unbind(self, db, credential, event_id, generation, *, machine_id=None, retirement_token=None):
        if not identifier(event_id) or type(generation) is not int or generation <= 0:
            raise ServiceError("INVALID_UNBIND_EVENT")
        now = int(self.clock())
        if credential is not None:
            cert = self._certificate(db, credential, now)
            if generation != cert["generation"]:
                raise ServiceError("STALE_BINDING", 409)
            machine = Machine(cert["machine_id"], generation)
            active = cert["active"] and cert["status"] == "active"
        else:
            if not isinstance(machine_id, str) or not _MACHINE.fullmatch(machine_id):
                raise ServiceError("RETIREMENT_PROOF_DENIED", 401)
            proof = self._retirement_digest(retirement_token)
            binding = db.execute("SELECT active,retirement_digest,retired_at FROM clients WHERE machine_id=? AND generation=?",
                                 (machine_id, generation)).fetchone()
            if binding is None or not hmac.compare_digest(binding["retirement_digest"], proof):
                raise ServiceError("RETIREMENT_PROOF_DENIED", 401)
            machine = Machine(machine_id, generation)
            active = binding["active"]
        values = (machine.machine_id, generation, event_id)
        receipt = db.execute("SELECT acknowledged_at FROM client_unbind_events "
                             "WHERE machine_id=? AND generation=? AND event_id=?", values).fetchone()
        if receipt is not None:
            now = receipt["acknowledged_at"]
        elif credential is None and not active:
            # An already retired generation needs no new mutation. The scoped
            # proof can close the client's retry queue even after admin revocation.
            now = binding["retired_at"]
        else:
            if not active:
                raise ServiceError("MACHINE_IDENTITY_DENIED", 401)
            db.execute("INSERT INTO client_unbind_events VALUES(?,?,?,?,?)", (*values, credential, now))
            self._retire(db, machine, now, "unbound")
        return {"event_id": event_id, "machine_id": machine.machine_id, "binding_generation": generation, "acknowledged_at": now}
