"""Signed, machine-bound policy leases with monotonic publication."""

import base64
import hashlib
import hmac
from time import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dss_shared.canonical import MAX_EXACT_INTEGER, canonical_bytes, decode_canonical
from dss_shared.policy import Decision, PolicyTable, PRODUCT_HARD_DENY, strictest
from dss_shared.policy_lease import MAX_POLICY_LEASE_SECONDS, POLICY_LEASE_DOMAIN as DOMAIN, POLICY_LEASE_SCHEMA

from dss_server.audit.records import record
from dss_server.clients.registry import invalidate_pending
from dss_server.errors import ServiceError


EMPTY_POLICY = {"version": 2, "default_action": "deny", "permissions": {}}
_REVIEWED = frozenset({"system.uptime", "system.cpu", "system.memory", "system.disk_usage", "gpu.status",
                       "system.dmesg.read", "system.journalctl.read", "docker.ps", "docker.logs", "docker.inspect",
                       "docker.restart", "api.health"})


def policy_expands(old, new):
    if old.baseline != new.baseline:
        return True
    if new.baseline is not None and old.rules.keys() - new.rules.keys():
        # Removing an explicit rule can expose a more permissive baseline.
        return True
    for operation, rule in new.rules.items():
        if rule.decision is Decision.DENY:
            continue
        prior = old.rules.get(operation)
        if (prior is None or strictest(prior.decision, rule.decision) is not rule.decision
                or (prior.requires_online and not rule.requires_online)
                or prior.constraints.intersect(rule.constraints) != rule.constraints):
            return True
    return False


class Policies:
    def __init__(self, signing_key, *, clock=time, lease_seconds=3600):
        if (not isinstance(signing_key, Ed25519PrivateKey) or type(lease_seconds) is not int
                or not 1 <= lease_seconds <= MAX_POLICY_LEASE_SECONDS):
            raise ValueError("invalid policy signing configuration")
        self.key = signing_key
        self.clock = clock
        self.lease_seconds = lease_seconds
        self.key_id = hashlib.sha256(signing_key.public_key().public_bytes_raw()).hexdigest()

    def _head(self, db, machine):
        return db.execute("SELECT * FROM policy_versions WHERE machine_id=? AND generation=? ORDER BY version DESC LIMIT 1",
                          (machine.machine_id, machine.generation)).fetchone()

    def _envelope(self, row):
        return {"document": decode_canonical(row["document"]), "signature": row["signature"]}

    def _sign(self, machine, version, policy, now):
        content = {"machine_id": machine.machine_id, "binding_generation": machine.generation,
                   "policy_version": version, "policy": policy}
        digest = hashlib.sha256(canonical_bytes(content)).hexdigest()
        document = {**content, "schema_version": POLICY_LEASE_SCHEMA, "issued_at": now, "expires_at": now + self.lease_seconds,
                    "key_id": self.key_id, "policy_digest": digest}
        payload = canonical_bytes(document)
        signature = base64.b64encode(self.key.sign(DOMAIN + payload)).decode("ascii")
        return document, payload, signature

    def _insert(self, db, machine, version, policy, actor):
        now = int(self.clock())
        document, payload, signature = self._sign(machine, version, policy, now)
        db.execute("INSERT INTO policy_versions VALUES(?,?,?,?,?,?,?,?)",
                   (machine.machine_id, machine.generation, version, now, document["expires_at"], payload, signature, actor))
        record(db, now, "policy_published", "administrator" if actor is not None else "center", actor=actor,
               machine_id=machine.machine_id, generation=machine.generation, details={"policy_version": version})
        return {"document": document, "signature": signature}

    def initial(self, db, machine):
        return self._insert(db, machine, 1, EMPTY_POLICY, None)

    def current(self, db, machine, *, require_fresh=True, renew=False):
        row = self._head(db, machine)
        now = int(self.clock())
        if row is None:
            raise ServiceError("POLICY_LEASE_UNAVAILABLE", 409)
        if renew and now > row["issued_at"] and row["expires"] - now <= min(300, max(1, self.lease_seconds // 4)):
            policy = decode_canonical(row["document"])["policy"]
            document, payload, signature = self._sign(machine, row["version"], policy, now)
            db.execute("UPDATE policy_versions SET issued_at=?,expires=?,document=?,signature=? "
                       "WHERE machine_id=? AND generation=? AND version=?",
                       (now, document["expires_at"], payload, signature, machine.machine_id, machine.generation, row["version"]))
            record(db, now, "policy_lease_renewed", "machine", machine_id=machine.machine_id,
                   generation=machine.generation, details={"policy_version": row["version"]})
            return {"document": document, "signature": signature}
        if require_fresh and row["expires"] <= now:
            raise ServiceError("POLICY_LEASE_UNAVAILABLE", 409)
        return self._envelope(row)

    def normalize(self, policy):
        table = PolicyTable.from_data(policy)
        if table.baseline not in (None, "dss-v1-2-candidate-1"):
            raise ServiceError("UNRECOGNIZED_POLICY_BASELINE")
        for operation, rule in table.rules.items():
            if rule.decision is Decision.DENY:
                continue
            if operation in PRODUCT_HARD_DENY or operation not in _REVIEWED:
                raise ServiceError("POLICY_CAPABILITY_UNAVAILABLE")
            if operation == "docker.restart" and (rule.decision is not Decision.APPROVAL
                    or not rule.constraints.values.get("containers")
                    or rule.constraints.values.keys() - {"containers", "cooldown_seconds", "timeout_seconds", "max_output_bytes"}):
                raise ServiceError("INVALID_RESTART_POLICY")
        normalized = {"version": 2, "default_action": "deny", "permissions": {key: {
            "decision": rule.decision.value, "constraints": rule.constraints.as_data(), "requires_online": rule.requires_online,
        } for key, rule in table.rules.items()}}
        if table.baseline is not None:
            normalized["baseline"] = table.baseline
        if table.revision is not None:
            normalized["revision"] = table.revision
        return table, normalized

    def preview(self, db, machine, policy, *, expected):
        current = self.current(db, machine, require_fresh=False)["document"]
        if type(expected) is not int or current["policy_version"] != expected or expected >= MAX_EXACT_INTEGER:
            raise ServiceError("STALE_POLICY_VERSION", 409)
        table, normalized = self.normalize(policy)
        required = policy_expands(PolicyTable.from_data(current["policy"]), table)
        digest = hashlib.sha256(canonical_bytes({"machine_id": machine.machine_id, "binding_generation": machine.generation,
                                                 "previous_version": expected, "policy": normalized})).hexdigest()
        return normalized, digest, required

    def publish(self, db, machine, policy, *, expected, confirmation, actor):
        normalized, digest, required = self.preview(db, machine, policy, expected=expected)
        if (required or confirmation is not None) and (not isinstance(confirmation, str)
                or len(confirmation) != 64 or not confirmation.isascii() or not hmac.compare_digest(digest, confirmation)):
            raise ServiceError("POLICY_CONFIRMATION_REQUIRED", 409, details={"confirmation_digest": digest})
        signed = self._insert(db, machine, expected + 1, normalized, actor)
        invalidate_pending(db, int(self.clock()), machine, "POLICY_CHANGED")
        return signed
