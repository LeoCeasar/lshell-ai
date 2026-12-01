"""Central approval transitions. Identity, policy and authorization are checked in one transaction."""

import hashlib
import hmac
import re
import secrets
from time import time

from dss_shared.authorization import OperationBinding, RequestState, can_transition, identifier
from dss_shared.canonical import canonical_bytes, decode_canonical
from dss_shared.policy import Decision, PolicyTable, require_fields
from dss_shared.protocol import EXECUTION_ERROR_CODES, ExecutionSummary

from dss_server.audit.records import record
from dss_server.clients.registry import Machine
from dss_server.errors import ServiceError


_RESOURCE = re.compile(r"[a-f0-9]{64}")
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
_SHORT_CODE = re.compile(r"[0-9]{8}")
_INPUTS = {"requester_uid", "operation", "parameters", "resource_id", "policy_version"}


def _request_view(row):
    data = decode_canonical(row["binding"])
    return {"binding": data, "digest": row["digest"], "state": row["state"], "expires_at": row["expires"],
            "risk": "container_restart"}


class Approvals:
    def __init__(self, policies, *, key, clock=time):
        if not isinstance(key, bytes) or len(key) < 32:
            raise ValueError("short-code verifier key requires at least 32 bytes")
        self.policies = policies
        self.key = key
        self.clock = clock

    def _now(self):
        return int(self.clock())

    def _transition(self, db, row, state, action, *, actor_type, actor=None):
        if not can_transition(RequestState(row["state"]), RequestState(state)):
            raise ServiceError("INVALID_REQUEST_STATE", 409)
        db.execute("UPDATE operation_requests SET state=? WHERE id=?", (state, row["id"]))
        db.execute("UPDATE authorization_grants SET code_digest=NULL WHERE request_id=?", (row["id"],))
        record(db, self._now(), action, actor_type, actor=actor, machine_id=row["machine_id"], generation=row["generation"],
               request_id=row["id"], details={"state": state})
        return {**dict(row), "state": state}

    def _expire(self, db, row):
        now = self._now()
        if (row["state"] in ("PENDING", "CODE_ISSUED", "APPROVED") and
                (row["expires"] <= now or (row["state"] == "APPROVED" and row["grant_expires"] <= now))):
            return self._transition(db, row, "EXPIRED", "request_expired", actor_type="center")
        return row

    def _get(self, db, request_id, machine=None):
        if not identifier(request_id):
            raise ServiceError("REQUEST_NOT_FOUND", 404)
        row = db.execute("SELECT r.*, g.code_digest, g.expires AS grant_expires, g.mistakes,g.issued,g.consumed_at,g.approver,g.redeemer_uid "
                         "FROM operation_requests r JOIN authorization_grants g ON r.id=g.request_id WHERE r.id=?",
                         (request_id,)).fetchone()
        if row is None or (machine and (row["machine_id"], row["generation"]) != (machine.machine_id, machine.generation)):
            raise ServiceError("REQUEST_NOT_FOUND", 404)
        return self._expire(db, row)

    def _binding(self, machine, request_id, data):
        require_fields(data, _INPUTS)
        if data["operation"] != "docker.restart" or type(data["requester_uid"]) is not int or data["requester_uid"] <= 0:
            raise ServiceError("OPERATION_UNAVAILABLE", 403)
        require_fields(data["parameters"], {"container"})
        target = data["parameters"]["container"]
        resource = data["resource_id"]
        if (not isinstance(target, str) or not _NAME.fullmatch(target) or not isinstance(resource, str)
                or not _RESOURCE.fullmatch(resource) or (_RESOURCE.fullmatch(target) and target != resource)):
            raise ServiceError("INVALID_CONTAINER_IDENTITY")
        return OperationBinding(request_id, machine.machine_id, data["requester_uid"], data["operation"],
                                data["parameters"], resource, data["policy_version"], machine.generation)

    def _bound_policy(self, db, binding):
        machine = Machine(binding.machine_id, binding.binding_generation)
        signed = self.policies.current(db, machine)["document"]
        allowed = PolicyTable.from_data(signed["policy"]).rules.get(binding.operation)
        if (signed["policy_version"] != binding.policy_generation or allowed is None
                or allowed.decision is not Decision.APPROVAL
                or binding.parameters["container"] not in allowed.constraints.values.get("containers", ())):
            raise ServiceError("POLICY_DENIED", 403)
        target = db.execute("SELECT active,applied_version,application_state,applied_digest,applied_lease_expires "
                            "FROM clients WHERE machine_id=? AND generation=?",
                            (machine.machine_id, machine.generation)).fetchone()
        if (not target or not target["active"] or target["applied_version"] != binding.policy_generation
                or target["application_state"] != "applied" or target["applied_digest"] != signed["policy_digest"]
                or target["applied_lease_expires"] is None or target["applied_lease_expires"] <= self._now()):
            raise ServiceError("POLICY_NOT_APPLIED", 409)
        return min(target["applied_lease_expires"], signed["expires_at"])

    def create(self, db, machine, data):
        require_fields(data, _INPUTS | {"request_id"})
        request_id = data["request_id"]
        binding = self._binding(machine, request_id, {k: data[k] for k in _INPUTS})
        existing = db.execute("SELECT machine_id,generation,digest FROM operation_requests WHERE id=?", (request_id,)).fetchone()
        if existing:
            if (existing["machine_id"], existing["generation"], existing["digest"]) != (machine.machine_id, machine.generation, binding.digest):
                raise ServiceError("REQUEST_ID_CONFLICT", 409)
            return _request_view(self._get(db, request_id, machine))
        expires = self._bound_policy(db, binding)
        now = self._now()
        live = db.execute("SELECT COUNT(*) FROM operation_requests WHERE machine_id=? AND generation=? AND expires>? "
                          "AND state IN ('PENDING','CODE_ISSUED','APPROVED')", (machine.machine_id, machine.generation, now)).fetchone()[0]
        if live >= 128:
            raise ServiceError("ACTIVE_REQUEST_LIMIT", 429)
        db.execute("INSERT INTO operation_requests VALUES(?,?,?,?,?,?,?,?,?,?)",
                   (request_id, machine.machine_id, machine.generation, binding.policy_generation, binding.requester_uid,
                    canonical_bytes(binding.as_data()), binding.digest, "PENDING", now, min(expires, now + 300)))
        db.execute("INSERT INTO authorization_grants(request_id) VALUES(?)", (request_id,))
        record(db, now, "request_created", "machine", machine_id=machine.machine_id, generation=machine.generation, request_id=request_id)
        return _request_view(self._get(db, request_id, machine))

    def detail(self, db, request_id, machine=None):
        request = self._get(db, request_id, machine)
        data = _request_view(request)
        data["issue_revision"] = request["issued"]
        data["grant_expires_at"] = request["grant_expires"] if request["state"] in ("CODE_ISSUED", "APPROVED") else None
        status = db.execute("SELECT state,elapsed_ms,error_code,log_missing,recorded_at FROM execution_records WHERE request_id=?",
                            (request_id,)).fetchone()
        data["result"] = {**dict(status), "log_missing": bool(status["log_missing"])} if status else None
        return data

    def recent(self, db, *, pending=False):
        query = "SELECT id FROM operation_requests "
        params = ()
        if pending:
            query += "WHERE state IN ('PENDING','CODE_ISSUED') AND expires>? "
            params = (self._now(),)
        rows = db.execute(query + "ORDER BY created DESC, id DESC LIMIT 50", params).fetchall()
        return [_request_view(self._get(db, row["id"])) for row in rows]

    def _active(self, db, row):
        if row["state"] == "EXPIRED":
            raise ServiceError("REQUEST_EXPIRED", 409, commit=True)
        self._bound_policy(db, OperationBinding(**decode_canonical(row["binding"])))

    def _verifier(self, request_id, code):
        return hmac.digest(self.key, b"dss-short-code-v1\0" + request_id.encode("ascii") + b":" + code.encode("ascii"), "sha256")

    def administrator_action(self, db, request_id, verb, actor):
        row = self._get(db, request_id)
        if verb in ("approve", "generate-code"):
            self._active(db, row)
        now = self._now()
        if verb == "generate-code":
            if row["state"] not in ("PENDING", "CODE_ISSUED") or row["issued"] >= 8:
                raise ServiceError("CODE_ISSUANCE_DENIED", 409)
            for _ in range(16):
                code = f"{secrets.randbelow(100_000_000):08d}"
                verifier = self._verifier(request_id, code)
                if db.execute("INSERT OR IGNORE INTO retired_codes VALUES(?,?)", (request_id, verifier)).rowcount:
                    break
            else:
                raise ServiceError("CODE_ISSUANCE_DENIED", 503)
            row = self._transition(db, row, "CODE_ISSUED", "code_issued", actor_type="administrator", actor=actor)
            db.execute("UPDATE authorization_grants SET code_digest=?,expires=?,approver=?,issued=issued+1 WHERE request_id=?",
                       (verifier, min(now + 120, row["expires"]), actor, request_id))
            return {"state": row["state"], "code": code, "expires_at": min(now + 120, row["expires"])}
        states = {"approve": "APPROVED", "reject": "REJECTED", "revoke": "REVOKED"}
        row = self._transition(db, row, states[verb], states[verb].lower(), actor_type="administrator", actor=actor)
        if verb == "approve":
            db.execute("UPDATE authorization_grants SET expires=?,approver=? WHERE request_id=?",
                       (min(now + 120, row["expires"]), actor, request_id))
        return _request_view(row)

    def _throttle(self, db, now, machine, request):
        throttled = False
        for scope, ceiling, seconds in ((f"user:{machine.machine_id}:{request['requester_uid']}", 8, 60),
                                        (f"machine:{machine.machine_id}", 20, 60), ("global", 80, 600)):
            db.execute("INSERT INTO redemption_limits VALUES(?,?,1) ON CONFLICT(scope) DO UPDATE SET "
                       "used=CASE WHEN window=excluded.window THEN used+1 ELSE 1 END, window=excluded.window",
                       (scope, now // seconds))
            count = db.execute("SELECT used FROM redemption_limits WHERE scope=?", (scope,)).fetchone()[0]
            throttled |= count > ceiling
        return throttled

    def redeem(self, db, machine, request_id, data):
        require_fields(data, {"code", "redeemer_uid"})
        uid = data["redeemer_uid"]
        row = self._get(db, request_id, machine)
        self._active(db, row)
        if type(uid) is not int or not 0 <= uid < (1 << 32) - 1 or uid == row["requester_uid"]:
            raise ServiceError("REDEEMER_DENIED", 403)
        now = self._now()
        if row["state"] != "CODE_ISSUED" or row["grant_expires"] <= now:
            raise ServiceError("CODE_UNAVAILABLE", 409)
        code = data["code"]
        supplied = self._verifier(request_id, code) if isinstance(code, str) and _SHORT_CODE.fullmatch(code) else b""
        throttled = self._throttle(db, now, machine, row)
        if throttled or not hmac.compare_digest(supplied, row["code_digest"]):
            if throttled or row["mistakes"] >= 2:
                self._transition(db, row, "REVOKED", "code_rate_limited", actor_type="reported_local_admin", actor=str(uid))
                raise ServiceError("RATE_LIMITED", 429, commit=True)
            db.execute("UPDATE authorization_grants SET mistakes=mistakes+1 WHERE request_id=?", (request_id,))
            record(db, now, "code_rejected", "reported_local_admin", actor=str(uid), machine_id=machine.machine_id,
                   generation=machine.generation, request_id=request_id)
            raise ServiceError("INVALID_CODE", 403, commit=True)
        row = self._transition(db, row, "APPROVED", "code_redeemed", actor_type="reported_local_admin", actor=str(uid))
        db.execute("UPDATE authorization_grants SET redeemer_uid=? WHERE request_id=?", (uid, request_id))
        return _request_view(row)

    def consume(self, db, machine, request_id, data):
        binding = self._binding(machine, request_id, data)
        row = self._get(db, request_id, machine)
        if binding.digest != row["digest"] or canonical_bytes(binding.as_data()) != row["binding"]:
            raise ServiceError("BINDING_CHANGED", 409)
        self._active(db, row)
        row = self._transition(db, row, "CONSUMED", "grant_consumed", actor_type="machine")
        db.execute("UPDATE authorization_grants SET consumed_at=? WHERE request_id=? AND consumed_at IS NULL", (self._now(), request_id))
        return _request_view(row)

    def notices(self, db, machine):
        rows = db.execute("SELECT id FROM operation_requests WHERE machine_id=? AND generation=? AND state='APPROVED' "
                          "ORDER BY created,id LIMIT 128", (machine.machine_id, machine.generation)).fetchall()
        result = []
        for item in rows:
            row = self._get(db, item["id"], machine)
            if row["state"] == "APPROVED":
                event = hashlib.sha256(("dss:approval:" + row["digest"]).encode("ascii")).hexdigest()
                result.append({"event_id": event, "request_id": row["id"], "digest": row["digest"],
                               "grant_expires_at": row["grant_expires"]})
        return result

    def submit_summary(self, db, machine, raw, *, request_id=None, duplicate_ok=True):
        summary = ExecutionSummary.from_data(raw)
        if summary.error_code is not None and summary.error_code not in EXECUTION_ERROR_CODES:
            raise ServiceError("INVALID_EXECUTION_ERROR_CODE")
        if request_id is not None and summary.request_id != request_id:
            raise ServiceError("RESULT_REQUEST_MISMATCH")
        row = self._get(db, summary.request_id, machine)
        digest = hashlib.sha256(canonical_bytes(summary.as_data())).hexdigest()
        prior = db.execute("SELECT request_id,digest FROM status_events WHERE event_id=?", (summary.event_id,)).fetchone()
        if prior is not None:
            if duplicate_ok and (prior["request_id"], prior["digest"]) == (summary.request_id, digest):
                return {"event_id": summary.event_id, "duplicate": True, "state": row["state"]}
            raise ServiceError("RESULT_EVENT_CONFLICT", 409)
        state = summary.state.value
        if (summary.error_code == "CENTER_PROTOCOL_INCOMPATIBLE"
                and (state != "FAILED" or row["state"] not in ("APPROVED", "REVOKED", "EXPIRED"))):
            raise ServiceError("INVALID_REQUEST_STATE", 409)
        if row["state"] in ("SUCCESS", "FAILED", "UNKNOWN") and state == "EXECUTING":
            # Late progress never replaces a recorded final state.
            db.execute("INSERT INTO status_events VALUES(?,?,?)", (summary.event_id, summary.request_id, digest))
            return {"event_id": summary.event_id, "ignored": True, "state": row["state"]}
        final = state
        if row["state"] == "APPROVED" and state == "UNKNOWN":
            # The client could not confirm consumption. This transaction can
            # prove the grant was never consumed and close it before a late POST.
            final = "FAILED"
        if row["state"] == "CONSUMED" and state in ("SUCCESS", "FAILED"):
            row = self._transition(db, row, "EXECUTING", "submission_inferred", actor_type="machine")
        if row["state"] in ("REVOKED", "EXPIRED") and state in ("UNKNOWN", "FAILED"):
            if db.execute("SELECT 1 FROM execution_records WHERE request_id=?", (summary.request_id,)).fetchone():
                raise ServiceError("INVALID_REQUEST_STATE", 409)
            final = row["state"]
            record(db, self._now(), "execution_summary", "machine", machine_id=row["machine_id"],
                   generation=row["generation"], request_id=row["id"], details={"state": state})
        else:
            self._transition(db, row, final, "execution_summary", actor_type="machine")
        db.execute("INSERT INTO status_events VALUES(?,?,?)", (summary.event_id, summary.request_id, digest))
        db.execute("INSERT INTO execution_records VALUES(?,?,?,?,?,?) ON CONFLICT(request_id) DO UPDATE SET "
                   "state=excluded.state,elapsed_ms=excluded.elapsed_ms,error_code=excluded.error_code,"
                   "log_missing=excluded.log_missing,recorded_at=excluded.recorded_at",
                   (summary.request_id, state, summary.elapsed_ms, summary.error_code, int(summary.log_missing), self._now()))
        return {"event_id": summary.event_id, "state": final}
