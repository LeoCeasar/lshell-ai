"""Crash-safe local claims for center-managed requests."""

from dataclasses import replace
import hashlib
import logging
import secrets

from dss_shared.authorization import OperationBinding
from dss_shared.canonical import MAX_EXACT_INTEGER, canonical_bytes, decode_canonical

from dss_client.audit import outbox
from dss_client.policy.snapshot import ManagedStamp
from .store import ApprovalError


_LOG = logging.getLogger(__name__)


class RemoteJournal:
    def __init__(self, local, consume_online):
        self.local = local
        self.consume_online = consume_online

    @staticmethod
    def _active(db):
        return db.execute("SELECT * FROM managed_binding WHERE phase='managed'").fetchone()

    @staticmethod
    def _stamp_matches(db, active, policy):
        if active is None or active["local_generation"] != policy.generation or not policy.managed:
            return False
        stamp = db.execute("SELECT stamp FROM binding_active_stamp WHERE singleton=1").fetchone()
        return bool(stamp and stamp["stamp"] == canonical_bytes(policy.managed.as_data()) and policy.managed.valid_now())

    @staticmethod
    def _wire(row, registration, local):
        if registration is None or row["id"] != registration["request_id"]:
            raise ApprovalError("REQUEST_NOT_FOUND")
        return replace(local, policy_generation=registration["policy_version"])

    def create(self, session, policy, uid, request, *, resource_id, pid):
        with self.local._transaction() as (db, config, now):
            active = self._active(db)
            if (not self._stamp_matches(db, active, policy) or active["serial"] != session.serial
                    or config["generation"] != policy.generation or not session.lease.valid_at(now)):
                raise ApprovalError("BINDING_CHANGED")
            self.local._expire(db, now)
            counts = db.execute("SELECT count(*),sum(uid=?) FROM requests "
                                "WHERE state IN ('PENDING','CODE_ISSUED','APPROVED')", (uid,)).fetchone()
            if counts[0] >= 128 or (counts[1] or 0) >= 16:
                raise ApprovalError("REQUEST_LIMIT_REACHED")
            if not outbox.has_capacity(db, session.serial):
                _LOG.error("center status queue is full; a new approval request was refused")
                self.local._event(db, now, event="summary_queue_full", actor=uid, reason="SUMMARY_QUEUE_FULL")
                raise ApprovalError("SUMMARY_QUEUE_FULL")
            binding = OperationBinding(secrets.token_hex(16), session.identity.machine_id, uid, request.operation,
                                       request.parameters, resource_id, policy.generation, session.identity.generation)
            expiry = min(now + 300, session.lease.expires_at)
            db.execute("INSERT INTO requests(id,uid,pid,resource,generation,binding,digest,created,expires,state) "
                       "VALUES(?,?,?,?,?,?,?,?,?,'PENDING')", (binding.request_id, uid, pid, resource_id,
                        binding.policy_generation, canonical_bytes(binding.as_data()), binding.digest, now, expiry))
            db.execute("INSERT INTO remote_requests(request_id,serial,policy_version) VALUES(?,?,?)",
                       (binding.request_id, session.serial, session.lease.version))
            self.local._event(db, now, event="remote_requested", request=binding.request_id, actor=uid, state="PENDING")
            return replace(binding, policy_generation=session.lease.version)

    @staticmethod
    def _registration(db, request_id):
        return db.execute("SELECT * FROM remote_requests WHERE request_id=?", (request_id,)).fetchone()

    def _scope(self, db, row, registration, now):
        active = self._active(db)
        binding = self.local._binding(row)
        if (active is None or registration is None or (active["serial"], active["machine_id"], active["binding_generation"],
                active["local_generation"]) != (registration["serial"], binding.machine_id, binding.binding_generation,
                                                binding.policy_generation)):
            raise ApprovalError("BINDING_CHANGED")
        lease = decode_canonical(active["lease"])["document"]
        if lease["policy_version"] != registration["policy_version"] or not lease["issued_at"] <= now < lease["expires_at"]:
            raise ApprovalError("POLICY_UNAVAILABLE")
        return binding

    def wire_for(self, serial, request_id):
        with self.local._transaction() as (db, _, now):
            row = self.local._get(db, now, request_id)
            registration = self._registration(db, request_id)
            if registration is None or registration["serial"] != serial:
                raise ApprovalError("REQUEST_NOT_FOUND")
            return self._wire(row, registration, self._scope(db, row, registration, now))

    def note_approved(self, serial, notice):
        request_id = notice["request_id"]
        with self.local._transaction() as (db, _, now):
            registration = self._registration(db, request_id)
            if registration is None or registration["serial"] != serial:
                return False
            row = self.local._get(db, now, request_id)
            if row["state"] not in ("PENDING", "CODE_ISSUED"):
                return False
            try:
                binding = self._scope(db, row, registration, now)
            except ApprovalError:
                return False
            wire = self._wire(row, registration, binding)
            digest = wire.digest
            event = hashlib.sha256(("dss:approval:" + digest).encode("ascii")).hexdigest()
            expiry = notice["grant_expires_at"]
            if ((notice["digest"], notice["event_id"]) != (digest, event)
                    or type(expiry) is not int or not now < expiry <= MAX_EXACT_INTEGER):
                return False
            self.local._transition(db, now, row, "APPROVED", "remote_approved")
            db.execute("UPDATE requests SET grant_expires=?,approved_at=? WHERE id=?",
                       (min(expiry, row["expires"]), self.local._timestamp_ms(now), request_id))
            return True

    def note_terminal(self, serial, request_id, state):
        if state not in ("EXPIRED", "REVOKED", "REJECTED"):
            return
        with self.local._transaction() as (db, _, now):
            registration = self._registration(db, request_id)
            if registration is None or registration["serial"] != serial:
                return
            row = self.local._get(db, now, request_id)
            if (row["state"] in ("PENDING", "CODE_ISSUED")
                    or (row["state"] == "APPROVED" and state in ("EXPIRED", "REVOKED"))):
                self.local._transition(db, now, row, state, "remote_terminal", reason="CENTER_" + state)

    def ready(self):
        with self.local._transaction() as (db, _, now):
            self.local._expire(db, now)
            active = self._active(db)
            if active is None:
                return []
            return [self.local._binding(row) for row in db.execute(
                "SELECT r.* FROM requests r JOIN remote_requests m ON m.request_id=r.id "
                "WHERE r.state='APPROVED' AND m.serial=? ORDER BY r.created,r.id", (active["serial"],))]

    def _match(self, db, now, binding):
        row = self.local._get(db, now, binding.request_id)
        registration = self._registration(db, binding.request_id)
        if self._scope(db, row, registration, now) != binding:
            raise ApprovalError("BINDING_CHANGED")
        return row, registration

    def observe_dispatch(self, binding, *, started=False):
        with self.local._transaction() as (db, _, now):
            row, _ = self._match(db, now, binding)
            if row["state"] != "APPROVED":
                return False
            if row["approved_at"] + 5000 < self.local._timestamp_ms(now):
                self.local._transition(db, now, row, "FAILED", "execution_denied", reason="DISPATCH_DEADLINE")
                outbox.stage(db, self.local._get(db, now, binding.request_id))
                return False
            event = "dispatch_started" if started else "approval_observed"
            self.local._event(db, now, event=event, request=binding.request_id, state="APPROVED")
            return True

    def consume(self, binding, *, cooldown):
        # This claim reserves the resource and records potential center consumption
        # before any network bytes are sent. On restart it becomes UNKNOWN.
        with self.local._transaction() as (db, _, now):
            row, registration = self._match(db, now, binding)
            wire = self._wire(row, registration, binding)
            serial = registration["serial"]
            self.local._claim(db, now, row, binding, cooldown)
        terminal = self.consume_online(serial, wire)
        with self.local._transaction() as (db, _, now):
            if terminal in ("EXPIRED", "REVOKED", "CENTER_PROTOCOL_INCOMPATIBLE"):
                # CONSUMED currently represents an unconfirmed local claim. The
                # verified center terminal or known unsent request can close it.
                if terminal == "CENTER_PROTOCOL_INCOMPATIBLE":
                    state, reason = "FAILED", terminal
                else:
                    state, reason = terminal, "CENTER_" + terminal
                changed = db.execute("UPDATE requests SET state=?,reason=? WHERE id=? AND state='CONSUMED' AND "
                                     "digest=? AND EXISTS(SELECT 1 FROM remote_requests WHERE request_id=? AND "
                                     "serial=? AND consumption_confirmed=0)",
                                     (state, reason, binding.request_id, binding.digest,
                                      binding.request_id, serial)).rowcount
                if changed:
                    self.local._event(db, now, event="center_consumption_denied", request=binding.request_id,
                                      state=state, reason=reason)
                    if state == "FAILED":
                        outbox.stage(db, self.local._get(db, now, binding.request_id))
                raise ApprovalError("INVALID_STATE")
            row, _ = self._match(db, now, binding)
            if row["state"] != "CONSUMED":
                raise ApprovalError("INVALID_STATE")
            db.execute("UPDATE remote_requests SET consumption_confirmed=1 WHERE request_id=?", (binding.request_id,))
            self.local._event(db, now, event="center_consumption_confirmed", request=binding.request_id, state="CONSUMED")

    def mark_submitted(self, binding):
        with self.local._transaction() as (db, _, now):
            row, registration = self._match(db, now, binding)
            if not registration["consumption_confirmed"]:
                raise ApprovalError("AUTHORIZATION_UNAVAILABLE")
            saved = db.execute("SELECT stamp FROM binding_active_stamp WHERE singleton=1").fetchone()
            stamp = ManagedStamp.from_data(decode_canonical(saved["stamp"])) if saved is not None else None
            if (stamp is None or (stamp.serial, stamp.binding_generation, stamp.policy_version) !=
                    (registration["serial"], binding.binding_generation, registration["policy_version"]) or not stamp.valid_now()):
                raise ApprovalError("POLICY_UNAVAILABLE")
            self.local._submit_claim(db, now, row, binding.resource_id)

    def lookup(self, request_id, *, uid=None):
        return self.local.lookup(request_id, uid=uid)

    def fail_before_submission(self, request_id, reason):
        with self.local._transaction() as (db, _, now):
            row = self.local._get(db, now, request_id)
            if self._registration(db, request_id) is None:
                raise ApprovalError("REQUEST_NOT_FOUND")
            self.local._fail_before_submission(db, now, row, reason)
            row = self.local._get(db, now, request_id)
            if row["state"] in ("FAILED", "UNKNOWN") and row["result"] is None:
                outbox.stage(db, row)

    def complete(self, request_id, **outcome):
        return self.local.complete(request_id, **outcome)

    def finalize_result(self, request_id, *, log_recorded, elapsed_ms):
        with self.local._transaction() as (db, _, now):
            row = self.local._get(db, now, request_id)
            if row["state"] not in ("SUCCESS", "FAILED", "UNKNOWN") or row["result"] is None:
                raise ApprovalError("INVALID_STATE")
            if log_recorded:
                db.execute("UPDATE requests SET log_missing=0 WHERE id=?", (request_id,))
            outbox.stage(db, row, log_recorded=log_recorded, elapsed_ms=elapsed_ms)

    def recover_reports(self):
        with self.local._transaction() as (db, _, _now):
            active = self._active(db)
            if active is not None:
                outbox.recover(db, active["serial"])

    def next_report(self, serial):
        with self.local._transaction() as (db, _, now):
            active = self._active(db)
            if active is None or active["serial"] != serial:
                return None
            return outbox.take(db, serial, self.local._timestamp_ms(now))

    def acknowledge_report(self, serial, summary):
        with self.local._transaction() as (db, _, _now):
            active = self._active(db)
            if active is not None and active["serial"] == serial:
                outbox.acknowledge(db, serial, summary)
