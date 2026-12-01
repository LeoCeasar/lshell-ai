"""Durably separate local approvals, active center bindings and old-binding receipts."""

from dataclasses import dataclass, field
import hashlib
import logging
import secrets

from dss_shared.canonical import MAX_EXACT_INTEGER, canonical_bytes, decode_canonical
from dss_shared.policy import PolicyError, PolicyTable, require_fields

from dss_client.audit import outbox
from dss_client.policy.lease import PolicyLease
from dss_client.policy.snapshot import ManagedStamp, Snapshot
from .center import CenterTrust, Enrollment, MachineCredential, new_csr
from .store import ApprovalError


_RETIREMENT_LIMIT = 32
_LOG = logging.getLogger(__name__)


@dataclass(frozen=True)
class Binding:
    serial: str
    phase: str
    identity: Enrollment
    local_generation: int | None
    observed_at: int

    @property
    def lease(self):
        return self.identity.lease


@dataclass(frozen=True)
class Retirement:
    event_id: str
    machine_id: str
    binding_generation: int
    trust: CenterTrust
    proof: str = field(repr=False)


@dataclass(frozen=True)
class Rotation:
    csr: str = field(repr=False)
    private_key: str = field(repr=False)


class BindingStore:
    """Use the approval transaction so joining and local revocation commit together."""

    def __init__(self, store):
        self.store = store

    @staticmethod
    def _row(db):
        return db.execute("SELECT * FROM managed_binding WHERE singleton=1").fetchone()

    @staticmethod
    def _view(row, now):
        trust = CenterTrust(**decode_canonical(row["trust"]))
        machine_id, generation = row["machine_id"], row["binding_generation"]
        credential = MachineCredential.checked(**decode_canonical(row["credential"]), authority=trust.machine_ca,
                                               machine_id=machine_id, now=None)
        lease = PolicyLease.verify(decode_canonical(row["lease"]), trust.signing_public_key(), machine_id=machine_id,
                                  generation=generation, now=None)
        identity = Enrollment(trust, machine_id, generation, credential, row["retirement_token"], lease)
        return Binding(row["serial"], row["phase"], identity, row["local_generation"], now)

    def current(self):
        with self.store._transaction() as (db, _, now):
            row = self._row(db)
            return self._view(row, now) if row is not None else None

    def begin(self, identity, *, actor, previous_policy=None, sync_sources=None):
        with self.store._transaction() as (db, config, now):
            if self._row(db) is not None:
                raise ApprovalError("MANAGED_BINDING_PRESENT")
            if db.execute("SELECT count(*) FROM binding_retirements").fetchone()[0] >= _RETIREMENT_LIMIT:
                raise ApprovalError("BINDING_RETIREMENT_QUEUE_FULL")
            signer = identity.trust.signing_public_key()
            authority = hashlib.sha256(signer.public_bytes_raw()).hexdigest()
            previous = db.execute("SELECT generation FROM binding_generations WHERE authority=? AND machine_id=?",
                                  (authority, identity.machine_id)).fetchone()
            if previous is not None and identity.generation <= previous["generation"]:
                raise ApprovalError("STALE_CENTER_BINDING")
            lease = PolicyLease.verify(identity.lease.envelope, signer,
                                      machine_id=identity.machine_id, generation=identity.generation, now=now)
            credential = MachineCredential.checked(**identity.credential.as_data(), authority=identity.trust.machine_ca,
                                                   machine_id=identity.machine_id, now=now)
            serial = secrets.token_hex(16)
            self.store._revoke_waiting(db, now, "PROVIDER_CHANGED", actor)
            db.execute("UPDATE settings SET provider='disabled',epoch=epoch+1 WHERE singleton=1")
            db.execute("INSERT INTO managed_binding VALUES (1,?,'joining',?,?,?,?,?,?,?,NULL)", (
                serial, identity.machine_id, identity.generation, canonical_bytes(identity.trust.as_data()),
                canonical_bytes(credential.as_data()), identity.retirement_token, canonical_bytes(lease.envelope),
                config["generation"],
            ))
            db.execute("INSERT INTO binding_generations VALUES(?,?,?) ON CONFLICT(authority,machine_id) "
                       "DO UPDATE SET generation=excluded.generation", (authority, identity.machine_id, identity.generation))
            if previous_policy is not None:
                require_fields(previous_policy, {"policy", "health", "routes"}, {"source_digests"})
                PolicyTable.from_data(previous_policy["policy"])
                db.execute("INSERT INTO binding_previous_policy VALUES(1,?)", (canonical_bytes(previous_policy),))
            if sync_sources is not None:
                self._save_sync_sources(db, sync_sources)
            self.store._event(db, now, event="managed_binding_started", actor=actor, details={
                "machine_id": identity.machine_id, "binding_generation": identity.generation,
            })
            return self._view(self._row(db), now)

    @staticmethod
    def _check_transition(row, config, serial, verified, phase, mode):
        if (row is None or row["serial"] != serial or row["phase"] != phase
                or not isinstance(verified, Snapshot) or verified.mode != mode
                or verified.generation != config["generation"] or verified.generation <= row["generation_floor"]):
            raise ApprovalError("BINDING_TRANSITION_MISMATCH")

    def activate(self, serial, *, verified):
        with self.store._transaction() as (db, config, now):
            row = self._row(db)
            self._check_transition(row, config, serial, verified, "joining", "managed")
            current = self._view(row, now)
            if not verified.managed or not verified.managed.matches(serial, current.lease):
                raise ApprovalError("BINDING_TRANSITION_MISMATCH")
            if not current.lease.valid_at(now) or current.identity.credential.expires_at <= now:
                raise PolicyError("managed activation requires a valid center policy and credential")
            db.execute("UPDATE managed_binding SET phase='managed',local_generation=? WHERE singleton=1", (verified.generation,))
            self._store_stamp(db, verified.managed)
            self.store._event(db, now, event="managed_binding_activated", details={
                "binding_generation": current.identity.generation, "local_generation": verified.generation,
                "policy_version": current.lease.version,
            })
            return self._view(self._row(db), now)

    @staticmethod
    def _store_stamp(db, stamp):
        db.execute("INSERT INTO binding_active_stamp VALUES(1,?) ON CONFLICT(singleton) DO UPDATE SET stamp=excluded.stamp",
                   (canonical_bytes(stamp.as_data()),))

    @staticmethod
    def _save_sync_sources(db, sources):
        db.execute("INSERT INTO binding_sync_sources VALUES(1,?,?,?,?,?)", tuple(canonical_bytes(data) for data in sources))

    def sync_sources(self, serial):
        with self.store._transaction() as (db, _, _now):
            active = self._row(db)
            if active is None or active["serial"] != serial:
                raise ApprovalError("BINDING_TRANSITION_MISMATCH")
            row = db.execute("SELECT config,registry,defaults,boundary,overrides FROM binding_sync_sources WHERE singleton=1").fetchone()
            return tuple(decode_canonical(value) for value in row) if row is not None else None

    def has_waiting_requests(self, serial):
        with self.store._transaction() as (db, _, now):
            self._active_row(db, serial)
            self.store._expire(db, now)
            return db.execute("SELECT 1 FROM remote_requests m JOIN requests r ON r.id=m.request_id "
                              "WHERE m.serial=? AND r.state IN ('PENDING','CODE_ISSUED','APPROVED') LIMIT 1",
                              (serial,)).fetchone() is not None

    def applied_stamp(self, serial):
        with self.store._transaction() as (db, _, _now):
            self._active_row(db, serial)
            row = db.execute("SELECT stamp FROM binding_active_stamp WHERE singleton=1").fetchone()
            return ManagedStamp.from_data(decode_canonical(row["stamp"])) if row else None

    def _active_row(self, db, serial):
        row = self._row(db)
        if row is None or row["serial"] != serial or row["phase"] != "managed":
            raise ApprovalError("BINDING_TRANSITION_MISMATCH")
        return row

    def prepare_rotation(self, serial):
        with self.store._transaction() as (db, _, _now):
            active = self._active_row(db, serial)
            saved = db.execute("SELECT csr,private_key FROM binding_rotation WHERE singleton=1").fetchone()
            if saved is not None:
                return Rotation(*saved)
            csr, private = new_csr(active["machine_id"])
            db.execute("INSERT INTO binding_rotation VALUES(1,?,?)", (csr, private))
            return Rotation(csr, private)

    @staticmethod
    def _verify_lease(row, envelope, *, now):
        trust = CenterTrust(**decode_canonical(row["trust"]))
        return PolicyLease.verify(envelope, trust.signing_public_key(), machine_id=row["machine_id"],
                                  generation=row["binding_generation"], now=now)

    def stage_policy(self, serial, envelope):
        with self.store._transaction() as (db, _, now):
            row = self._active_row(db, serial)
            staged = db.execute("SELECT observed FROM binding_policy_progress WHERE singleton=1").fetchone()
            persisted = staged["observed"] if staged and staged["observed"] is not None else row["lease"]
            candidate = self._verify_lease(row, envelope, now=now)
            candidate.check_successor(self._verify_lease(row, decode_canonical(persisted), now=None))
            db.execute("INSERT INTO binding_policy_progress(singleton,observed) VALUES(1,?) "
                       "ON CONFLICT(singleton) DO UPDATE SET observed=excluded.observed",
                       (canonical_bytes(candidate.envelope),))
            return candidate

    def install_policy(self, serial, *, verified, initial_sync_sources=None, reuse_signed_lease=False, local_overrides=None):
        with self.store._transaction() as (db, config, now):
            row = self._active_row(db, serial)
            self._check_transition(row, config, serial, verified, "managed", "managed")
            if verified.generation <= row["local_generation"]:
                raise ApprovalError("BINDING_TRANSITION_MISMATCH")
            if not reuse_signed_lease:
                if local_overrides is not None:
                    raise ApprovalError("BINDING_TRANSITION_MISMATCH")
                pending = db.execute("SELECT observed FROM binding_policy_progress WHERE singleton=1").fetchone()
                if pending is None or pending["observed"] is None:
                    raise ApprovalError("BINDING_TRANSITION_MISMATCH")
                envelope = pending["observed"]
            else:
                sources = db.execute("SELECT overrides FROM binding_sync_sources WHERE singleton=1").fetchone()
                stamp = db.execute("SELECT stamp FROM binding_active_stamp WHERE singleton=1").fetchone()
                if (sources is None or initial_sync_sources is not None or not verified.managed or stamp is None
                        or stamp["stamp"] != canonical_bytes(verified.managed.as_data())):
                    raise ApprovalError("BINDING_TRANSITION_MISMATCH")
                envelope = row["lease"]
            lease = self._verify_lease(row, decode_canonical(envelope), now=None if reuse_signed_lease else now)
            if not verified.managed or not verified.managed.matches(serial, lease):
                raise ApprovalError("BINDING_TRANSITION_MISMATCH")
            db.execute("UPDATE managed_binding SET lease=?,local_generation=? WHERE singleton=1",
                       (envelope, verified.generation))
            self._store_stamp(db, verified.managed)
            if initial_sync_sources is not None:
                self._save_sync_sources(db, initial_sync_sources)
            if local_overrides is not None:
                db.execute("UPDATE binding_sync_sources SET overrides=? WHERE singleton=1", (canonical_bytes(local_overrides),))
            self.store._event(db, now, event="managed_policy_installed", details={
                "binding_generation": row["binding_generation"], "local_generation": verified.generation,
                "policy_version": lease.version, "policy_digest": lease.digest,
                "local_override_changed": local_overrides is not None,
            })
            return self._view(self._row(db), now)

    def application_ack(self, serial, lease, *, state):
        if state not in ("applied", "failed"):
            raise ApprovalError("INVALID_APPLICATION_STATE")
        with self.store._transaction() as (db, _, _now):
            row = self._active_row(db, serial)
            old = db.execute("SELECT * FROM binding_policy_progress WHERE singleton=1").fetchone()
            proved = row["lease"] if state == "applied" else old["observed"] if old else None
            if proved != canonical_bytes(lease.envelope):
                raise ApprovalError("BINDING_TRANSITION_MISMATCH")
            payload = {"applied_version": lease.version, "application_state": state, "policy_digest": lease.digest,
                       "lease_expires_at": lease.expires_at}
            encoded = canonical_bytes(payload)
            sequence = old["sequence"] if old else 0
            if old is None or encoded != old["acknowledgement"]:
                if sequence >= MAX_EXACT_INTEGER:
                    raise ApprovalError("BINDING_ACK_SEQUENCE_EXHAUSTED")
                sequence += 1
                db.execute("INSERT INTO binding_policy_progress(singleton,acknowledgement,sequence) VALUES(1,?,?) "
                           "ON CONFLICT(singleton) DO UPDATE SET acknowledgement=excluded.acknowledgement,"
                           "sequence=excluded.sequence", (encoded, sequence))
            return {**payload, "ack_sequence": sequence}

    def complete_rotation(self, serial, csr, response):
        with self.store._transaction() as (db, _, now):
            active = self._active_row(db, serial)
            preview = db.execute("SELECT csr,private_key FROM binding_rotation WHERE singleton=1").fetchone()
            if preview is None or preview["csr"] != csr:
                raise ApprovalError("BINDING_ROTATION_CHANGED")
            require_fields(response, {"machine_id", "binding_generation", "certificate", "certificate_expires_at"})
            generation = response["binding_generation"]
            if (response["machine_id"] != active["machine_id"] or type(generation) is not int
                    or generation != active["binding_generation"]):
                raise PolicyError("certificate rotation returned a different machine binding")
            trust = CenterTrust(**decode_canonical(active["trust"]))
            credential = MachineCredential.checked(response["certificate"], preview["private_key"],
                                                   response["certificate_expires_at"], authority=trust.machine_ca,
                                                   machine_id=active["machine_id"], now=now)
            db.execute("UPDATE managed_binding SET credential=? WHERE singleton=1", (canonical_bytes(credential.as_data()),))
            db.execute("DELETE FROM binding_rotation WHERE singleton=1")
            self.store._event(db, now, event="managed_certificate_rotated", details={
                "machine_id": active["machine_id"], "binding_generation": generation, "expires_at": credential.expires_at,
            })
            return self._view(self._row(db), now)

    @staticmethod
    def _retirement(row):
        return Retirement(row["event_id"], row["machine_id"], row["binding_generation"],
                          CenterTrust(**decode_canonical(row["trust"])), row["proof"])

    def begin_unbind(self, *, actor):
        with self.store._transaction() as (db, config, now):
            row = self._row(db)
            if row is None:
                raise ApprovalError("NO_MANAGED_BINDING")
            if row["phase"] == "retiring":
                saved = db.execute("SELECT * FROM binding_retirements WHERE event_id=?", (row["serial"],)).fetchone()
                # Keep the receipt entry until local publication finishes, even if the center is reachable.
                if saved is None:
                    raise PolicyError("binding retirement evidence is missing")
                return self._retirement(saved)
            event_id = row["serial"]
            db.execute("INSERT INTO binding_retirements VALUES(?,?,?,?,?,?)", (
                event_id, row["machine_id"], row["binding_generation"], row["trust"], row["retirement_token"], now,
            ))
            self.store._revoke_waiting(db, now, "BINDING_CHANGED", actor)
            retired_reports = outbox.retire(db, event_id)
            if retired_reports:
                self.store._event(db, now, event="remote_summary_retired", actor=actor,
                                  details={"count": retired_reports, "binding_generation": row["binding_generation"]})
                _LOG.warning("%d pending center reports were closed for a retired binding; results remain local", retired_reports)
            db.execute("DELETE FROM binding_rotation WHERE singleton=1")
            db.execute("UPDATE settings SET provider='disabled',epoch=epoch+1 WHERE singleton=1")
            db.execute("UPDATE managed_binding SET phase='retiring',generation_floor=? WHERE singleton=1", (config["generation"],))
            self.store._event(db, now, event="managed_binding_retiring", actor=actor, details={
                "machine_id": row["machine_id"], "binding_generation": row["binding_generation"], "event_id": event_id,
            })
            return self._retirement(db.execute("SELECT * FROM binding_retirements WHERE event_id=?", (event_id,)).fetchone())

    def saved_sources(self, serial):
        with self.store._transaction() as (db, _, _now):
            current = self._row(db)
            if current is None or current["serial"] != serial:
                raise ApprovalError("BINDING_TRANSITION_MISMATCH")
            saved = db.execute("SELECT document FROM binding_previous_policy WHERE singleton=1").fetchone()
            return decode_canonical(saved["document"]) if saved else None

    def finish_unbind(self, serial, *, verified):
        with self.store._transaction() as (db, config, now):
            self._check_transition(self._row(db), config, serial, verified, "retiring", "standalone")
            if verified.managed is not None:
                raise ApprovalError("BINDING_TRANSITION_MISMATCH")
            db.execute("DELETE FROM managed_binding WHERE singleton=1")
            self.store._event(db, now, event="managed_binding_removed", details={
                "event_id": serial, "local_generation": verified.generation,
            })

    def retirements(self):
        with self.store._transaction() as (db, _, _now):
            return tuple(self._retirement(row) for row in db.execute(
                "SELECT * FROM binding_retirements ORDER BY created,event_id"))

    def ack_retirement(self, event_id, machine_id, generation):
        if type(generation) is not int:
            return False
        with self.store._transaction() as (db, _, now):
            active = self._row(db)
            if active is not None and active["serial"] == event_id:
                return False
            changed = db.execute("DELETE FROM binding_retirements WHERE event_id=? AND machine_id=? AND binding_generation=?",
                                 (event_id, machine_id, generation)).rowcount
            if changed:
                self.store._event(db, now, event="managed_retirement_acknowledged", details={"event_id": event_id})
            return bool(changed)
