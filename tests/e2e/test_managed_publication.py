"""Managed cutover and recovery through actual Linux publication and SSH gates."""

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
import pytest

from test_policy_sessions import _admin, _policy, admin_policy, installed, pytestmark
from test_ssh import ssh

from dss_shared.canonical import canonical_bytes
from dss_shared.policy_lease import POLICY_LEASE_DOMAIN


def _name(text):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text)])


def _pem(certificate):
    return certificate.public_bytes(serialization.Encoding.PEM).decode("ascii")


def _assert_ack_inside_publication(manager, center, monkeypatch):
    from dss_shared.policy import PolicyError

    heartbeat = center.heartbeat

    def serialized_heartbeat(generation, ack):
        with pytest.raises(PolicyError, match="another policy publication"), manager.activation.gate.writer():
            pytest.fail("policy acknowledgement ran outside its publication writer")
        return heartbeat(generation, ack)

    monkeypatch.setattr(center, "heartbeat", serialized_heartbeat)


class _FixtureCenter:
    """Only the network is replaced. The registration verifier sees actual certificates and signatures."""

    def __init__(self):
        from dss_client.authorization.center import CenterTrust

        self.signer = Ed25519PrivateKey.generate()
        self.key = Ed25519PrivateKey.generate()
        now = datetime.now(timezone.utc)
        name = _name("DSS managed publication fixture CA")
        self.authority = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(self.key.public_key())
                          .serial_number(1).not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=1))
                          .add_extension(x509.BasicConstraints(ca=True, path_length=0), True).sign(self.key, None))
        public = self.signer.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        self.trust = CenterTrust("https://dss.test", _pem(self.authority), _pem(self.authority), public.decode("ascii"))
        self.acknowledgements = []
        self.offline = False

    def sign(self, version, permissions, *, issued=None, lifetime=600):
        issued = int(datetime.now(timezone.utc).timestamp()) if issued is None else issued
        content = {"machine_id": "managed-fixture", "binding_generation": 1, "policy_version": version,
                   "policy": {"version": 2, "default_action": "deny", "permissions": permissions}}
        document = {**content, "schema_version": 1, "issued_at": issued, "expires_at": issued + lifetime,
                    "key_id": hashlib.sha256(self.signer.public_key().public_bytes_raw()).hexdigest(),
                    "policy_digest": hashlib.sha256(canonical_bytes(content)).hexdigest()}
        signature = base64.b64encode(self.signer.sign(POLICY_LEASE_DOMAIN + canonical_bytes(document))).decode("ascii")
        self.envelope = {"document": document, "signature": signature}

    def current_policy(self):
        if self.offline:
            raise OSError("fixture center offline")
        return self.envelope

    def heartbeat(self, generation, ack):
        assert generation == 1
        self.acknowledgements.append(ack)
        document = self.envelope["document"]
        return {"binding_generation": generation, "policy_version": document["policy_version"],
                "policy_digest": document["policy_digest"], "lease_expires_at": document["expires_at"], "approvals": ()}

    def register(self, token, csr):
        assert token == "A" * 43
        request = x509.load_pem_x509_csr(csr.encode("ascii"))
        assert request.is_signature_valid
        instant = datetime.now(timezone.utc).replace(microsecond=0)
        end = instant + timedelta(hours=2)
        certificate = (x509.CertificateBuilder().subject_name(_name("managed-fixture")).issuer_name(self.authority.subject)
                       .public_key(request.public_key()).serial_number(2).not_valid_before(instant - timedelta(seconds=5))
                       .not_valid_after(end).add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
                       .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, None, None), True)
                       .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), True).sign(self.key, None))
        self.sign(1, {})
        return {"machine_id": "managed-fixture", "binding_generation": 1, "certificate": _pem(certificate),
                "certificate_expires_at": int(end.timestamp()), "retirement_token": "R" * 43,
                "policy": self.envelope}

    def retire(self, *_args):
        raise OSError("fixture center offline during explicit unbind")


def test_join_and_offline_unbind_recover_from_interrupted_publication(admin_policy, monkeypatch):
    from dss_client.admin.binding import BindingAdministrator
    from dss_client.admin.policy import PolicyAdministrator
    from dss_client.authorization.store import ApprovalError

    center = _FixtureCenter()
    registry = Path("/opt/dss/share/dss/capabilities.yaml")
    reviewed = json.loads(registry.read_text(encoding="utf-8"))
    reviewed["available"]["docker.logs"]["parameters"] = {"container": {"type": "text", "choices": ["fixture"]}}
    reviewed["available"]["system.memory"] = {"routes": [{"backend": "local_guard", "argv": ["/usr/bin/free", "-h"]}]}
    registry.write_text(json.dumps(reviewed), encoding="utf-8")
    boundaries = Path("/etc/dss/security.yaml")
    local_boundary = json.loads(boundaries.read_text(encoding="utf-8"))
    local_boundary["allowed_capabilities"].append("system.memory")
    boundaries.write_text(json.dumps(local_boundary), encoding="utf-8")
    _policy("set", "docker.logs", "--decision", "restrict", "--max-lines", "30")
    _policy("set", "system.memory", "--decision", "allow")
    preview = _policy("diff")
    _policy("apply", "--confirm", preview["confirmation"])
    manager = BindingAdministrator(PolicyAdministrator(activation=admin_policy), client_factory=lambda _, **_options: center)
    manager.local.configure("local", actor=0)
    previous = admin_policy.verify()
    assert previous.mode == "standalone" and ssh("devops", "/opt/dss/bin/dssctl").returncode == 0
    center.offline = True
    with pytest.raises(OSError, match="fixture center offline"):
        manager.register(center.trust, "managed-fixture", "A" * 43, actor=0)
    assert manager.bindings.current() is None and manager.local.provider() == "local"
    assert admin_policy.verify().generation == previous.generation and not manager.status()["paused"]
    center.offline = False

    def interrupted_before_begin(*_args, **_options):
        raise OSError("fixture interrupted before the joining ledger commit")

    with monkeypatch.context() as patch:
        patch.setattr(manager.bindings, "begin", interrupted_before_begin)
        with pytest.raises(OSError, match="joining ledger commit"):
            manager.register(center.trust, "managed-fixture", "A" * 43, actor=0)
    assert manager.bindings.current() is None and manager.status()["paused"]
    assert json.loads(_admin("server", "resume").stdout)["mode"] == "standalone"
    assert manager.local.provider() == "local" and admin_policy.verify().generation == previous.generation

    original = admin_policy.verify_candidate_active

    def interruption(_candidate):
        raise OSError("fixture interrupted after installing the candidate")

    with monkeypatch.context() as patch:
        patch.setattr(admin_policy, "verify_candidate_active", interruption)
        with pytest.raises(OSError, match="fixture interrupted"):
            manager.register(center.trust, "managed-fixture", "A" * 43, actor=0)
    assert manager.status()["phase"] == "joining" and manager.status()["paused"]
    with pytest.raises(ApprovalError, match="MANAGED_BINDING_PRESENT"):
        manager.local.configure("local", actor=0)
    assert _admin("policy", "set", "docker.logs", "--decision", "allow").returncode != 0
    denied = ssh("devops", "/opt/dss/bin/dssctl")
    assert denied.returncode != 0 and "DSS policy unavailable" in denied.stderr
    assert ssh("aiops", "id -un").stdout.strip() == "aiops"

    restarted = _admin("server", "resume")
    assert restarted.returncode == 0, restarted.stderr
    assert json.loads(restarted.stdout)["phase"] == "managed"
    assert json.loads(_admin("server", "status").stdout)["policy_version"] == 1
    active = admin_policy.verify()
    assert active.mode == "managed" and active.generation > previous.generation
    assert active.managed.matches(manager.bindings.current().serial, manager.bindings.current().lease)
    assert active.rules["docker.logs"].route is None
    assert ssh("devops", "/opt/dss/bin/dssctl").returncode == 0

    # A standalone draft written after registration cannot replace the last approved local policy.
    changed = {"version": 2, "default_action": "deny", "permissions": {"docker.logs": {"decision": "deny"}}}
    Path("/etc/dss/policy.yaml").write_text(json.dumps(changed), encoding="utf-8")
    with monkeypatch.context() as patch:
        patch.setattr(admin_policy, "verify_candidate_active", interruption)
        with pytest.raises(OSError, match="fixture interrupted"):
            manager.unregister(actor=0)
    assert manager.status()["phase"] == "retiring" and manager.status()["paused"]
    assert len(manager.bindings.retirements()) == 1
    assert admin_policy.verify_candidate_active == original
    assert ssh("devops", "/opt/dss/bin/dssctl").returncode != 0

    after = BindingAdministrator(PolicyAdministrator(), client_factory=lambda _, **_options: center).unregister(actor=0)
    assert after == {"mode": "standalone", "authorization": "disabled", "paused": False, "pending_retirements": 1}
    restored = admin_policy.verify()
    assert restored.mode == "standalone" and restored.rules["docker.logs"].constraints.values["max_lines"] == 30
    assert restored.rules["docker.logs"].parameters.fields["container"].choices == ("fixture",)
    assert list(restored.rules["system.memory"].route.argv) == ["/usr/bin/free", "-h"]
    assert ssh("devops", "/opt/dss/bin/dssctl").returncode == 0
    assert ssh("aiops", "id -un").stdout.strip() == "aiops"

    receipts = []

    def confirmed_retirement(_proof, event_id, machine_id, generation):
        receipts.append((event_id, machine_id, generation))
        return {"event_id": event_id, "machine_id": machine_id, "binding_generation": generation}

    monkeypatch.setattr(center, "retire", confirmed_retirement)
    maintenance = BindingAdministrator(PolicyAdministrator(), client_factory=lambda _, **_options: center)
    assert maintenance.maintain() is None and maintenance.status()["pending_retirements"] == 0
    assert receipts == [(active.managed.serial, "managed-fixture", 1)]
    next_center = _FixtureCenter()
    rebind = BindingAdministrator(PolicyAdministrator(), client_factory=lambda _, **_options: next_center)
    result = rebind.register(next_center.trust, "managed-fixture", "A" * 43, actor=0)
    assert result["policy_acknowledged"] and rebind.bindings.current().serial != active.managed.serial
    (admin_policy.active / "effective.json").write_bytes(b"fixture invalid managed cache")
    assert rebind.unregister(actor=0)["mode"] == "standalone"
    assert admin_policy.verify().rules["docker.logs"].constraints.values["max_lines"] == 30


def test_signed_updates_apply_with_local_limits_and_retry_the_same_ack(admin_policy, monkeypatch):
    from dss_client.admin.binding import BindingAdministrator
    from dss_client.admin.policy import PolicyAdministrator
    from dss_client.authorization.disabled import DisabledProvider
    from dss_client.broker.dispatch import Handler, UserDispatcher
    from dss_client.policy import snapshot
    from dss_shared.protocol import Request, Response

    capability = Path("/opt/dss/share/dss/capabilities.yaml")
    data = json.loads(capability.read_text(encoding="utf-8"))
    data["available"]["docker.logs"]["parameters"] = {"container": {"type": "text", "required": True}}
    capability.write_text(json.dumps(data), encoding="utf-8")
    _policy("apply")
    center = _FixtureCenter()
    manager = BindingAdministrator(PolicyAdministrator(activation=admin_policy), client_factory=lambda _, **_options: center)
    _assert_ack_inside_publication(manager, center, monkeypatch)
    assert manager.register(center.trust, "managed-fixture", "A" * 43, actor=0)["policy_acknowledged"]
    center.sign(2, {"docker.logs": {"decision": "restrict", "constraints": {"containers": ["fixture", "outside"], "max_lines": 900}}})
    assert manager.sync()["policy_acknowledged"]
    active = admin_policy.verify()
    assert active.managed.policy_version == 2
    assert active.rules["docker.logs"].constraints.as_data() == {"containers": ["fixture"], "max_lines": 50}
    assert center.acknowledgements[-1]["applied_version"] == 2
    assert manager.sync()["policy_acknowledged"]
    assert center.acknowledgements[-1] == center.acknowledgements[-2]
    assert admin_policy.verify().generation == active.generation

    center.offline = True
    with pytest.raises(OSError, match="offline"):
        manager.sync()
    dispatch = UserDispatcher(admin_policy.verify, DisabledProvider(), {"docker.logs": Handler(
        lambda *_args: None, frozenset({"containers", "max_lines"}), {"containers": "container"},
    )})
    candidate = Request("docker.logs", {"container": "fixture"})
    assert not isinstance(dispatch.authorize(candidate), Response)
    assert dispatch.authorize(Request("docker.logs", {"container": "outside"})).code == "POLICY_DENIED"
    monkeypatch.setattr(snapshot, "boot_clock", lambda: (active.managed.boot_id, active.managed.deadline_ms))
    assert dispatch.authorize(candidate).code == "POLICY_UNAVAILABLE"
    assert manager.status()["mode"] == "managed"


def test_background_maintenance_refreshes_signed_policy_using_approved_local_inputs(admin_policy, monkeypatch):
    from dss_client.admin.binding import BindingAdministrator
    from dss_client.admin.policy import PolicyAdministrator
    from dss_client.authorization.remote_store import RemoteJournal
    from dss_shared.policy import PolicyError
    from dss_shared.protocol import Request

    capability = Path("/opt/dss/share/dss/capabilities.yaml")
    data = json.loads(capability.read_text(encoding="utf-8"))
    data["available"]["docker.logs"]["parameters"] = {"container": {"type": "text", "required": True}}
    capability.write_text(json.dumps(data), encoding="utf-8")
    overrides = Path("/etc/dss/local-overrides.yaml")
    overrides.write_text(json.dumps({"version": 2, "default_action": "deny", "permissions": {
        "docker.logs": {"decision": "restrict", "constraints": {"max_lines": 8}},
    }}), encoding="utf-8")
    _policy("apply")
    center = _FixtureCenter()
    manager = BindingAdministrator(PolicyAdministrator(activation=admin_policy), client_factory=lambda _, **_options: center)
    assert manager.maintain() is None and not center.acknowledgements
    old_overrides = overrides.read_text(encoding="utf-8")
    overrides.write_text('{"version":2,"default_action":"deny","permissions":{}}', encoding="utf-8")
    with pytest.raises(PolicyError, match="last approved standalone publication"):
        manager.register(center.trust, "managed-fixture", "A" * 43, actor=0)
    assert manager.bindings.current() is None
    overrides.write_text(old_overrides, encoding="utf-8")
    assert manager.register(center.trust, "managed-fixture", "A" * 43, actor=0)["policy_acknowledged"]

    overrides.write_text('{"version":2,"default_action":"deny","permissions":{}}', encoding="utf-8")
    issued = int(datetime.now(timezone.utc).timestamp())
    rules = {"docker.logs": {"decision": "restrict", "constraints": {"containers": ["fixture"], "max_lines": 30}}}
    center.sign(2, rules, issued=issued)
    center.offline = True
    with pytest.raises(OSError, match="offline"):
        manager.maintain()
    assert admin_policy.verify().managed.policy_version == 1
    center.offline = False
    assert manager.maintain()["policy_acknowledged"]
    applied = admin_policy.verify()
    assert applied.managed.policy_version == 2 and applied.rules["docker.logs"].constraints.values["max_lines"] == 8

    active = manager.bindings.current()
    journal = RemoteJournal(manager.local, None)
    pending = journal.create(active, applied, 1234, Request("docker.logs", {"container": "fixture"}), resource_id="a" * 64, pid=1)
    approved = journal.create(active, applied, 1234, Request("docker.logs", {"container": "fixture"}), resource_id="b" * 64, pid=1)
    event = hashlib.sha256(("dss:approval:" + approved.digest).encode("ascii")).hexdigest()
    assert journal.note_approved(active.serial, {"request_id": approved.request_id, "digest": approved.digest,
                                                 "event_id": event, "grant_expires_at": issued + 60})
    center.sign(2, rules, issued=issued, lifetime=620)
    assert manager.maintain()["policy_renewal_pending"]
    assert admin_policy.verify().generation == applied.generation
    assert journal.lookup(pending.request_id)["state"] == "PENDING"
    assert journal.lookup(approved.request_id)["state"] == "APPROVED"
    for request in (pending, approved):
        journal.note_terminal(active.serial, request.request_id, "REVOKED")

    original = admin_policy.gate.pause_if_idle
    raced = []

    def enqueue_before_lock(idle, *, ticket):
        raced.append(journal.create(active, applied, 1234, Request("docker.logs", {"container": "fixture"}),
                                    resource_id="c" * 64, pid=1))
        return original(idle, ticket=ticket)

    with monkeypatch.context() as patch:
        patch.setattr(admin_policy.gate, "pause_if_idle", enqueue_before_lock)
        assert manager.maintain()["policy_renewal_pending"]
    assert not manager.status()["paused"] and admin_policy.verify().generation == applied.generation
    assert journal.lookup(raced[0].request_id)["state"] == "PENDING"
    journal.note_terminal(active.serial, raced[0].request_id, "REVOKED")
    assert manager.maintain()["policy_acknowledged"]
    renewed = admin_policy.verify()
    assert renewed.managed.expires_at > applied.managed.expires_at and renewed.managed.policy_version == 2
    assert renewed.rules == applied.rules

    admin_policy.emergency_pause()
    center.sign(3, {})
    before = len(center.acknowledgements)
    assert manager.maintain() is None and len(center.acknowledgements) == before
    assert manager.status()["paused"] and admin_policy.verify().generation == renewed.generation


def test_legacy_binding_requires_confirmation_for_exact_local_sources(admin_policy):
    from dss_client.admin.binding import BindingAdministrator
    from dss_client.admin.policy import PolicyAdministrator
    from dss_shared.policy import PolicyError

    _policy("apply")
    center = _FixtureCenter()
    manager = BindingAdministrator(PolicyAdministrator(activation=admin_policy), client_factory=lambda _, **_options: center)
    assert manager.register(center.trust, "managed-fixture", "A" * 43, actor=0)["policy_acknowledged"]
    with manager.local._transaction() as (db, _, _now):
        db.execute("DELETE FROM binding_sync_sources")
    current = admin_policy.verify()
    center.sign(2, {})
    with pytest.raises(PolicyError, match="legacy binding requires an explicit"):
        manager.maintain()
    preview = manager.sync()
    assert preview["requires_local_sources_confirmation"] and admin_policy.verify().generation == current.generation
    with pytest.raises(PolicyError, match="confirm the current local policy sources"):
        manager.sync(confirm_local_sources="a" * 64)

    Path("/etc/dss/local-overrides.yaml").write_text(json.dumps({"version": 2, "default_action": "deny", "permissions": {
        "docker.logs": {"decision": "deny"},
    }}), encoding="utf-8")
    with pytest.raises(PolicyError, match="confirm the current local policy sources"):
        manager.sync(confirm_local_sources=preview["local_sources_confirmation"])
    current_preview = manager.sync()["local_sources_confirmation"]
    assert manager.sync(confirm_local_sources=current_preview)["policy_acknowledged"]
    active = manager.bindings.current()
    assert active.lease.version == 2 and manager.bindings.sync_sources(active.serial) is not None


@pytest.mark.parametrize("configured", (False, True))
def test_expired_or_missing_managed_cache_keeps_only_approved_diagnostics(admin_policy, configured):
    import os
    import pwd
    import shutil

    from dss_client.admin.binding import BindingAdministrator
    from dss_client.admin.policy import PolicyAdministrator
    from dss_client.audit.execution_log import EXECUTION_LOG, GUARD_EXECUTION_LOG
    from dss_client.handlers.system import SYSTEM_COMMANDS
    from dss_client.native_guard.service import GUARD_SOCKET
    from dss_shared.policy import PolicyError
    from test_read_services import _broker, _quota, _worker
    from test_os_boundary import _runtime

    ops = ("system.uptime", "system.memory")
    capability = Path("/opt/dss/share/dss/capabilities.yaml")
    registry = json.loads(capability.read_text())
    for operation in ops:
        registry["available"][operation] = {"routes": [{"backend": "local_guard", "argv": list(SYSTEM_COMMANDS[operation])}]}
    registry["available"]["docker.logs"]["parameters"] = {"container": {"type": "text", "required": True}}
    capability.write_text(json.dumps(registry))
    security = Path("/etc/dss/security.yaml")
    boundary = json.loads(security.read_text())
    boundary["allowed_capabilities"].extend(ops)
    if configured:
        boundary["independent_diagnostics"] = [ops[0]]
    security.write_text(json.dumps(boundary))
    entry = Path("/opt/dss/bin/dssctl")
    entry.write_text("#!/usr/bin/python3\nimport sys\nsys.path[:0] = ['/src/client/src', '/src/shared/src']\n"
                     "from dss_client.cli.main import main\nraise SystemExit(main())\n")
    _policy("apply")
    center = _FixtureCenter()
    manager = BindingAdministrator(PolicyAdministrator(activation=admin_policy), client_factory=lambda *_a, **_k: center)
    assert manager.register(center.trust, "managed-fixture", "A" * 43, actor=0)["policy_acknowledged"]
    rules = {ops[0]: {"decision": "deny"}, ops[1]: {"decision": "allow"},
             "docker.logs": {"decision": "restrict", "constraints": {"containers": ["fixture"], "max_lines": 10}}}
    center.sign(2, rules)
    assert manager.sync()["policy_acknowledged"]

    expired_marker = admin_policy.state / "fixture-expired"
    patch_clock = f"""
from pathlib import Path
from dss_client.policy import snapshot
original = snapshot.boot_clock
def clock():
    boot_id, millis = original()
    return boot_id, millis + (10000000 if Path({str(expired_marker)!r}).is_file() else 0)
snapshot.boot_clock = clock
"""
    broker_count = admin_policy.state / "fixture-broker-reads"
    broker_script = patch_clock + f"""
from dss_client.broker import main
from dss_client.broker.dispatch import Handler
from dss_client.handlers.result import ReadResult

def read(_peer, _parameters, _limits):
    with Path({str(broker_count)!r}).open('a') as observations:
        observations.write('read\\n')
    return ReadResult(('fixture-logs',), stdout='fixture log')

main.read_handlers = lambda: {{'docker.logs': Handler(read, frozenset({{'containers', 'max_lines'}}), {{'containers': 'container'}})}}
"""
    guard = pwd.getpwnam("dss-guard")
    guard_opts = {"audience": pwd.getpwnam("devops").pw_gid, "prepare": patch_clock}
    _runtime()
    EXECUTION_LOG.mkdir(parents=True, mode=0o700)
    GUARD_EXECUTION_LOG.mkdir(parents=True, mode=0o700)
    os.chown(GUARD_EXECUTION_LOG, guard.pw_uid, guard.pw_gid)

    def query(name):
        return ssh("devops", f"{entry} system {name}")

    try:
        with _quota(), _broker(prepare=broker_script):
            with _worker(GUARD_SOCKET, "dss_client.native_guard.service", "dss-guard", **guard_opts):
                assert query("uptime").returncode != 0
                assert query("memory").returncode == 0
                docker_query = f"{entry} docker logs fixture"
                assert ssh("devops", docker_query).returncode == 0
                guard_policy = admin_policy.active / "guard.json"
                protected_guard = guard_policy.read_bytes()
                guard_policy.write_bytes(b"fixture invalid Guard policy")
                assert ssh("devops", docker_query).returncode != 0
                assert broker_count.read_text().splitlines() == ["read"]
                guard_policy.write_bytes(protected_guard)
                expired_marker.touch()
                assert (query("uptime").returncode == 0) is configured
                assert query("memory").returncode != 0
            with _worker(GUARD_SOCKET, "dss_client.native_guard.service", "dss-guard", **guard_opts):
                assert (query("uptime").returncode == 0) is configured
                expired_marker.unlink()
                active = admin_policy.active / "effective.json"
                protected = active.read_bytes()
                active.unlink()
                assert (query("uptime").returncode == 0) is configured
                assert query("memory").returncode != 0
                status = json.loads(ssh("devops", f"{entry} status").stdout)["result"]
                assert status["mode"] == "managed" and status["binding_generation"] == 1 and not status["policy_available"]
                active.write_bytes(b"fixture invalid policy")
                assert (query("uptime").returncode == 0) is configured
                center.sign(1, {})
                with pytest.raises(PolicyError, match="replay"):
                    manager.maintain()
                center.sign(3, rules)
                center.envelope["signature"] = "A" * 88
                with pytest.raises(PolicyError, match="signature verification failed"):
                    manager.maintain()
                assert manager.status()["policy_version"] == 2 and query("memory").returncode != 0
                center.sign(3, rules)
                assert manager.maintain()["policy_acknowledged"]
                assert admin_policy.verify().managed.policy_version == 3
                assert query("memory").returncode == 0
                assert active.read_bytes() != protected

                if configured:
                    diagnostics = admin_policy.active / "diagnostics.json"
                    trusted = diagnostics.read_bytes()
                    expired_marker.touch()
                    diagnostics.write_bytes(b"fixture invalid diagnostics")
                    assert query("uptime").returncode != 0
                    diagnostics.write_bytes(trusted)
                    active.write_bytes(b"fixture corrupted before offline narrowing")
                    center.offline = True
                    _policy("set", ops[0], "--decision", "deny")
                    _policy("apply")
                    assert query("uptime").returncode != 0
                admin_policy.emergency_pause()
                assert "DSS policy unavailable" in query("uptime").stderr

        events = [json.loads(line) for path in GUARD_EXECUTION_LOG.glob("*.jsonl") for line in path.read_text().splitlines()]
        assert [e["operation"] for e in events] == [ops[1]] + [ops[0]] * (4 if configured else 0) + [ops[1]]
        assert all(e["result"].get("independent_diagnostic") is True for e in events[1:-1])
    finally:
        shutil.rmtree(GUARD_EXECUTION_LOG.parent)


def test_managed_local_draft_only_tightens_and_survives_center_updates(admin_policy, monkeypatch):
    import sqlite3

    from dss_client.admin.binding import BindingAdministrator
    from dss_client.admin.policy import PolicyAdministrator
    from dss_client.authorization.bindings import BindingStore
    from dss_client.authorization.disabled import DisabledProvider
    from dss_client.authorization.remote_store import RemoteJournal
    from dss_client.authorization.store import LocalStore
    from dss_client.broker.dispatch import UserDispatcher
    from dss_client.policy import activation, snapshot
    from dss_shared.protocol import Request

    name = "docker.logs"
    registry = Path("/opt/dss/share/dss/capabilities.yaml")
    data = json.loads(registry.read_text(encoding="utf-8"))
    data["available"][name]["parameters"] = {"container": {"type": "text", "required": True}}
    data["available"]["system.uptime"] = {"routes": [{"backend": "local_guard", "argv": ["/usr/bin/uptime"]}]}
    registry.write_text(json.dumps(data), encoding="utf-8")
    security = Path("/etc/dss/security.yaml")
    boundary = json.loads(security.read_text(encoding="utf-8"))
    boundary["allowed_capabilities"].append("system.uptime")
    security.write_text(json.dumps(boundary), encoding="utf-8")
    _policy("set", name, "--decision", "restrict", "--max-lines", "35")
    _policy("apply", "--confirm", _policy("diff")["confirmation"])
    standalone = Path("/etc/dss/policy.yaml").read_bytes()
    center = _FixtureCenter()
    policy = PolicyAdministrator(activation=admin_policy)
    manager = BindingAdministrator(policy, client_factory=lambda _, **_options: center)
    assert manager.register(center.trust, "managed-fixture", "A" * 43, actor=0)["policy_acknowledged"]
    center.sign(2, {name: {"decision": "restrict", "constraints": {"containers": ["fixture"], "max_lines": 40}}})
    assert manager.sync()["policy_acknowledged"]
    old = admin_policy.verify()
    journal = RemoteJournal(manager.local, None)
    waiting = journal.create(manager.bindings.current(), old, 1234, Request(name, {"container": "fixture"}),
                             resource_id="a" * 64, pid=1)

    assert _policy("set", name, "--decision", "restrict", "--max-lines", "8")["draft_saved"]
    shown = _policy("show", name)
    assert shown["mode"] == "managed" and shown["policy_version"] == 2
    assert shown["draft"]["constraints"]["max_lines"] == 8 and shown["active"]["constraints"]["max_lines"] == 40
    comparison = _policy("diff")
    _policy("set", name, "--decision", "restrict", "--max-lines", "5")
    assert _admin("policy", "apply", "--confirm", comparison["confirmation"]).returncode != 0
    assert admin_policy.verify().generation == old.generation
    confirmation = _policy("diff")["confirmation"]
    with monkeypatch.context() as scoped:
        def fail_to_open():
            raise OSError("fixture could not reopen the policy gate")

        scoped.setattr(admin_policy.gate, "resume", fail_to_open)
        with pytest.raises(OSError, match="could not reopen"):
            policy.apply(confirmation)
    assert _policy("history")["entries"][-1]["state"] == "verified"
    assert manager.resume()["policy_acknowledged"]
    saved = _policy("history")["entries"][-1]
    assert saved["state"] == "applied"
    applied = admin_policy.verify()
    assert saved["generation"] == applied.generation > old.generation
    assert journal.lookup(waiting.request_id)["state"] == "REVOKED"
    assert applied.rules[name].constraints.values["max_lines"] == 5 and applied.managed == old.managed
    assert Path("/etc/dss/policy.yaml").read_bytes() == standalone
    assert _admin("policy", "set", name, "--decision", "restrict", "--max-lines", "9").returncode != 0
    assert _policy("history")["entries"][-1]["policy_version"] == 2

    write_record = policy._write_record

    def fail_after_open(path, record, state):
        if state == "applied":
            raise OSError("fixture failed to write the final history receipt")
        return write_record(path, record, state)

    with monkeypatch.context() as scoped:
        scoped.setattr(policy, "_write_record", fail_after_open)
        receipt = policy.apply(None)
    assert receipt["history_pending"] and not admin_policy.gate.marker.is_file()
    center.sign(3, {})

    def fail_to_read_active_ledger(_store):
        raise sqlite3.OperationalError("fixture could not read the published binding")

    with monkeypatch.context() as scoped:
        scoped.setattr(LocalStore, "binding_publication", fail_to_read_active_ledger)
        with pytest.raises(sqlite3.OperationalError, match="read the published binding"):
            manager.sync()
    assert admin_policy.verify().generation == receipt["generation"] and not admin_policy.gate.marker.is_file()
    (admin_policy.active / "effective.json").write_bytes(b"fixture damaged after the incomplete history receipt")
    assert manager.sync()["policy_acknowledged"]
    history = {row["generation"]: row for row in _policy("history")["entries"]}
    assert history[receipt["generation"]]["state"] == "applied"
    assert _admin("policy", "set", name, "--decision", "allow").returncode != 0
    assert _admin("policy", "set", "system.uptime", "--decision", "approval").returncode != 0
    assert _admin("policy", "rollback", "--version", "1", "--preview").returncode != 0
    center.sign(4, {name: {"decision": "restrict", "constraints": {"containers": ["fixture"], "max_lines": 50}}})
    assert manager.sync()["policy_acknowledged"]
    assert admin_policy.verify().rules[name].constraints.values["max_lines"] == 5

    assert _policy("set", name, "--decision", "deny")["draft_saved"]
    stamp = admin_policy.verify().managed
    with monkeypatch.context() as scoped:
        scoped.setattr(snapshot, "boot_clock", lambda: (stamp.boot_id, stamp.deadline_ms))
        assert not admin_policy.gate.marker.is_file()
        dispatch = UserDispatcher(admin_policy.verify, DisabledProvider(), {})
        assert dispatch.authorize(Request(name, {"container": "fixture"})).code == "POLICY_UNAVAILABLE"
        admin_policy.emergency_pause()
        center.offline = True
        original_replace = activation.replace_protected_file

        def fail_after_first_artifact(path, *args, **kwargs):
            original_replace(path, *args, **kwargs)
            if path == admin_policy.active / "effective.json":
                raise OSError("fixture interrupted after first policy artifact")

        with monkeypatch.context() as interrupted:
            interrupted.setattr(activation, "replace_protected_file", fail_after_first_artifact)
            with pytest.raises(OSError, match="after first policy artifact"):
                policy.apply(None)
        assert manager.resume()["paused"]
        assert admin_policy.verify().rules[name].constraints.values["max_lines"] == 5
        original = BindingStore.install_policy

        def fail_before_local_commit(store, *args, **kwargs):
            if kwargs.get("local_overrides") is not None:
                raise OSError("fixture interrupted before local override commit")
            return original(store, *args, **kwargs)

        with monkeypatch.context() as interrupted:
            interrupted.setattr(BindingStore, "install_policy", fail_before_local_commit)
            with pytest.raises(OSError, match="before local override commit"):
                policy.apply(None)
        assert admin_policy.gate.marker.is_file()
        assert manager.resume()["paused"]
        assert admin_policy.verify().rules[name].constraints.values["max_lines"] == 5
        with monkeypatch.context() as interrupted:
            interrupted.setattr(policy, "_write_record", fail_after_open)
            final_receipt = policy.apply(None)
        assert final_receipt["history_pending"]
        assert admin_policy.gate.marker.is_file() and not admin_policy.verify().managed.valid_now()
    assert admin_policy.verify().rules[name].route is None and manager.status()["mode"] == "managed"

    Path("/etc/dss/local-overrides.yaml").write_text('{"version":2,"default_action":"deny","permissions":{}}', encoding="utf-8")

    def fail_to_read_paused_snapshot():
        raise OSError("fixture could not read the paused publication")

    with monkeypatch.context() as scoped:
        scoped.setattr(admin_policy, "verify", fail_to_read_paused_snapshot)
        with pytest.raises(OSError, match="read the paused publication"):
            manager.unregister(actor=0)
    assert manager.status()["mode"] == "managed" and manager.status()["paused"]
    (admin_policy.active / "guard.json").unlink()
    assert manager.unregister(actor=0)["mode"] == "standalone"
    assert admin_policy.verify().rules[name].route is None
    history = {row["generation"]: row for row in _policy("history")["entries"]}
    assert history[final_receipt["generation"]]["state"] == "applied"
    assert Path("/etc/dss/policy.yaml").read_bytes() == standalone
    assert _admin("policy", "rollback", "--version", str(applied.generation), "--preview").returncode != 0


def test_committed_switch_can_open_gate_without_lifting_manual_pause(admin_policy, monkeypatch):
    from dss_client.admin.binding import BindingAdministrator
    from dss_client.admin.policy import PolicyAdministrator
    from dss_shared.policy import PolicyError

    center = _FixtureCenter()
    _policy("set", "docker.logs", "--decision", "restrict", "--max-lines", "30")
    _policy("apply", "--confirm", _policy("diff")["confirmation"])
    manager = BindingAdministrator(PolicyAdministrator(activation=admin_policy), client_factory=lambda _, **_opts: center)

    def crash_after_commit():
        raise OSError("fixture interrupted before opening the gate")

    with monkeypatch.context() as patch:
        patch.setattr(admin_policy.gate, "resume", crash_after_commit)
        with pytest.raises(OSError, match="before opening the gate"):
            manager.register(center.trust, "managed-fixture", "A" * 43, actor=0)
    committed = admin_policy.verify()
    assert manager.status()["phase"] == "managed" and manager.status()["paused"]
    _assert_ack_inside_publication(manager, center, monkeypatch)
    assert manager.resume()["policy_acknowledged"]
    assert admin_policy.verify().generation == committed.generation

    admin_policy.emergency_pause()
    with pytest.raises(PolicyError, match="manually paused"):
        manager.sync()
    assert _admin("server", "resume").returncode != 0
    assert ssh("devops", "/opt/dss/bin/dssctl").returncode != 0

    # An unreviewed backend parameter contract added while Managed is not an approved standalone rule.
    capability = Path("/opt/dss/share/dss/capabilities.yaml")
    data = json.loads(capability.read_text(encoding="utf-8"))
    data["available"]["docker.logs"]["parameters"] = {"container": {"type": "text"}}
    capability.write_text(json.dumps(data), encoding="utf-8")
    security = Path("/etc/dss/security.yaml")
    boundary = json.loads(security.read_text(encoding="utf-8"))
    boundary["constraints"]["docker.logs"]["allowed_backends"] = ["native"]
    security.write_text(json.dumps(boundary), encoding="utf-8")
    with monkeypatch.context() as patch:
        patch.setattr(admin_policy.gate, "resume", crash_after_commit)
        with pytest.raises(OSError, match="before opening the gate"):
            manager.unregister(actor=0)
    assert manager.status()["mode"] == "standalone" and manager.status()["paused"]
    local = admin_policy.verify()
    assert local.rules["docker.logs"].route is None
    assert _admin("server", "resume").returncode == 0
    assert admin_policy.verify().generation == local.generation
