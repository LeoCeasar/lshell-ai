"""Managed registration, pinned policy evidence and durable mode transitions."""

from datetime import datetime, timedelta, timezone
import os
import socket
from threading import Event
from time import monotonic, time

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID
import pytest

from dss_client.authorization.store import ApprovalError, LocalStore
from dss_shared.policy import PolicyError


MACHINE = "test-managed-a"
DENY = {"version": 2, "default_action": "deny", "permissions": {}}


@pytest.fixture
def managed(tmp_path):
    from dss_server.authentication.certificates import CertificateAuthority
    from dss_server.policy.signed import Policies

    clock = [int(time())]
    issuer, signer = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    now = datetime.fromtimestamp(clock[0], timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Managed integration test CA")])
    certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(issuer.public_key())
                   .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1))
                   .not_valid_after(now + timedelta(days=1)).add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
                   .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, None, None), True).sign(issuer, None))
    public = signer.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    ca_pem = certificate.public_bytes(serialization.Encoding.PEM)
    policy = Policies(signer, clock=lambda: clock[0], lease_seconds=60)

    class Center:
        def __init__(self):
            self.generation = 1
            self.certificate_machine = MACHINE

        def envelope(self, *, version=1, machine=MACHINE, data=DENY):
            from dss_server.clients.registry import Machine

            doc, _, signature = policy._sign(Machine(machine, self.generation), version, data, clock[0])
            return {"document": doc, "signature": signature}

        def register(self, token, csr):
            assert token == "A" * 43
            parsed = x509.load_pem_x509_csr(csr.encode("ascii"))
            assert parsed.is_signature_valid
            pem, end = CertificateAuthority(certificate, issuer).issue(self.certificate_machine, parsed, clock[0])
            return {"machine_id": MACHINE, "binding_generation": self.generation, "certificate": pem,
                    "certificate_expires_at": end, "retirement_token": "R" * 43, "policy": self.envelope()}

        def renew(self, generation, csr):
            assert generation == self.generation
            payload = self.register("A" * 43, csr)
            return {field: payload[field] for field in (
                "machine_id", "binding_generation", "certificate", "certificate_expires_at",
            )}

    path = tmp_path.resolve() / "local"
    store = LocalStore(path, machine_id="local-fixture", clock=lambda: clock[0], owner=os.geteuid())
    return Center(), ca_pem, public, clock, store


def trust(ca, signer):
    from dss_client.authorization.center import CenterTrust

    return CenterTrust("https://dss.internal:8443", ca.decode(), ca.decode(), signer.decode())


def verified_snapshot(binding, generation, *, mode="managed"):
    from dss_client.policy.snapshot import ManagedStamp, Snapshot

    if mode == "standalone":
        return Snapshot(mode, generation, {})
    lease = binding.lease
    stamp = ManagedStamp.from_data({"serial": binding.serial, "binding_generation": lease.binding_generation,
                                    "policy_version": lease.version, "policy_digest": lease.digest,
                                    "issued_at": lease.issued_at, "expires_at": lease.expires_at,
                                    "boot_id": "ba8b2e51-30d8-4134-96cd-1b7923f123e3", "deadline_ms": 65000})
    return Snapshot(mode, generation, {}, stamp)


def test_signed_lease_rejects_wrong_identity_changes_replay_and_expiration(managed):
    from dss_client.policy.lease import PolicyLease

    center, ca, signer, clock, _ = managed
    public = trust(ca, signer).signing_public_key()
    lease = PolicyLease.verify(center.envelope(), public, machine_id=MACHINE, generation=1, now=clock[0])
    assert lease.version == 1 and lease.expires_at == clock[0] + 60
    assert lease.policy.rules == {}
    with pytest.raises(PolicyError):
        PolicyLease.verify(center.envelope(machine="test-managed-b"), public, machine_id=MACHINE, generation=1, now=clock[0])
    for field, value in (("binding_generation", 2), ("expires_at", clock[0] + 600), ("policy_digest", "f" * 64)):
        altered = center.envelope()
        altered["document"][field] = value
        with pytest.raises(PolicyError):
            PolicyLease.verify(altered, public, machine_id=MACHINE, generation=1, now=clock[0])
    with pytest.raises(PolicyError):
        PolicyLease.verify(center.envelope(), Ed25519PrivateKey.generate().public_key(), machine_id=MACHINE,
                           generation=1, now=clock[0])
    clock[0] += 15
    renewed = PolicyLease.verify(center.envelope(), public, machine_id=MACHINE, generation=1, now=clock[0])
    renewed.check_successor(lease)
    with pytest.raises(PolicyError):
        lease.check_successor(renewed)
    clock[0] = lease.expires_at
    with pytest.raises(PolicyError):
        PolicyLease.verify(lease.envelope, public, machine_id=MACHINE, generation=1, now=clock[0])


def test_registration_verifies_both_certificate_and_signed_initial_policy(managed):
    from dss_client.authorization.center import enroll

    center, ca, signer, clock, _ = managed
    configured = trust(ca, signer)
    result = enroll(configured, MACHINE, "A" * 43, client=center, now=clock[0])
    assert result.machine_id == MACHINE and result.generation == 1
    assert result.lease.version == 1 and result.lease.policy.rules == {}
    assert "PRIVATE KEY" not in repr(result) and "R" * 43 not in repr(result)
    center.certificate_machine = "test-managed-b"
    with pytest.raises(PolicyError):
        enroll(configured, MACHINE, "A" * 43, client=center, now=clock[0])
    with pytest.raises(PolicyError):
        enroll(configured, "another-machine", "A" * 43, client=center, now=clock[0])


def test_activation_restart_and_offline_unbind_require_durable_explicit_transitions(managed):
    from dss_client.authorization.bindings import BindingStore
    from dss_client.authorization.center import enroll

    center, ca, signer, clock, local = managed
    local.configure("local", actor=0)
    existing = local.create(1000, "docker.restart", {"container": "fixture"}, generation=2, resource_id="a" * 64)
    identity = enroll(trust(ca, signer), MACHINE, "A" * 43, client=center, now=clock[0])
    binding = BindingStore(local)
    first = binding.begin(identity, actor=0)
    assert first.phase == "joining" and local.provider() == "disabled"
    assert local.lookup(existing.request_id)["state"] == "REVOKED"
    with pytest.raises(ApprovalError):
        local.configure("local", actor=0)
    reopened = LocalStore(local.directory, machine_id=local.machine_id, clock=local.clock, owner=local.owner)
    binding = BindingStore(reopened)
    assert binding.current().phase == "joining"
    with pytest.raises(ApprovalError):
        binding.begin(identity, actor=0)
    local.advance_policy(3)
    with pytest.raises(ApprovalError, match="BINDING_TRANSITION_MISMATCH"):
        binding.activate(first.serial, verified=verified_snapshot(first, 3, mode="standalone"))
    activated = binding.activate(first.serial, verified=verified_snapshot(first, 3))
    assert activated.phase == "managed" and activated.local_generation == 3
    clock[0] = identity.lease.expires_at
    assert binding.current().phase == "managed" and not binding.current().lease.valid_at(clock[0])
    with pytest.raises(ApprovalError):
        reopened.configure("local", actor=0)
    pending = binding.begin_unbind(actor=0)
    assert binding.current().phase == "retiring" and pending.binding_generation == 1
    assert binding.retirements() == (pending,)
    with pytest.raises(ApprovalError):
        binding.finish_unbind(first.serial, verified=verified_snapshot(first, 3, mode="standalone"))
    reopened.advance_policy(4)
    with pytest.raises(ApprovalError, match="BINDING_TRANSITION_MISMATCH"):
        binding.finish_unbind(first.serial, verified=verified_snapshot(first, 4))
    binding.finish_unbind(first.serial, verified=verified_snapshot(first, 4, mode="standalone"))
    assert binding.current() is None and reopened.provider() == "disabled"
    assert binding.retirements() == (pending,)
    same_generation = enroll(trust(ca, signer), MACHINE, "A" * 43, client=center, now=clock[0])
    with pytest.raises(ApprovalError, match="STALE_CENTER_BINDING"):
        binding.begin(same_generation, actor=0)
    center.generation += 1
    next_identity = enroll(trust(ca, signer), MACHINE, "A" * 43, client=center, now=clock[0])
    assert binding.begin(next_identity, actor=0).identity.generation == 2
    assert binding.ack_retirement(pending.event_id, MACHINE, 2) is False
    assert binding.ack_retirement(pending.event_id, MACHINE, 1) is True
    assert binding.current().identity.generation == 2


def test_pending_rotation_reuses_same_csr_after_restart_and_cannot_touch_retiring_binding(managed):
    from dss_client.authorization.bindings import BindingStore
    from dss_client.authorization.center import enroll

    center, ca, signer, clock, local = managed
    identity = enroll(trust(ca, signer), MACHINE, "A" * 43, client=center, now=clock[0])
    binding = BindingStore(local)
    first = binding.begin(identity, actor=0)
    local.advance_policy(1)
    current = binding.activate(first.serial, verified=verified_snapshot(first, 1))
    rotation = binding.prepare_rotation(current.serial)
    result = center.renew(identity.generation, rotation.csr)
    reopened = BindingStore(LocalStore(local.directory, machine_id=local.machine_id, clock=local.clock, owner=local.owner))
    assert reopened.prepare_rotation(current.serial).csr == rotation.csr
    with pytest.raises(PolicyError):
        reopened.complete_rotation(current.serial, rotation.csr, {**result, "binding_generation": 2})
    renewed = reopened.complete_rotation(current.serial, rotation.csr, result)
    assert renewed.identity.credential.certificate == result["certificate"]
    assert renewed.identity.credential.private_key != identity.credential.private_key
    assert renewed.local_generation == 1 and renewed.lease.digest == identity.lease.digest
    draft = reopened.prepare_rotation(current.serial)
    result = center.renew(identity.generation, draft.csr)
    reopened.begin_unbind(actor=0)
    with pytest.raises(ApprovalError, match="BINDING_TRANSITION_MISMATCH"):
        reopened.complete_rotation(current.serial, draft.csr, result)
    assert reopened.current().phase == "retiring"


def test_center_total_deadline_includes_dns_resolution(managed, monkeypatch):
    from dss_client.authorization.center import CenterClient, CenterError

    _, ca, signer, _, _ = managed
    requested, release = Event(), Event()

    def delayed_resolution(*_args, **_kwargs):
        requested.set()
        release.wait(1.5)
        raise socket.gaierror("test resolver remains unavailable")

    monkeypatch.setattr(socket, "getaddrinfo", delayed_resolution)
    client = CenterClient(trust(ca, signer), timeout=.08)
    start = monotonic()
    try:
        with pytest.raises(CenterError, match="CENTER_UNAVAILABLE"):
            client.register("A" * 43, "fixture never submitted")
        assert requested.is_set()
        assert monotonic() - start < .7
    finally:
        release.set()


def test_retirement_transport_checks_complete_receipt_for_exact_event(managed, monkeypatch):
    from dss_client.authorization.center import CenterClient, CenterError

    _, ca, signer, clock, _ = managed
    client = CenterClient(trust(ca, signer))
    receipt = {"event_id": "fixture-unbind", "machine_id": MACHINE, "binding_generation": 1, "acknowledged_at": clock[0]}
    for invalid in ({**receipt, "binding_generation": 2}, {**receipt, "event_id": "different-event"},
                    {**receipt, "acknowledged_at": True}, {**receipt, "unrecognized": True}):
        monkeypatch.setattr(client, "_exchange", lambda *_args: invalid)
        with pytest.raises(CenterError, match="INVALID_RETIREMENT_RECEIPT"):
            client.retire("R" * 43, "fixture-unbind", MACHINE, 1)
    monkeypatch.setattr(client, "_exchange", lambda *_args: receipt)
    assert client.retire("R" * 43, "fixture-unbind", MACHINE, 1) == receipt


def test_managed_snapshot_authenticates_local_lease_until_either_clock_expires(managed, monkeypatch):
    from dss_client.native_guard.lease import usable_locally
    from dss_client.policy import snapshot
    from dss_client.policy.activation import validate_candidate
    from dss_client.policy.compiler import compile_policy
    from dss_client.policy.merge import EffectivePolicy, EffectiveRule
    from dss_client.policy.lease import PolicyLease
    from dss_shared.policy import Decision

    center, ca, signer, clock, _ = managed
    document = center.envelope()
    lease = PolicyLease.verify(document, trust(ca, signer).signing_public_key(),
                               machine_id=MACHINE, generation=1, now=clock[0])
    boot = ["ba8b2e51-30d8-4134-96cd-1b7923f123e3", 5000]
    monkeypatch.setattr(snapshot, "boot_clock", lambda: tuple(boot))
    monkeypatch.setattr(snapshot, "time", lambda: clock[0])
    stamp = snapshot.ManagedStamp.from_lease("a" * 32, lease, observed_at=clock[0])
    rules = EffectivePolicy("managed", {})
    with pytest.raises(PolicyError):
        compile_policy(rules, generation=4, cli_enabled=True)
    candidate = compile_policy(rules, generation=4, cli_enabled=True, managed=stamp)
    assert validate_candidate(candidate, None) == ["/opt/dss/bin/dssctl"]
    loaded = snapshot.Snapshot.from_bytes(candidate.effective)
    assert loaded.managed == snapshot.Snapshot.from_bytes(candidate.guard).managed == stamp
    assert stamp.matches("a" * 32, lease) and not stamp.matches("f" * 32, lease)
    query = EffectiveRule(Decision.ALLOW)
    assert usable_locally(loaded, query)
    assert not usable_locally(loaded, EffectiveRule(Decision.ALLOW, requires_online=True))
    boot[1] = stamp.deadline_ms
    assert not usable_locally(loaded, query)
    clock[0] += 5
    with pytest.raises(PolicyError, match="boot deadline"):
        snapshot.ManagedStamp.from_lease("a" * 32, lease, observed_at=clock[0], previous=stamp)
    boot[1] = 5000
    clock[0] = stamp.expires_at
    assert not usable_locally(loaded, query)
    clock[0] -= 15
    boot[0] = "f3b2a741-3641-4aa1-ae99-fe023d51281d"
    assert not usable_locally(loaded, query)


def test_managed_server_cli_has_no_credential_argument():
    from dss_client.admin.main import _parser

    invocation = ["server", "register", "--url", "https://dss.internal:8443", "--machine-id", MACHINE,
                  "--tls-ca", "/etc/dss/pki/tls.pem", "--machine-ca", "/etc/dss/pki/machine.pem",
                  "--signing-key", "/etc/dss/pki/signing.pem"]
    command = _parser().parse_args(invocation)
    assert command.server_action == "register"
    with pytest.raises(SystemExit) as denied:
        _parser().parse_args([*invocation, "--token", "should-never-be-an-argument"])
    assert denied.value.code == 2


def test_seen_policy_is_monotonic_and_acknowledgement_retries_are_stable(managed):
    from dss_client.authorization.bindings import BindingStore
    from dss_client.authorization.center import enroll
    from dss_client.policy.snapshot import Snapshot

    center, ca, signer, clock, local = managed
    bindings = BindingStore(local)
    initial = enroll(trust(ca, signer), MACHINE, "A" * 43, client=center, now=clock[0])
    joining = bindings.begin(initial, actor=0)
    local.advance_policy(1)
    active = bindings.activate(joining.serial, verified=verified_snapshot(joining, 1))
    clock[0] += 1
    latest = bindings.stage_policy(active.serial, center.envelope(version=2))
    denied = bindings.application_ack(active.serial, latest, state="failed")
    assert denied["applied_version"] == 2 and denied["ack_sequence"] == 1
    assert bindings.application_ack(active.serial, latest, state="failed") == denied
    with pytest.raises(PolicyError):
        bindings.stage_policy(active.serial, initial.lease.envelope)
    with pytest.raises(ApprovalError):
        bindings.application_ack(active.serial, latest, state="applied")

    from dataclasses import replace

    candidate = replace(active, identity=replace(active.identity, lease=latest))
    local.advance_policy(2)
    with pytest.raises(ApprovalError):
        bindings.install_policy(active.serial, verified=Snapshot("standalone", 2, {}))
    installed = bindings.install_policy(active.serial, verified=verified_snapshot(candidate, 2))
    assert installed.lease.version == 2
    applied = bindings.application_ack(active.serial, latest, state="applied")
    assert applied["ack_sequence"] == 2 and bindings.application_ack(active.serial, latest, state="applied") == applied
