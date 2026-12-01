"""The installed Client must have admission from the current boot."""

from pathlib import Path
import socket
from tempfile import TemporaryDirectory

import pytest

from dss_shared.policy import PolicyError


@pytest.fixture
def paths(monkeypatch, tmp_path):
    from dss_client.policy import platform_admission as admission

    control = tmp_path / "control"
    control.mkdir()
    release = tmp_path / ".dss-release"
    receipt = tmp_path / "platform-admission"
    monkeypatch.setattr(admission, "INSTALLED_RELEASE", release)
    monkeypatch.setattr(admission, "BOOT_RECEIPT", receipt)
    monkeypatch.setattr(admission, "boot_clock", lambda: ("4a856f39-ba16-4b1d-af45-b905a061af25", 0))
    monkeypatch.setattr(admission, "read_protected_file", lambda path, limit: path.read_bytes()[:limit + 1])
    return admission, control, release, receipt


def test_gate_fails_closed_for_installed_client_with_no_marker_or_current_proof(paths, monkeypatch):
    from dss_client.policy import gate

    admission, directory, release, receipt = paths
    monkeypatch.setattr(gate, "CONTROL_DIRECTORY", directory)
    policy_gate = gate.PublicationGate(directory)
    policy_gate._check_unpaused()

    release.touch()
    with pytest.raises(gate.PublicationPaused):
        policy_gate._check_unpaused()
    marker = directory / admission.REQUIREMENT
    marker.write_bytes(b"a" * 32 + b"\n")
    with pytest.raises(gate.PublicationPaused):
        policy_gate._check_unpaused()
    receipt.write_bytes(admission.expected_receipt(marker.read_bytes()))
    (directory / admission.ACTIVATED).write_bytes(marker.read_bytes())
    policy_gate._check_unpaused()

    monkeypatch.setattr(admission, "boot_clock", lambda: ("78b98c71-bed5-49f2-8adf-aac65cdcc22c", 0))
    with pytest.raises(gate.PublicationPaused):
        policy_gate._check_unpaused()


def test_provisional_receipt_is_limited_to_probes_and_dies_with_its_issuer(paths, monkeypatch):
    from dss_client.policy import gate

    admission, directory, release, receipt = paths
    release.touch()
    installation = b"a" * 32 + b"\n"
    (directory / admission.REQUIREMENT).write_bytes(installation)
    monkeypatch.setattr(admission, "_start_time", lambda _pid: 150)
    monkeypatch.setattr(gate, "CONTROL_DIRECTORY", directory)
    receipt.write_bytes(admission.probe_receipt(installation, pid=703))
    policy_gate = gate.PublicationGate(directory)
    policy_gate._check_unpaused(allow_probe=True)
    with pytest.raises(gate.PublicationPaused):
        policy_gate._check_unpaused()
    monkeypatch.setattr(admission, "_start_time", lambda _pid: 151)
    with pytest.raises(gate.PublicationPaused):
        policy_gate._check_unpaused(allow_probe=True)
    monkeypatch.setattr(admission, "_start_time", lambda _pid: 150)
    monkeypatch.setattr(admission, "boot_clock", lambda: ("4a856f39-ba16-4b1d-af45-b905a061af25", 90001))
    with pytest.raises(gate.PublicationPaused):
        policy_gate._check_unpaused(allow_probe=True)


@pytest.mark.parametrize("provisional", [False, True])
def test_durable_platform_hold_rejects_current_and_provisional_receipts(paths, monkeypatch, provisional):
    admission, directory, release, receipt = paths
    release.touch()
    installation = b"a" * 32 + b"\n"
    (directory / admission.REQUIREMENT).write_bytes(installation)
    (directory / admission.ACTIVATED).write_bytes(installation)
    monkeypatch.setattr(admission, "_start_time", lambda _pid: 150)
    proof = admission.probe_receipt(installation, pid=703) if provisional else admission.expected_receipt(installation)
    receipt.write_bytes(proof)
    admission.check_admission(directory, allow_probe=provisional)

    (directory / "platform-hold").write_bytes(b"disabled:v1\n")
    with pytest.raises(PolicyError, match="platform admission is held"):
        admission.check_admission(directory, allow_probe=provisional)
    with pytest.raises(PolicyError, match="platform admission is held"):
        admission.verify_activation(directory, installation)


def test_release_hold_blocks_new_admission_and_writers_and_preserves_emergency_hold(paths, monkeypatch):
    from dss_client.policy import gate

    admission, directory, release, receipt = paths
    release.touch()
    installation = b"a" * 32 + b"\n"
    (directory / admission.REQUIREMENT).write_bytes(installation)
    (directory / admission.ACTIVATED).write_bytes(installation)
    receipt.write_bytes(admission.expected_receipt(installation))
    monkeypatch.setattr(gate, "CONTROL_DIRECTORY", directory)
    policy_gate = gate.PublicationGate(directory, owner=directory.stat().st_uid, operation_group=directory.stat().st_gid)
    policy_gate.initialize()
    policy_gate.admit_shell()
    release_hold = directory / "platform-release-hold"
    release_hold.write_bytes(b"release transaction\n")
    with pytest.raises(gate.PublicationPaused):
        policy_gate.admit_shell()
    with pytest.raises(PolicyError, match="release maintenance"), policy_gate.writer():
        pytest.fail("a paused release must not allow a policy writer")
    with policy_gate.writer(allow_release_maintenance=True):
        (directory / admission.HOLD).write_bytes(b"disabled:v1:" + installation)
        release_hold.unlink()
    with pytest.raises(gate.PublicationPaused):
        policy_gate.admit_shell()
    assert not policy_gate.is_paused()


def test_policy_emergency_pause_can_be_recorded_during_release_maintenance(paths, monkeypatch):
    from dss_client.policy import gate
    from dss_client.policy.activation import PolicyActivation

    admission, directory, _, _ = paths
    monkeypatch.setattr(gate, "CONTROL_DIRECTORY", directory)
    policy_gate = gate.PublicationGate(directory, owner=directory.stat().st_uid, operation_group=directory.stat().st_gid)
    policy_gate.initialize()
    (directory / admission.RELEASE_HOLD).write_bytes(b"release transaction\n")
    activation = PolicyActivation(state=directory.parent)
    monkeypatch.setattr(activation, "gate", policy_gate)
    revoked = []
    monkeypatch.setattr(activation, "_revoke_and_drain", lambda: revoked.append(True))

    activation.emergency_pause()

    assert revoked == [True] and policy_gate.pause_ticket() == b""
    (directory / admission.RELEASE_HOLD).unlink()
    with pytest.raises(gate.PublicationPaused):
        policy_gate.admit_shell()


def test_boot_admission_invalidates_old_receipt_and_has_no_implicit_opt_in(paths, monkeypatch):
    from dss_client.platform import boot_admission
    from dss_client.policy.gate import PublicationGate

    admission, directory, release, receipt = paths
    release.touch()
    (directory / admission.REQUIREMENT).write_bytes(b"a" * 32 + b"\n")
    calls = []
    monkeypatch.setattr(boot_admission, "verify_platform", lambda: calls.append("verified"))
    monkeypatch.setattr(boot_admission, "verify_installed_host", lambda: None)
    monkeypatch.setattr(boot_admission, "require_root_directories", lambda _path: None)
    monkeypatch.setattr(boot_admission, "revoke_previous_sessions", lambda: None)

    gate = PublicationGate(directory, owner=directory.stat().st_uid, operation_group=directory.stat().st_gid)
    gate.initialize()
    receipt.write_bytes(b"stale")
    with pytest.raises(PolicyError, match="formal activation"):
        boot_admission.admit_boot(gate)
    assert not receipt.exists() and not calls

    (directory / admission.ACTIVATED).write_bytes(b"a" * 32 + b"\n")
    monkeypatch.setattr(boot_admission, "replace_protected_file", lambda path, data: path.write_bytes(data))

    def dead_listener():
        raise PolicyError("Client socket did not reply")

    monkeypatch.setattr(boot_admission, "verify_closed_sockets", dead_listener)
    receipt.write_bytes(b"stale")
    with pytest.raises(PolicyError, match="did not reply"):
        boot_admission.admit_boot(gate)
    assert not receipt.exists()

    monkeypatch.setattr(boot_admission, "verify_closed_sockets", lambda: calls.append("answered"))
    lock = directory / "operation.lock"
    lock.chmod(0o644)
    with pytest.raises(PolicyError, match="operation lock"):
        boot_admission.admit_boot(gate)
    assert not receipt.exists()

    lock.chmod(0o640)
    gate.pause(ticket=b"maintenance")
    boot_admission.admit_boot(gate)
    assert calls == ["verified", "verified", "verified", "answered"]
    assert receipt.read_bytes() == admission.expected_receipt(b"a" * 32 + b"\n")
    assert gate.pause_ticket() == b"maintenance"


def test_socket_readiness_rejects_a_leftover_inode():
    from dss_client.platform.service_readiness import _require_paused

    with TemporaryDirectory(dir="/tmp") as directory:
        path = Path(directory) / "old.sock"
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            listener.bind(str(path))
        assert path.is_socket()
        with pytest.raises(PolicyError, match="old.sock did not reply"):
            _require_paused(path)
