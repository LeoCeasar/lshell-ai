"""Verify release maintenance lock inheritance and recovery ordering."""

from contextlib import nullcontext
import importlib
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest


@pytest.fixture
def modules(monkeypatch):
    deploy = Path(__file__).resolve().parents[1] / "deploy"
    monkeypatch.syspath_prepend(str(deploy))
    return deploy, importlib.import_module("release_maintenance")


def test_child_exit_keeps_parent_install_lock_and_unrelated_fd_is_rejected(tmp_path, modules):
    deploy, maintenance = modules
    directory = tmp_path / "state"
    program = """
import os, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from ssh_cutover import install_lock
with install_lock(Path(sys.argv[2]), inherited=int(sys.argv[3])):
    os._exit(73)
"""
    with maintenance.install_lock(directory) as locked:
        with (directory / "install.lock").open("rb") as other:
            with pytest.raises(BlockingIOError), maintenance.install_lock(directory, inherited=other.fileno()):
                pytest.fail("a separate open file acquired the held lock")
        wrong_file = tmp_path / "other"
        wrong_file.touch(mode=0o600)
        with wrong_file.open("rb") as unrelated:
            with pytest.raises(ValueError, match="inherited Client install lock"), maintenance.install_lock(
                directory, inherited=unrelated.fileno(),
            ):
                pytest.fail("an unrelated descriptor was accepted")
        proc = subprocess.run((sys.executable, "-I", "-B", "-c", program, str(deploy), str(directory), str(locked)),
                              pass_fds=(locked,), timeout=8, check=False)
        assert proc.returncode == 73
        with pytest.raises(BlockingIOError), maintenance.install_lock(directory):
            pytest.fail("the child released its parent's lock")
    with maintenance.install_lock(directory):
        pass


@pytest.mark.parametrize("replay", ["source", "committed", "restored", "archived"])
def test_replay_of_completed_admission_checks_before_archiving(replay, tmp_path, modules, monkeypatch):
    from dss_client.policy.gate import PublicationGate

    _, tool = modules
    state, control = tmp_path / "state", tmp_path / "control"
    state.mkdir(mode=0o700)
    control.mkdir(mode=0o755)
    if replay != "archived":
        (state / tool.MAINTENANCE_RECORD).touch()
    token, source, marker = "a" * 64, "b" * 64, b"c" * 32 + b"\n"
    gate = PublicationGate(control)
    record = {"admitted": True, "ready": True, "restored": replay in ("restored", "archived")}
    boot_receipt = tmp_path / "platform-admission"
    boot_receipt.write_bytes(b"fixture current boot receipt")
    monkeypatch.setattr(tool.activate, "STATE", state)
    monkeypatch.setattr(tool.admission, "BOOT_RECEIPT", boot_receipt)
    monkeypatch.setattr(tool.admission, "requirement", lambda _: marker)
    monkeypatch.setattr(tool.admission, "check_admission", lambda _: None)
    monkeypatch.setattr(tool.PolicyActivation, "__init__", lambda self: setattr(self, "gate", gate))
    monkeypatch.setattr(tool, "install_lock", lambda *_a, **_kw: nullcontext())
    monkeypatch.setattr(tool, "_writer", lambda _gate: nullcontext())
    monkeypatch.setattr(tool, "_tree_identity", lambda _: (source, 1))
    monkeypatch.setattr(tool, "_load_record", lambda *_: record)
    monkeypatch.setattr(tool, "_verify_program", lambda _: None)
    monkeypatch.setattr(tool, "_verify_selected", lambda *_: None)
    monkeypatch.setattr(tool, "_publish_release_receipts", lambda *_: None)
    monkeypatch.setattr(tool, "_restored_record", lambda _: state / "restored")
    monkeypatch.setattr(tool, "ReleaseExchange", lambda *_: SimpleNamespace(
        _record=lambda: (("d" * 64, 1, 1, "first"), (source, 1, 2, "last")),
    ))
    monkeypatch.setattr(tool, "_account", lambda: None)
    monkeypatch.setattr(tool, "_activation", lambda _: marker)
    monkeypatch.setattr(tool, "_verify_assets", lambda *_a, **_kw: None)
    monkeypatch.setattr(tool, "platform_asset_changed", lambda *_: False)
    monkeypatch.setattr(tool, "verified_ssh_service", lambda: ("reload", {22}, None))
    monkeypatch.setattr(tool.activate, "_record", lambda: {"hold": b"hold"})
    monkeypatch.setattr(tool.activate, "_candidate", lambda _: b"active")
    monkeypatch.setattr(tool.activate, "_ssh_inputs", lambda *_: b"active")
    events = []
    monkeypatch.setattr(tool, "_sync_directory", lambda path: events.append(("sync", path)))
    monkeypatch.setattr(tool, "_archive_restoration", lambda *_: events.append(("archive", state)))
    monkeypatch.setattr(tool, "_fence_activation", lambda *_: pytest.fail("successful admission was fenced again"))
    from dss_client.platform import kernel_apparmor

    def reject_drift(*, check_only):
        assert check_only
        raise ValueError("activity digest drifted")

    monkeypatch.setattr(kernel_apparmor, "enforce", reject_drift)

    if replay != "source":
        with pytest.raises(ValueError, match="activity digest drifted"):
            tool.resume_source(token, exchange_dir=state / "release", destination="published")
        assert events == []
        return

    tool.resume_source(token)

    assert events == [("sync", control), ("archive", state)]
    assert boot_receipt.read_bytes() == b"fixture current boot receipt"
