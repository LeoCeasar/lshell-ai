"""Lifecycle maintenance keeps the application closed on recoverable failures."""

from contextlib import nullcontext
import importlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from dss_shared.policy import PolicyError


@pytest.fixture
def lifecycle(monkeypatch):
    deploy = Path(__file__).resolve().parents[1] / "deploy"
    monkeypatch.syspath_prepend(str(deploy))
    return "lifecycle"


@pytest.mark.parametrize("problem", [None, "SSH drift", "invalid hold", "another installer"])
def test_disable_keeps_independent_safeguards_available(lifecycle, monkeypatch, tmp_path, problem):
    assert importlib.util.find_spec(lifecycle) is not None, "the Client lifecycle entry point is missing"
    lifecycle = importlib.import_module(lifecycle)
    calls = []

    def hold_platform(directory):
        calls.append("hold")
        (directory / "platform-hold").write_bytes(b"disabled:v1\n")
        if problem == "invalid hold":
            raise PolicyError(problem)

    def hold_ssh():
        assert (tmp_path / "platform-hold").exists()
        calls.append("ssh")
        if problem == "SSH drift":
            raise PolicyError(problem)

    def install_lock(_state):
        if problem == "another installer":
            raise PolicyError(problem)
        return nullcontext()

    gate = SimpleNamespace(directory=tmp_path, writer=lambda **_: nullcontext(), is_paused=lambda: False,
                           pause=lambda: calls.append("pause"),
                           drain=lambda **_: (calls.append("drain"), nullcontext())[1])
    receipt = tmp_path / "receipt"
    receipt.touch()
    monkeypatch.setattr(lifecycle, "PolicyActivation", lambda: SimpleNamespace(gate=gate))
    monkeypatch.setattr(lifecycle, "install_lock", install_lock)
    monkeypatch.setattr(lifecycle.admission, "BOOT_RECEIPT", receipt)
    monkeypatch.setattr(lifecycle, "clear_boot_receipt", receipt.unlink)
    monkeypatch.setattr(lifecycle, "_hold_platform", hold_platform)
    monkeypatch.setattr(lifecycle, "_hold_ssh", hold_ssh)
    monkeypatch.setattr(lifecycle, "_disable_account", lambda: calls.append("account"))
    monkeypatch.setattr(lifecycle, "_revoke_account", lambda: calls.append("revoke"))

    if problem:
        with pytest.raises(PolicyError, match=problem):
            lifecycle.disable()
    else:
        lifecycle.disable()
    if problem == "another installer":
        assert (tmp_path / "platform-hold").exists()
        assert calls == ["hold", "revoke"]
    else:
        assert not receipt.exists()
        assert calls == ["hold", "pause", "ssh", "account", "revoke", "drain"]


def test_emergency_can_revoke_recorded_uid_without_the_installed_launchers(lifecycle, monkeypatch):
    lifecycle = importlib.import_module(lifecycle)
    from dss_client.shell import sessions

    account = SimpleNamespace(pw_name="devops", pw_uid=1002, pw_dir="/home/devops", pw_shell=str(sessions.SHELL_ENTRY))
    monkeypatch.setattr(lifecycle, "_prepared_account", lambda: account)
    monkeypatch.setattr(sessions.pwd, "getpwnam", lambda _name: account)
    called = []
    monkeypatch.setattr(lifecycle, "revoke_account_processes", lambda owner, _timeout: called.append(owner.pw_uid))

    def missing(_path):
        raise FileNotFoundError("installed executor is missing")

    monkeypatch.setattr(sessions, "require_executable", missing)
    lifecycle._revoke_account()
    assert called == [1002]
