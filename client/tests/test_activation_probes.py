"""The activation proofs must describe the actual source and policy."""

import importlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from dss_shared.policy import PolicyError


@pytest.fixture
def activate(monkeypatch):
    deploy = Path(__file__).resolve().parents[1] / "deploy"
    monkeypatch.syspath_prepend(str(deploy))
    return importlib.import_module("activate")


def test_activation_can_configure_prerequisites_in_order(activate, monkeypatch):
    calls = []
    gate = object()
    monkeypatch.setattr(activate, "systemctl", lambda *args: calls.append(args))
    monkeypatch.setattr(activate.kernel_apparmor, "enforce", lambda **args: calls.append(("AppArmor", args)))
    monkeypatch.setattr(activate.kernel_audit, "enforce", lambda **args: calls.append(("audit", args)))
    activate._configure_platform(gate)
    assert calls == [
        ("start", "auditd.service"),
        ("AppArmor", {"check_only": False, "locked_gate": gate}),
        ("audit", {"check_only": False, "locked_gate": gate}),
        ("start", "dss-network.service"),
    ]


@pytest.mark.parametrize("module_name", ["kernel_apparmor", "kernel_audit"])
def test_platform_install_uses_the_pause_ticket_of_an_existing_writer(module_name, monkeypatch):
    module = importlib.import_module("dss_client.platform." + module_name)
    monkeypatch.setattr(module.os, "getuid", lambda: 0)
    monkeypatch.setattr(module.os, "geteuid", lambda: 0)
    monkeypatch.setattr(module, "require_executable", lambda _path: None)
    monkeypatch.setattr(module, "controlled_account", lambda: object())
    monkeypatch.setattr(module, "require_dedicated_uid", lambda _account: None)

    def require_paused():
        raise PolicyError("the policy is not paused")

    gate = SimpleNamespace(pause_ticket=require_paused)
    with pytest.raises(PolicyError, match="not paused"):
        module.enforce(check_only=False, locked_gate=gate)


def test_status_probe_requires_verified_generation_and_disabled_authorization(activate):
    result = {"broker": True, "mode": "standalone", "policy_available": True,
              "policy_generation": 7, "authorization": "disabled"}
    reply = {"status": "ok", "code": "OK", "version": 1, "result": result}
    assert activate._verified_status(SimpleNamespace(returncode=0, stdout=json.dumps(reply)), 7)
    for changed in ({"policy_available": False}, {"policy_generation": 6}, {"authorization": "local"}):
        probe = {**reply, "result": {**result, **changed}}
        assert not activate._verified_status(SimpleNamespace(returncode=0, stdout=json.dumps(probe)), 7)
    assert not activate._verified_status(SimpleNamespace(returncode=0, stdout='{"code":"OK"}'), 7)


@pytest.mark.parametrize("password", [False, True])
def test_ssh_probe_uses_the_specified_authentication_method_exclusively(activate, monkeypatch, password):
    calls = []
    monkeypatch.setattr(activate, "require_executable", lambda _path: None)
    monkeypatch.setattr(activate.preflight, "_run", lambda *argv, **options: calls.append((argv, options)))
    args = SimpleNamespace(password_file=Path("/root/test-password"), probe_host="127.0.0.1",
                           known_hosts=Path("/root/test-hosts"))
    activate._ssh(args, {"port": 22}, user="devops", source="127.0.0.1", key=Path("/root/test-key"),
                  command=activate.admission.PROBE_COMMAND, password=password)
    argv, options = calls[0]
    assert ("PreferredAuthentications=password" if password else "PreferredAuthentications=publickey") in argv
    assert ("PubkeyAuthentication=no" if password else "PasswordAuthentication=no") in argv
    assert ("DSS_SSH_PASSWORD_FILE" in options["env"]) is password
    assert "ConnectTimeout=5" in argv and options["timeout"] == 30


def test_denial_evidence_is_scoped_to_the_current_boot(activate, monkeypatch):
    reads = []

    def journal(*args):
        if "-u" in args:
            reads.append(args)
        if "--show-cursor" in args:
            return "-- cursor: installed-listener\n"
        return "User devops from 127.0.0.2 not allowed because listed in DenyUsers\n"

    monkeypatch.setattr(activate, "_journal", journal)
    monkeypatch.setattr(activate, "_ssh", lambda *_args, **_options: SimpleNamespace(returncode=255, stdout=""))
    activate._probe_denial(SimpleNamespace(denied_source="127.0.0.2", devops_key="key"), {}, password=False)
    assert len(reads) == 2 and all("-b" in args for args in reads)


def test_boot_checks_ssh_inputs_before_starting_the_stock_activated_socket(activate, monkeypatch):
    calls = []
    candidate = b"known SSH configuration"
    monkeypatch.setattr(activate, "verified_ssh_service", lambda: ("start", {22}, None))
    monkeypatch.setattr(activate, "prepare_ssh_runtime", lambda: calls.append("runtime directory"))
    monkeypatch.setattr(activate, "_write_ssh", lambda *_args: calls.append("start"))

    def drifted_inputs(*_args):
        raise PolicyError("OpenSSH Include changed")

    monkeypatch.setattr(activate, "_ssh_inputs", drifted_inputs)
    for check in ("inspect_pam", "verify_prepared_pam", "inspect_local_entries", "verify_local_entries",
                  "verify_scheduler_access", "verify_user_manager", "controlled_account"):
        monkeypatch.setattr(activate, check, lambda *_args: None)
    monkeypatch.setattr(activate.preflight, "inspect_account", lambda: None)

    with pytest.raises(PolicyError, match="OpenSSH Include"):
        activate.verify_host({}, candidate, reload_ssh=True)
    assert calls == ["runtime directory"]

    calls.clear()
    monkeypatch.setattr(activate, "_ssh_inputs", lambda *_args: calls.append("parse"))

    def drifted_pam(*_args):
        raise PolicyError("PAM changed")

    monkeypatch.setattr(activate, "verify_prepared_pam", drifted_pam)
    with pytest.raises(PolicyError, match="PAM changed"):
        activate.verify_host({}, candidate, reload_ssh=True)
    assert calls == ["runtime directory", "parse"]

    calls.clear()
    monkeypatch.setattr(activate, "verify_prepared_pam", lambda *_args: None)
    activate.verify_host({}, candidate, reload_ssh=True)
    assert calls == ["runtime directory", "parse", "parse", "start"]
