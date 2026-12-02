"""Exercise the session entry point with the arguments supplied by OpenSSH."""

import os
import sys
from types import SimpleNamespace

import pytest

from dss_client.shell import sessions
from dss_shared.policy import PolicyError


FORCED_COMMAND = "/opt/dss/bin/dss-shell --ssh-session"
MIXED_POLICY = (b"[devops]\nallowed : ['/usr/bin/df -h', '/opt/dss/bin/dssctl']\n"
                b"overssh : ['/usr/bin/df -h', '/opt/dss/bin/dssctl']\n")


@pytest.fixture
def session_entry(monkeypatch):
    uid = os.getuid()
    account = SimpleNamespace(pw_uid=uid, pw_name="devops", pw_dir="/home/devops")
    monkeypatch.setattr(sys, "argv", ["dss-shell", "-c", FORCED_COMMAND])
    monkeypatch.setenv("SSH_CONNECTION", "127.0.0.1 12345 127.0.0.1 22")
    monkeypatch.delenv("SSH_ORIGINAL_COMMAND", raising=False)
    monkeypatch.setattr(sessions, "require_session_profile", lambda: None)
    monkeypatch.setattr(sessions, "controlled_account", lambda: account)
    monkeypatch.setattr(sessions, "verify_shell_configuration", lambda *_args, **_kwargs: b"[devops]\nallowed : []\n")
    monkeypatch.setattr(sessions, "restrict_session_network", lambda: None)
    admissions = []
    gate = SimpleNamespace(admit_shell=lambda *, allow_probe: admissions.append(allow_probe))
    monkeypatch.setattr(sessions, "PublicationGate", lambda: gate)
    executions = []
    monkeypatch.setattr(os, "execve", lambda program, argv, env: executions.append((program, argv, env)))
    return gate, admissions, executions


@pytest.mark.parametrize("original", [None, "/opt/dss/bin/dssctl status", "fixed-query 'two words'", FORCED_COMMAND])
def test_forced_ssh_preserves_original_request_for_lshell(monkeypatch, session_entry, original):
    _, admissions, executions = session_entry
    if original is not None:
        monkeypatch.setenv("SSH_ORIGINAL_COMMAND", original)
    sessions.main()
    [(program, arguments, environment)] = executions
    expected = [] if original is None else ["-c", original]
    assert program == sessions.SHELL_PROGRAM
    assert arguments == [str(program), *expected, "--config", str(sessions.SHELL_CONFIG)]
    assert "SSH_ORIGINAL_COMMAND" not in environment
    assert environment["TMPDIR"] == "/run/dss/sessions/devops"
    assert admissions == [original == "/opt/dss/bin/dssctl status"] * 2


def test_forced_ssh_rejects_invocation_outside_ssh(monkeypatch, session_entry):
    _, _, executions = session_entry
    monkeypatch.delenv("SSH_CONNECTION")
    assert sessions.main() == 1
    assert executions == []


def test_login_shell_preserves_direct_requests(monkeypatch, session_entry):
    _, _, executions = session_entry
    monkeypatch.setattr(sys, "argv", ["dss-shell", "-c", "fixed-query"])
    monkeypatch.setenv("SSH_ORIGINAL_COMMAND", "unused-request")
    sessions.main()
    [(_, arguments, _)] = executions
    assert arguments[1:3] == ["-c", "fixed-query"]


@pytest.mark.parametrize("original", [None, "/opt/dss/bin/dssctl system uptime"])
def test_mixed_policy_preserves_ordinary_ssh_sessions(monkeypatch, session_entry, original):
    _, _, executions = session_entry
    monkeypatch.setattr(sessions, "verify_shell_configuration", lambda *_args, **_kwargs: MIXED_POLICY)
    if original is not None:
        monkeypatch.setenv("SSH_ORIGINAL_COMMAND", original)
    configs = []
    monkeypatch.setattr(sessions, "verify_session_configuration", lambda config, data: configs.append((config, data)))
    sessions.main()
    [(_, arguments, _)] = executions
    assert arguments[1:] == [*([] if original is None else ["-c", original]), "--config",
                             "/etc/dss/lshell-session.conf"]
    assert configs == [(sessions.SHELL_CONFIG, MIXED_POLICY)]


@pytest.mark.parametrize("tty", [False, True])
def test_mixed_policy_never_falls_back_for_a_native_request(monkeypatch, session_entry, tty):
    _, _, executions = session_entry
    monkeypatch.setenv("SSH_ORIGINAL_COMMAND", "/usr/bin/df -h")
    monkeypatch.setenv("SSH_CLIENT", "127.0.0.1 12345 22")
    monkeypatch.setattr(os, "isatty", lambda _fd: tty)
    monkeypatch.setattr(sessions, "verify_shell_configuration", lambda *_args, **_kwargs: MIXED_POLICY)
    native = []
    monkeypatch.setattr(sessions, "enter_native_request", lambda command, _env: native.append(command))
    assert sessions.main() == (1 if tty else None)
    assert native == ([] if tty else ["/usr/bin/df -h"])
    assert executions == []


def test_forced_ssh_stops_when_admission_fails(monkeypatch, session_entry):
    gate, _, executions = session_entry

    def deny(**_kwargs):
        raise PolicyError("session unavailable")

    monkeypatch.setattr(gate, "admit_shell", deny)
    assert sessions.main() == 1
    assert executions == []
