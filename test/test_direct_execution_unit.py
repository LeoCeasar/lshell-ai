"""Exercise argument-vector execution through the canonical lshell engine."""

import logging
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest

from lshell import utils
from lshell.config.diagnostics import policy_command_decision
from lshell.engine import authorizer, executor
from lshell.shellcmd import ShellCmd


def _policy(*allowed):
    return {"direct_exec": 1, "allowed": allowed, "overssh": allowed, "path": ["/|", ""],
            "forbidden": [], "strict": 0, "aliases": {}, "logpath": logging.getLogger(__name__)}


def test_direct_execution_preserves_the_validated_arguments(monkeypatch):
    policy = _policy("/usr/bin/printf")
    context = SimpleNamespace(conf=policy, log=logging.getLogger(__name__))
    captured = []
    monkeypatch.setattr(utils, "exec_cmd", lambda *args, **kwargs: captured.append(kwargs.get("argv")) or 0)
    monkeypatch.setenv("DSS_ARG", "expanded")
    assert executor.execute_for_shell(
        r"""/usr/bin/printf 'two  spaces' "c'd" word\ with '$DSS_ARG' "$DSS_ARG" """,
        context,
    ) == 0
    assert captured == [("/usr/bin/printf", "two  spaces", "c'd", "word with", "$DSS_ARG", "$DSS_ARG")]


@pytest.mark.parametrize("command", [
    "/usr/bin/printf 1 && /usr/bin/printf 2",
    "/usr/bin/printf 1 &",
    "DSS_ARG=unsafe /usr/bin/printf 1",
    "DSS_ARG=unsafe",
    "export DSS_ARG=unsafe",
    "printf 1",
    "/usr/bin/printf $(/usr/bin/printf 2)",
])
def test_direct_execution_rejects_nonliteral_commands_in_runtime_and_diagnostics(command):
    policy = _policy("/usr/bin/printf", "printf", "export")
    assert not authorizer.authorize_line(command, policy, mode="policy", ssh=True).allowed
    assert not authorizer.authorize_line(command, policy, mode="runtime").allowed


def test_direct_execution_matches_exact_rules_by_argument_boundary():
    policy = _policy("/usr/bin/printf first second", "/usr/bin/printf 'single argument'")
    assert authorizer.authorize_line("/usr/bin/printf first second", policy, mode="policy").allowed
    assert authorizer.authorize_line('/usr/bin/printf "single argument"', policy, mode="policy").allowed
    assert not authorizer.authorize_line('/usr/bin/printf "first second"', policy, mode="policy").allowed


def test_child_execution_keeps_the_default_shell_abi(monkeypatch):
    launched = []

    def launch(argv, **_kwargs):
        launched.append(list(argv))
        return SimpleNamespace(communicate=lambda: (None, None), returncode=0)

    monkeypatch.setattr(utils.subprocess, "Popen", launch)
    monkeypatch.setattr(utils, "_resolve_trusted_shell", lambda: "/bin/sh")
    assert utils.exec_cmd("echo one two") == 0
    assert utils.exec_cmd("/usr/bin/printf 'one two'", argv=("/usr/bin/printf", "one two")) == 0
    assert launched == [["/bin/sh", "-c", "echo one two"], ["/usr/bin/printf", "one two"]]


def test_diagnostics_keep_the_quoted_argument_from_the_real_entry():
    policy = _policy("/usr/bin/printf 'two  spaces'")
    assert policy_command_decision('/usr/bin/printf "two  spaces"', policy)["allowed"]
    assert not policy_command_decision('/usr/bin/printf "two spaces"', policy)["allowed"]


def test_direct_remote_command_uses_overssh_and_keeps_argv(monkeypatch):
    policy = _policy("/usr/bin/printf", "/usr/bin/id")
    policy["overssh"] = ["/usr/bin/printf 'two  spaces'"]
    policy["ssh"] = '/usr/bin/printf "two  spaces"'
    context = SimpleNamespace(conf=policy, log=logging.getLogger(__name__))
    captured = []
    monkeypatch.setenv("SSH_CONNECTION", "127.0.0.1 42100 127.0.0.1 22")
    monkeypatch.setattr(utils, "exec_cmd", lambda *args, **kwargs: captured.append(kwargs.get("argv")) or 0)
    with pytest.raises(SystemExit, match="^0$"):
        ShellCmd.run_overssh(context)
    assert captured == [("/usr/bin/printf", "two  spaces")]
    policy["ssh"] = "/usr/bin/id"
    with pytest.raises(SystemExit, match="^1$"):
        ShellCmd.run_overssh(context)
    assert captured == [("/usr/bin/printf", "two  spaces")]


def test_installed_session_directory_avoids_a_request_for_global_tmp():
    script = """
import tempfile
def forbidden():
    raise AssertionError("global temporary directory lookup")
tempfile.gettempdir = forbidden
from lshell.containment import SessionAccountant
assert SessionAccountant({}).state_root == "/run/dss/sessions"
"""
    subprocess.run([sys.executable, "-c", script], check=True, cwd=Path(__file__).resolve().parents[1],
                   env={**os.environ, "LSHELL_SESSION_DIR": "/run/dss/sessions"})


def test_existing_log_handler_appends_without_creating_or_following_a_link(tmp_path):
    from lshell.config.runtime import _AppendExistingFileHandler

    destination = tmp_path / "log"
    with pytest.raises(FileNotFoundError):
        _AppendExistingFileHandler(destination)
    destination.write_text("existing entry\n")
    handler = _AppendExistingFileHandler(destination)
    try:
        handler.stream.write("new entry\n")
    finally:
        handler.close()
    assert destination.read_text() == "existing entry\nnew entry\n"
    alias = tmp_path / "link"
    alias.symlink_to(destination)
    with pytest.raises(OSError):
        _AppendExistingFileHandler(alias)
