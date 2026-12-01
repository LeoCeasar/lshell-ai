"""Test native execution auditing and the installed Client's policy boundary."""

from datetime import datetime, timezone
import hashlib
import json
from multiprocessing import get_context
import os
from pathlib import Path
import pwd
import shutil
import subprocess
from zipfile import ZipFile

import pytest

from test_client_install import _RUN
from test_client_release_preview import run_release_guest
from test_ssh import AUTH_LOG, audit_records_since, ssh


_LOG_ROOT = Path("/var/log/dss")
_STOCK_WHEEL_SHA256 = "61ddccb9a9a92a2e31b833072515ae8d5fafbe2321269fd9e1a6e0a46f703eb3"
_SCENARIOS = [
    (("/usr/bin/df", "-h"), 0, "Filesystem"),
    (("/usr/bin/df", "-h", "/dss-f15-missing"), 1, "/dss-f15-missing"),
]


def _compiled(argv):
    from dss_client.policy.compiler import compile_policy
    from dss_client.policy.merge import build_effective_policy
    from dss_client.policy.registry import Registry
    from dss_shared.policy import Boundary, PolicyTable

    operation = "system.disk_usage"
    registry = Registry.from_data({"version": 2, "available": {operation: {
        "routes": [{"backend": "native", "argv": argv}],
    }}})
    boundary = Boundary.from_data({"version": 2, "allowed_capabilities": [operation]})
    draft = PolicyTable.from_data({"version": 2, "default_action": "deny",
                                  "permissions": {operation: {"decision": "allow"}}})
    return compile_policy(build_effective_policy(registry, boundary, draft, native_enabled=True), generation=10)


def _execution_partitions(days):
    return {path: path.read_bytes() for day in days for path in _LOG_ROOT.rglob(f"{day}.jsonl")}


@pytest.mark.skipif(
    os.environ.get("DSS_P0_FIXTURE") != "1" or os.environ.get("DSS_F15_STOCK") != "1"
    or not Path("/.dockerenv").is_file(),
    reason="explicit F15 acceptance run inside the OpenSSH container with the verified upstream wheel",
)
@pytest.mark.parametrize(("argv", "exit_code", "marker"), _SCENARIOS, ids=["stdout-success", "stderr-nonzero"])
def test_f15_requires_a_daily_native_execution_record(argv, exit_code, marker):
    from dss_client.audit.redaction import Redactor

    assert not Path("/dss-f15-missing").exists()
    assert not Path("/run/dss/broker.sock").exists()
    for path in Path("/proc").glob("[0-9]*/comm"):
        try:
            process = path.read_text().strip()
        except FileNotFoundError:
            continue
        assert process not in {"dss-broker", "dss-server", "uvicorn", "dss-guard"}

    fragment = _compiled(argv).lshell
    config = Path("/etc/lshell.conf")
    original = config.read_text()
    command = " ".join(argv)
    days = {datetime.now(timezone.utc).date()}
    before = _execution_partitions(days)
    offset = AUTH_LOG.stat().st_size
    try:
        config.write_text(original.split("[devops]", 1)[0] + fragment)
        response = ssh("devops", command)
    finally:
        config.write_text(original)
    assert response.returncode == exit_code, response
    assert marker in (response.stdout if exit_code == 0 else response.stderr), response
    authorizations = [event for event in audit_records_since(offset)
                      if event.get("process.command_line") == command
                      and event.get("event.action") == "command_authorization"]
    assert authorizations, f"no authorization event for {command!r}"

    days.add(datetime.now(timezone.utc).date())
    executions = []
    for path, data in _execution_partitions(days).items():
        prior = before.get(path, b"")
        assert data.startswith(prior), path
        executions.extend(json.loads(line) for line in data[len(prior):].splitlines())
    stdout, stderr, truncated = Redactor().streams(response.stdout, response.stderr)
    assert any(event.get("backend") == "native" and event.get("argv") == list(argv)
               and event.get("exit_code") == exit_code and event.get("stdout") == stdout
               and event.get("stderr") == stderr and event.get("truncated") is truncated for event in executions), (
        f"F15 missing daily execution record for {command!r}; SSH exit={response.returncode}, "
        f"stdout_bytes={len(response.stdout.encode())}, stderr_bytes={len(response.stderr.encode())}, "
        f"authorization_outcomes={[event.get('event.outcome') for event in authorizations]}, "
        f"daily_records={len(executions)}"
    )


def _record_session(listener, *, uid, log_dir):
    from dss_client.audit.execution_log import ExecutionLog
    from dss_client.audit.native import authorize_native
    from dss_client.audit.native_writer import serve_execution
    from dss_client.broker.transport import kernel_credentials
    from dss_client.native_guard.runner import Capture
    from dss_client.policy.gate import PublicationGate
    from dss_shared.policy import PolicyError

    def authenticate(stream):
        pid, peer, _ = kernel_credentials(stream)
        if peer != uid:
            raise PolicyError("unexpected Docker SSH audit peer")
        return pid, peer

    account = pwd.getpwuid(uid)
    gate = PublicationGate()

    def execute(event, _stream):
        gate.admit_shell()
        response = subprocess.run(["/usr/local/bin/lshell", "-c", " ".join(event.argv), "--config",
                                   "/etc/dss-f15-lshell.conf"], user=uid, group=account.pw_gid, extra_groups=[],
                                  cwd=account.pw_dir, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                                  env={"HOME": account.pw_dir, "USER": account.pw_name, "PATH": "/usr/bin:/bin",
                                       "LC_ALL": "C.UTF-8", "SSH_CLIENT": "",
                                       "LSHELL_SESSION_DIR": "/run/dss/sessions"}, timeout=8, check=False)
        return Capture(response.returncode, response.stdout, response.stderr, False, False), None

    listener.settimeout(20)
    stream, _ = listener.accept()
    with stream, gate.operation():
        recorded = serve_execution(stream, authenticate=authenticate, authorize=authorize_native,
                                   append=ExecutionLog(log_dir).append, execute=execute)
    raise SystemExit(0 if recorded else 1)


@pytest.fixture
def native_login():
    from dss_client.audit.native import NATIVE_AUDIT_SOCKET, NATIVE_EXECUTION_LOG
    from dss_client.policy.gate import PublicationGate
    from dss_client.policy.publisher import CandidateStore
    from dss_client.shell.sessions import shell_configuration

    state = Path("/var/lib/dss")
    state.mkdir(mode=0o755)
    runtime = Path("/run/dss")
    runtime.mkdir(mode=0o755, exist_ok=True)
    log_dir = NATIVE_EXECUTION_LOG
    log_dir.mkdir(mode=0o700, parents=True)
    account = pwd.getpwnam("devops")
    accounting = runtime / "sessions/devops"
    accounting.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chown(accounting, account.pw_uid, account.pw_gid)
    launcher = Path("/usr/local/bin/dss-f15-shell")
    config = Path("/etc/dss-f15-lshell.conf")
    launcher.write_text(f'''#!/usr/bin/python3 -IB
import sys
from pathlib import Path
sys.path[:0] = ["/src/client/src", "/src/shared/src"]
from dss_client.shell import native_request, sessions
sessions.SHELL_ENTRY = Path({str(launcher)!r})
sessions.SHELL_PROGRAM = Path("/usr/local/bin/lshell")
sessions.SHELL_CONFIG = Path({str(config)!r})
sessions._SHELL_BASE = (sessions._SHELL_BASE.replace(b"/var/log/dss/shell/", b"/var/log/lshell/")
                         .replace(b"direct_exec : 1\\n", b""))
# Only this disposable Docker launcher lacks the enforcing DSS label.
sessions.require_session_profile = lambda: None
def recorded(command, _env):
    native_request.require_session_profile = lambda _: None
    sys.argv = [sys.argv[0], command]
    return native_request.main()
sessions.enter_native_request = recorded
raise SystemExit(sessions.main())
''')
    launcher.chmod(0o755)
    change_shell = ["/usr/sbin/usermod", "-s"]
    subprocess.run([*change_shell, str(launcher), "devops"], check=True)
    try:
        active = state / "active"
        active.mkdir(mode=0o755)
        PublicationGate().initialize()

        def install(argv):
            artifacts, manifest = CandidateStore._manifest(_compiled(argv))
            for name, payload in artifacts.items():
                (active / name).write_bytes(payload)
            (active / "manifest.json").write_bytes(manifest)
            (state / "approved-manifest.sha256").write_text(hashlib.sha256(manifest).hexdigest() + "\n")
            config.write_bytes(shell_configuration(artifacts["lshell.conf"])
                               .replace(b"/var/log/dss/shell/", b"/var/log/lshell/")
                               .replace(b"direct_exec : 1\n", b""))

        yield install, NATIVE_AUDIT_SOCKET, log_dir, account
    finally:
        subprocess.run([*change_shell, account.pw_shell, "devops"], check=True)
        launcher.unlink()
        config.unlink(missing_ok=True)
        shutil.rmtree(state)
        shutil.rmtree(log_dir)


@pytest.mark.skipif(
    os.environ.get("DSS_P0_FIXTURE") != "1" or os.environ.get("DSS_F15_CAPTURED") != "1"
    or not Path("/.dockerenv").is_file(),
    reason="explicit F15 recording run inside the OpenSSH container with the verified upstream wheel",
)
@pytest.mark.parametrize(("argv", "exit_code", "marker"), [
    _SCENARIOS[0],
    (("/usr/bin/df", "-h", "/usr/bin/dss-f15-missing"), 1, "/usr/bin/dss-f15-missing"),
], ids=["stdout-success", "stderr-nonzero"])
def test_f15_dss_login_records_daily_execution_from_stock_lshell(native_login, argv, exit_code, marker):
    from dss_client.audit.redaction import Redactor
    from dss_client.broker.socket_server import bound_listener
    import lshell

    installed = Path(lshell.__file__).parent.parent
    assert installed.is_relative_to("/usr/local/lib")
    wheel = Path("/fixture-wheel/limited_shell-0.12.0rc1-py3-none-any.whl")
    assert hashlib.sha256(wheel.read_bytes()).hexdigest() == _STOCK_WHEEL_SHA256
    with ZipFile(wheel) as archive:
        for path in archive.namelist():
            if path.startswith("lshell/") and not path.endswith("/"):
                assert (installed / path).read_bytes() == archive.read(path)
    install, endpoint, log_dir, account = native_login
    install(argv)
    command = " ".join(argv)
    assert not Path("/run/dss/broker.sock").exists() and not Path("/run/dss/guard.sock").exists()
    assert not Path("/usr/bin/dss-f15-missing").exists()
    offset = AUTH_LOG.stat().st_size
    unavailable = ssh("devops", command)
    assert unavailable.returncode == 1 and "DSS policy unavailable" in unavailable.stderr, unavailable
    assert not list(log_dir.glob("*.jsonl")) and not audit_records_since(offset)
    with bound_listener(endpoint, group=account.pw_gid) as listener:
        writer = get_context("fork").Process(target=_record_session, args=(listener,),
                                             kwargs={"uid": account.pw_uid, "log_dir": log_dir}, daemon=True)
        writer.start()
        try:
            for blocked in (ssh("devops", command + "; " + command), ssh("devops", command, stdin="")):
                assert blocked.returncode == 1 and "DSS policy unavailable" in blocked.stderr + blocked.stdout, blocked
            assert writer.is_alive() and not list(log_dir.glob("*.jsonl")) and not audit_records_since(offset)
            response = ssh("devops", command)
            writer.join(3)
            assert writer.exitcode == 0, response
        finally:
            if writer.is_alive():
                writer.terminate()
                writer.join(3)
    assert response.returncode == exit_code, response
    assert marker in (response.stderr if exit_code else response.stdout), response
    messages = audit_records_since(offset)
    assert any(event.get("process.command_line") == command and event.get("event.action") == "command_authorization"
               for event in messages)
    assert any(event.get("message") == f'Over SSH: "{command}"' for event in messages)

    partitions = sorted(log_dir.glob("*.jsonl"))
    assert all(path.stat().st_uid == 0 and path.stat().st_mode & 0o777 == 0o600 for path in partitions)
    records = []
    for partition in partitions:
        for line in partition.read_bytes().splitlines():
            event = json.loads(line)
            assert partition.stem == event["time"][:10]
            records.append(event)
    start, result = records
    assert start["phase"] == "start" and start["request_id"] == result["request_id"]
    assert (result["phase"], result["argv"], result["generation"], result["exit_code"]) == (
        "result", list(argv), 10, exit_code)
    assert result["uid"] == account.pw_uid and result["operation"] == "system.disk_usage"
    assert result["source"]["pid"] > 0 and result["source"]["pid"] != writer.pid
    assert result["backend"] == "native" and result["error_code"] is None
    assert (result["stdout"], result["stderr"], result["truncated"]) == Redactor().streams(
        response.stdout, response.stderr)
    read = subprocess.run(["runuser", "-u", "devops", "--", "cat", str(partitions[0])],
                          capture_output=True, check=False)
    assert read.returncode == 1 and read.stdout == b"" and b"Permission denied" in read.stderr


_INSTALLED = _RUN.split("session = old = None", 1)[0] + r'''
run("systemctl", "start", "ssh.socket")
run(entry, *(value if value != "/wheelhouse" else "/source-release" for value in args))
assert run("systemctl", "is-active", "dss-broker.service").stdout.strip() == "active"
run("systemctl", "stop", "dss-broker.service")
assert run("systemctl", "is-active", "dss-broker.service", check=False).stdout.strip() == "inactive"
assert not Path("/run/dss/broker.sock").exists()
admin = "/opt/dss/bin/dss-admin"
operation = "system.disk_usage"
baseline = json.loads(run(admin, "policy", "show", operation).stdout)
assert baseline["mode"] == "standalone" and baseline["implementation"] == "planned"
assert baseline["draft"]["route"] is None
assert baseline["active"] is None or baseline["active"]["route"] is None
pin = Path("/var/lib/dss/approved-manifest.sha256")
shell_config = Path("/etc/dss/lshell-devops.conf")
draft = Path("/etc/dss/policy.yaml")
baseline_files = {path: path.read_bytes() for path in (pin, shell_config, draft)}
registry = Path("/opt/dss/share/dss/capabilities.yaml")
registry.write_text(json.dumps({"version": 2, "available": {operation: {
    "routes": [{"backend": "native", "argv": ["/usr/bin/df", "-h"]}],
}}}))
Path("/etc/dss/security.yaml").write_text(json.dumps({"version": 2, "allowed_capabilities": [operation]}))
attempt = run(admin, "policy", "set", operation, "--decision", "allow", check=False)
assert attempt.returncode == 1 and "no supported backend for effective policy" in attempt.stderr, attempt.stderr
assert {path: path.read_bytes() for path in baseline_files} == baseline_files
assert_held_by_listener()
compare_controls()
print("DSS_F15_UNVERIFIED_ROUTE_REJECTED")
'''


@pytest.mark.skipif(not os.environ.get("DSS_T10_RELEASE_PREVIEW_IMAGE"),
                    reason="set DSS_T10_RELEASE_PREVIEW_IMAGE to the installed Client fixture")
def test_installed_client_rejects_unverified_native_route_with_broker_stopped():
    run_release_guest(_INSTALLED, "DSS_F15_UNVERIFIED_ROUTE_REJECTED")
