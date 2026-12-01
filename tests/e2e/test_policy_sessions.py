"""Verify policy publication with actual Linux users and SSH connections."""

import json
import os
from pathlib import Path
import pwd
import select
import shutil
import subprocess
from time import monotonic, sleep

import pytest

from test_ssh import HOST, PORT, ssh, ssh_options


pytestmark = pytest.mark.skipif(
    os.environ.get("DSS_P0_FIXTURE") != "1" or os.geteuid() != 0 or not Path("/.dockerenv").is_file(),
    reason="requires the disposable Linux DSS fixture",
)


@pytest.fixture
def installed():
    from dss_client.policy.activation import PolicyActivation
    from dss_client.shell.sessions import SHELL_CONFIG, SHELL_ENTRY, SHELL_PROGRAM

    state = Path("/var/lib/dss")
    config = SHELL_CONFIG
    account = pwd.getpwnam("devops")
    state.mkdir(mode=0o755)
    Path("/run/dss").mkdir(mode=0o755, exist_ok=True)
    accounting = Path("/run/dss/sessions/devops")
    accounting.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chown(accounting, account.pw_uid, account.pw_gid)
    shell_log = Path("/var/log/dss/shell/devops.log")
    shell_log.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    shell_log.touch(mode=0o640, exist_ok=True)
    os.chown(shell_log, account.pw_uid, 0)
    config.parent.mkdir(mode=0o755)
    SHELL_ENTRY.parent.mkdir(parents=True, exist_ok=True)
    SHELL_ENTRY.write_text(
        "#!/usr/bin/python3\nimport sys\nsys.path[:0]=['/src/client/src','/src/shared/src']\n"
        "from dss_client.shell import sessions\nsessions.require_session_profile = lambda: None\n"
        "# Synthetic native commands exercise publication and interactive session revocation.\n"
        "sessions.native_commands = lambda _: set()\n"
        "raise SystemExit(sessions.main())\n",
        encoding="utf-8",
    )
    SHELL_ENTRY.chmod(0o755)
    shutil.copyfile(shutil.which("lshell"), SHELL_PROGRAM)
    SHELL_PROGRAM.chmod(0o755)
    subprocess.run(["/usr/sbin/usermod", "-s", str(SHELL_ENTRY), "devops"], check=True)
    try:
        activation = PolicyActivation()
        activation.initialize()
        yield activation
    finally:
        subprocess.run(["/usr/sbin/usermod", "-s", account.pw_shell, "devops"], check=True)
        SHELL_ENTRY.unlink()
        SHELL_PROGRAM.unlink()
        shutil.rmtree(config.parent)
        shutil.rmtree(state)


def _compiled(generation, *, allow):
    from dss_client.policy.compiler import compile_policy
    from dss_client.policy.merge import build_effective_policy
    from dss_client.policy.registry import Registry
    from dss_shared.policy import Boundary, PolicyTable

    registry = Registry.from_data({"version": 2, "available": {
        "system.disk_usage": {"routes": [{"backend": "native", "argv": ["/usr/bin/df", "-h"]}]},
        "fixture.wait": {"routes": [{"backend": "native", "argv": ["/usr/bin/sleep", "20"]}]},
    }})
    boundary = Boundary.from_data({"version": 2, "allowed_capabilities": ["system.disk_usage", "fixture.wait"]})
    rule = PolicyTable.from_data({"version": 2, "default_action": "deny", "permissions": {
        "system.disk_usage": {"decision": "allow" if allow else "deny"},
        "fixture.wait": {"decision": "allow" if allow else "deny"},
    }})
    effective = build_effective_policy(registry, boundary, rule, native_enabled=True)
    return compile_policy(effective, generation=generation)


def _run_ssh_shell():
    return subprocess.Popen(
        ["ssh", *ssh_options("devops", HOST), "-p", str(PORT), "-tt", f"devops@{HOST}"],
        text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )


def _wait_for_query(shell):
    shell.stdin.write("/usr/bin/df -h\n")
    shell.stdin.flush()
    deadline = monotonic() + 4
    output = bytearray()
    while b"Filesystem" not in output and select.select([shell.stdout], [], [], max(0, deadline - monotonic()))[0]:
        block = os.read(shell.stdout.fileno(), 4096)
        if not block or monotonic() >= deadline:
            break
        output.extend(block)
    assert b"Filesystem" in output and shell.poll() is None, output


def test_live_policy_change_ends_old_session_and_processes(installed):
    from dss_client.shell.sessions import controlled_processes

    installed.publish(_compiled(1, allow=True))
    old = _run_ssh_shell()
    unrelated = subprocess.Popen(["/usr/bin/sleep", "20"], user=pwd.getpwnam("aiops").pw_uid)
    try:
        _wait_for_query(old)
        old.stdin.write("/usr/bin/sleep 20\n")
        old.stdin.flush()
        uid = pwd.getpwnam("devops").pw_uid
        deadline = monotonic() + 4
        children = []
        while not children and monotonic() < deadline:
            for pid in controlled_processes(uid):
                try:
                    if Path(f"/proc/{pid}/cmdline").read_bytes().startswith(b"/usr/bin/sleep\x0020\x00"):
                        children.append(pid)
                except FileNotFoundError:
                    pass
            sleep(0.02)
        assert children and old.poll() is None
        assert ssh("aiops", "id -un").stdout.strip() == "aiops"

        installed.publish(_compiled(2, allow=False))
        old.communicate(timeout=5)
        assert not set(children) & set(controlled_processes(uid))
        assert unrelated.poll() is None
        denied = ssh("devops", "/usr/bin/df -h")
        assert denied.returncode != 0 and not "Filesystem" in denied.stdout
        assert installed.active_snapshot().generation == 2
        assert ssh("aiops", "id -un").stdout.strip() == "aiops"
    finally:
        for process in (unrelated, old):
            if process.poll() is None:
                process.kill()
            process.wait(timeout=4)


def test_emergency_pause_revokes_the_session_quota_across_connections(installed):
    installed.publish(_compiled(1, allow=True))
    sessions = []
    try:
        for _ in range(3):
            session = _run_ssh_shell()
            sessions.append(session)
            _wait_for_query(session)
        extra = ssh("devops", "/usr/bin/df -h")
        assert extra.returncode != 0 and "max_sessions_per_user=3" in extra.stderr, extra
        installed.emergency_pause()
        for session in sessions:
            session.communicate(timeout=5)
        denied = ssh("devops", "/usr/bin/df -h")
        assert denied.returncode != 0 and "DSS policy unavailable" in denied.stderr
        assert ssh("p0admin", "id -un").stdout.strip() == "p0admin"
    finally:
        for session in sessions:
            if session.poll() is None:
                session.kill()
            session.wait(timeout=4)


def test_failed_publication_remains_paused_and_can_recover(installed, monkeypatch):
    from dss_client.policy.gate import PublicationPaused

    installed.publish(_compiled(1, allow=True))
    original = installed.verify

    def fail_verification():
        raise OSError("fixture verification failure")

    monkeypatch.setattr(installed, "verify", fail_verification)
    with pytest.raises(OSError, match="fixture verification failure"):
        installed.publish(_compiled(2, allow=False))
    with pytest.raises(PublicationPaused):
        with installed.gate.operation():
            pytest.fail("failed publication reopened operations")
    denied = ssh("devops", "/usr/bin/df -h")
    assert denied.returncode != 0 and "DSS policy unavailable" in denied.stderr
    assert ssh("p0admin", "id -un").stdout.strip() == "p0admin"

    monkeypatch.setattr(installed, "verify", original)
    installed.publish(_compiled(3, allow=True))
    assert installed.active_snapshot().generation == 3
    assert ssh("devops", "/usr/bin/df -h").returncode == 0


def test_interrupted_publication_blocks_fresh_service_processes(installed):
    from dss_client.broker.transport import request_once
    from dss_client.handlers.health_service import HEALTH_SOCKET
    from dss_client.native_guard.service import GUARD_SOCKET
    from dss_shared.protocol import Request
    from test_os_boundary import _as
    from test_read_services import _broker, _worker

    installed.publish(_compiled(1, allow=True))
    interrupted = subprocess.run(["/usr/bin/python3", "-c", """
import os
import sys
sys.path.insert(0, '/src/tests/e2e')
from dss_client.policy import activation
from test_policy_sessions import _compiled
original = activation.replace_protected_file
def interrupt(path, data):
    original(path, data)
    if path.name == 'effective.json':
        os._exit(42)
activation.replace_protected_file = interrupt
activation.PolicyActivation().publish(_compiled(2, allow=False))
"""], capture_output=True, text=True, timeout=10, check=False)
    assert interrupted.returncode == 42, interrupted.stderr
    assert installed.gate.marker.is_file()
    probe = """
import sys
from dss_client.broker.transport import request_once
from dss_shared.protocol import Request
print(request_once(sys.argv[1], Request('client.status', {})).code)
"""
    audience = pwd.getpwnam("devops").pw_gid
    with (_worker(GUARD_SOCKET, "dss_client.native_guard.service", "dss-guard", audience=audience),
          _worker(HEALTH_SOCKET, "dss_client.handlers.health_service", "dss-http", audience=0), _broker()):
        for path in ("/run/dss/broker.sock", GUARD_SOCKET):
            assert _as("devops", probe, str(path)).stdout.strip() == "POLICY_PAUSED"
        assert request_once(HEALTH_SOCKET, Request("api.health", {})).code == "POLICY_PAUSED"
        blocked = ssh("devops", "/usr/bin/df -h")
        assert blocked.returncode != 0 and "DSS policy unavailable" in blocked.stderr
        installed.publish(_compiled(3, allow=False))
        assert installed.verify().generation == 3
        assert _as("devops", probe, "/run/dss/broker.sock").stdout.strip() == "OK"
        assert ssh("p0admin", "id -un").stdout.strip() == "p0admin"


def test_shell_refuses_drift_of_installed_configuration(installed):
    installed.publish(_compiled(1, allow=True))
    installed.shell_config.write_bytes(installed.shell_config.read_bytes() + b"\n# manual change\n")
    denied = ssh("devops", "/usr/bin/df -h")
    assert denied.returncode != 0 and "DSS policy unavailable" in denied.stderr


def test_publish_preserves_unrelated_lshell_account_and_restricts_drain_lock(installed):
    from test_os_boundary import _as

    conf = Path("/etc/lshell.conf")
    original = conf.read_text()
    original_shell = pwd.getpwnam("aiops").pw_shell
    conf.write_text(original.replace("[global]\n", "[global]\ninclude_dir : /etc/lshell.d/\n", 1)
                    + "\n[aiops]\nallowed : ['/usr/bin/df -h']\noverssh : ['/usr/bin/df -h']\n")
    subprocess.run(["/usr/sbin/usermod", "-s", shutil.which("lshell"), "aiops"], check=True)
    try:
        before = ssh("aiops", "/usr/bin/df -h")
        assert before.returncode == 0 and "Filesystem" in before.stdout, before
        installed.publish(_compiled(1, allow=False))
        after = ssh("aiops", "/usr/bin/df -h")
        assert after.returncode == 0 and "Filesystem" in after.stdout, after
        for user in ("devops", "aiops"):
            check = _as(user, "import os, sys; print(os.access(sys.argv[1], os.R_OK))",
                        str(installed.gate.directory / "operation.lock"))
            assert check.stdout.strip() == "False"
    finally:
        conf.write_text(original)
        subprocess.run(["/usr/sbin/usermod", "-s", original_shell, "aiops"], check=True)


def test_health_endpoint_validation_and_verified_activation(installed):
    from dss_client.policy.compiler import compile_policy
    from dss_client.policy.merge import build_effective_policy
    from dss_client.policy.registry import Registry
    from dss_shared.canonical import canonical_bytes
    from dss_shared.policy import Boundary, PolicyError, PolicyTable

    registry = Registry.from_data({"version": 2, "available": {
        "api.health": {"routes": [{"backend": "broker", "handler": "api.health"}],
                       "constraints": ["services"], "required_scope": ["services"]},
    }})
    boundary = Boundary.from_data({"version": 2, "allowed_capabilities": ["api.health"],
                                   "constraints": {"api.health": {"services": ["fixture"]}}})
    local = PolicyTable.from_data({"version": 2, "default_action": "deny", "permissions": {
        "api.health": {"decision": "restrict"},
    }})
    rules = build_effective_policy(registry, boundary, local)
    with pytest.raises(PolicyError, match="lacks an approved endpoint"):
        installed.publish(compile_policy(rules, generation=1))
    assert not installed.gate.marker.exists() and not installed.pin.exists()
    services = {"fixture": {"address": "127.0.0.1", "port": 8877, "path": "/health"}}
    endpoints = canonical_bytes({"version": 1, "policy_generation": 1, "services": services})
    compiled = compile_policy(rules, generation=1, health_config=endpoints)
    installed.publish(compiled, health_config=endpoints)
    assert installed.verify().generation == 1
    assert installed.health_config.read_bytes() == endpoints


@pytest.fixture
def admin_policy(installed):
    config, product = Path("/etc/dss"), Path("/opt/dss/share/dss")
    config.mkdir(mode=0o755, exist_ok=True)
    product.mkdir(parents=True, mode=0o755)
    cli = Path("/opt/dss/bin/dssctl")
    cli.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    cli.chmod(0o755)
    files = {
        config / "client.yaml": {"version": 2, "mode": "standalone"},
        config / "security.yaml": {"version": 2, "allowed_capabilities": ["docker.logs"],
                                   "constraints": {"docker.logs": {"containers": ["fixture"], "max_lines": 50}}},
        config / "policy.yaml": {"version": 2, "default_action": "deny", "permissions": {}},
        product / "default-policy.yaml": {"version": 2, "default_action": "deny", "permissions": {}},
        product / "capabilities.yaml": {"version": 2, "available": {"docker.logs": {
            "routes": [{"backend": "broker", "handler": "docker.logs"}],
            "constraints": ["containers", "max_lines"], "required_scope": ["containers"],
        }}},
    }
    for path, value in files.items():
        path.write_text(json.dumps(value), encoding="utf-8")
    try:
        yield installed
    finally:
        cli.unlink()
        shutil.rmtree(product)


def _admin(*args, input=None, user=None):
    return subprocess.run(
        ["/usr/bin/python3", "-m", "dss_client.admin.main", *args],
        input=input, text=True, capture_output=True, timeout=12, check=False, user=user,
    )


def _policy(*args, input=None):
    invocation = _admin("policy", *args, input=input)
    assert invocation.returncode == 0, invocation.stderr
    return json.loads(invocation.stdout)


def test_admin_preview_confirmation_history_and_rollback(admin_policy):
    assert _admin("policy", "list", user=pwd.getpwnam("devops").pw_uid).returncode != 0
    assert _policy("list")["mode"] == "standalone"
    assert _policy("show", "docker.logs")["draft"]["decision"] == "deny"
    assert _admin("policy", "set", "docker.logs", "--decision", "restrict", "--max-lines", "51").returncode != 0
    _policy("set", "docker.logs", "--decision", "restrict", "--max-lines", "50")
    first = _policy("diff")
    assert first["requires_confirmation"] and first["generation"] == 1
    assert _admin("policy", "apply").returncode != 0
    assert not admin_policy.pin.exists() and not admin_policy.gate.marker.exists()

    _policy("set", "docker.logs", "--decision", "restrict", "--max-lines", "45")
    assert _admin("policy", "apply", "--confirm", first["confirmation"]).returncode != 0
    preview = _policy("validate")
    assert _policy("apply", "--confirm", preview["confirmation"])["generation"] == 1
    assert admin_policy.active_snapshot().rules["docker.logs"].constraints.values["max_lines"] == 45
    assert _policy("explain", "--operation", "docker.logs")["active"]["decision"] == "restrict"

    draft = '{"version":2,"default_action":"deny","permissions":{"docker.logs":{"decision":"deny"}}}'
    _policy("edit", input=draft)
    assert _policy("apply")["generation"] == 2
    assert admin_policy.active_snapshot().rules["docker.logs"].decision.value == "deny"
    rollback = _policy("rollback", "--version", "1", "--preview")
    assert _policy("rollback", "--version", "1", "--confirm", rollback["confirmation"])["generation"] == 3
    history = _policy("history")["entries"]
    assert [entry["generation"] for entry in history] == [1, 2, 3]
    assert history[-1]["rollback_of"] == 1 and history[-1]["state"] == "applied"
    paused = _admin("pause")
    assert paused.returncode == 0 and admin_policy.gate.marker.exists(), paused.stderr
    assert ssh("devops", "/opt/dss/bin/dssctl").returncode != 0
    assert ssh("aiops", "id -un").stdout.strip() == "aiops"


def test_history_keeps_failed_attempts_and_excludes_a_paused_verified_version(admin_policy):
    from dss_client.shell.sessions import SHELL_PROGRAM

    original = SHELL_PROGRAM.read_bytes()
    SHELL_PROGRAM.write_bytes(b"#!/bin/sh\nexit 1\n")
    try:
        failed = _admin("policy", "apply")
        assert failed.returncode != 0 and "lshell diagnostics" in failed.stderr
    finally:
        SHELL_PROGRAM.write_bytes(original)
    assert _policy("history")["entries"][-1]["state"] == "failed"
    assert _policy("apply")["generation"] == 2

    interrupted = subprocess.run(["/usr/bin/python3", "-c", """
import os
from dss_client.admin.main import main
from dss_client.policy.gate import PublicationGate
PublicationGate.resume = lambda self: os._exit(43)
raise SystemExit(main(['policy', 'apply']))
"""], capture_output=True, text=True, timeout=10, check=False)
    assert interrupted.returncode == 43, interrupted.stderr
    history = _policy("history")
    assert history["paused"] and admin_policy.gate.marker.is_file()
    assert [(item["generation"], item["state"]) for item in history["entries"]] == [
        (1, "failed"), (2, "applied"), (3, "verified"),
    ]
    rollback = _admin("policy", "rollback", "--version", "3", "--preview")
    assert rollback.returncode != 0 and "previously applied" in rollback.stderr

    assert _admin("pause").returncode == 0
    assert _policy("history")["entries"][-1]["state"] == "verified"
    assert _admin("policy", "rollback", "--version", "3", "--preview").returncode != 0


@pytest.mark.parametrize("damage_active", [False, True])
def test_history_proves_admission_after_failed_final_record_and_emergency_pause(admin_policy, monkeypatch, damage_active):
    from dss_client.admin.policy import PolicyAdministrator

    manager = PolicyAdministrator(activation=admin_policy)
    original = manager._write_record

    def fail_final_write(path, record, state):
        if state == "applied":
            raise OSError("fixture interrupted final history write")
        return original(path, record, state)

    with monkeypatch.context() as fault:
        fault.setattr(manager, "_write_record", fail_final_write)
        first = manager.apply(None)
        assert first["generation"] == 1 and first["history_pending"]
        assert ssh("devops", "/opt/dss/bin/dssctl").returncode == 0
        # Emergency admission control must not depend on the history file being writable.
        admin_policy.emergency_pause()
        assert admin_policy.gate.marker.is_file()
        assert ssh("devops", "/opt/dss/bin/dssctl").returncode != 0

    if damage_active:
        (admin_policy.active / "effective.json").write_bytes(b"fixture damaged active policy")
    assert manager.history()["entries"][-1]["state"] == "applied"
    assert manager.preview(1)["rollback_of"] == 1
    assert manager.apply(None)["generation"] == 2
    assert [row["state"] for row in manager.history()["entries"]] == ["applied", "applied"]
    assert manager.preview(1)["rollback_of"] == 1


def test_emergency_pause_waits_for_the_current_policy_writer(admin_policy):
    from concurrent.futures import ThreadPoolExecutor, TimeoutError
    from threading import Event

    assert _policy("apply")["generation"] == 1
    entering = Event()

    def emergency():
        entering.set()
        admin_policy.emergency_pause()

    with ThreadPoolExecutor(max_workers=1) as tasks:
        with admin_policy.gate.writer():
            pending = tasks.submit(emergency)
            assert entering.wait(1)
            with pytest.raises(TimeoutError):
                pending.result(timeout=.15)
        pending.result(timeout=3)
    assert admin_policy.gate.marker.is_file()
    assert ssh("devops", "/opt/dss/bin/dssctl").returncode != 0


@pytest.mark.parametrize("unprotected", [False, True])
def test_emergency_pause_revokes_a_live_ssh_session_with_a_damaged_ticket(installed, unprotected):
    installed.publish(_compiled(1, allow=True))
    live = _run_ssh_shell()
    try:
        _wait_for_query(live)
        installed.gate.pause(ticket=b"fixture damaged publication ticket")
        if unprotected:
            installed.gate.marker.chmod(0o666)
        assert live.poll() is None
        paused = _admin("pause")
        assert (paused.returncode != 0) is unprotected, paused.stderr
        live.communicate(timeout=5)
        assert live.returncode != 0 and installed.gate.is_paused()
    finally:
        if live.poll() is None:
            live.kill()
            live.wait(timeout=4)


def test_policy_history_distinguishes_ssh_administrators_using_sudo(admin_policy):
    status = Path("/proc/self/status").read_text()
    if any(line.split() == ["NoNewPrivs:", "1"] for line in status.splitlines()):
        pytest.skip("sudo attribution runs separately in the disposable network-isolated admin fixture")
    entry = Path("/opt/dss/bin/dss-admin")
    sudo_config = Path("/etc/sudoers.d/dss-test-policy-audit")
    entry.write_text(
        "#!/usr/bin/python3\nimport sys\nsys.path[:0]=['/src/client/src','/src/shared/src']\n"
        "from dss_client.admin.main import main\nraise SystemExit(main())\n", encoding="utf-8",
    )
    entry.chmod(0o755)
    sudo_config.write_text(f"p0admin,p0maint ALL=(root) NOPASSWD: {entry} policy apply\n", encoding="utf-8")
    sudo_config.chmod(0o440)
    try:
        for user in ("p0admin", "p0maint"):
            invocation = ssh(user, f"sudo -n {entry} policy apply")
            assert invocation.returncode == 0, invocation
        history = _policy("history")["entries"]
        assert [record["actor_uid"] for record in history] == [0, 0]
        assert [record["login_uid"] for record in history] == [pwd.getpwnam(user).pw_uid
                                                               for user in ("p0admin", "p0maint")]
    finally:
        sudo_config.unlink()
        entry.unlink()
