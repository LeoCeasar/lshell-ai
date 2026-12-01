"""Assemble an isolated Linux/OpenSSH Client for the managed matrix."""

import json
import os
from pathlib import Path
import pwd
import sys
from time import monotonic, sleep

from test_docker_restart import _tty_admin, admin_shell
from test_policy_sessions import installed
from test_read_services import _broker, _quota, _worker
from test_ssh import ssh


CONTROL = Path("/run/dss-p0")
DSSCTL = Path("/opt/dss/bin/dssctl")
_BOOT_VIEW = """
from pathlib import Path
from dss_client.policy import snapshot
kernel_clock = snapshot.boot_clock
fixture_boot = Path('/run/dss/fixture-boot-id')
def boot_clock():
    boot_id, milliseconds = kernel_clock()
    if fixture_boot.is_file():
        boot_id = fixture_boot.read_text(encoding='ascii').strip()
    return boot_id, milliseconds
snapshot.boot_clock = boot_clock
"""
_DISPATCH_VIEW = """
from pathlib import Path
trace_dir = Path('/run/dss-p0')
if (trace_dir / 'trace-dispatch').is_file():
    from dss_client.authorization.execute import ApprovalExecutor
    run_under_gate = ApprovalExecutor._run
    def tracked_run(self, binding):
        with (trace_dir / 'dispatch-held').open('a', encoding='ascii') as events:
            events.write(binding.request_id + '\\n')
        return run_under_gate(self, binding)
    ApprovalExecutor._run = tracked_run
"""


def _source(path, value):
    path.write_text(json.dumps(value), encoding="utf-8")
    path.chmod(0o644)


def test_run_managed_client(installed, admin_shell):
    from dss_client.admin.binding import BindingAdministrator
    from dss_client.admin.policy import PolicyAdministrator
    from dss_client.audit.execution_log import EXECUTION_LOG, GUARD_EXECUTION_LOG
    from dss_client.authorization.center import CenterTrust
    from dss_client.handlers.system import SYSTEM_COMMANDS

    assert os.environ.get("DSS_P0_FIXTURE") == "1" and Path("/.dockerenv").is_file()
    settings_path = CONTROL / "managed-setup.json"
    settings = json.loads(settings_path.read_text(encoding="utf-8"))
    settings_path.unlink()
    if settings.get("trace_dispatch"):
        (CONTROL / "trace-dispatch").touch()
    targets = settings.get("targets", [settings["target"]])
    config, product = Path("/etc/dss"), Path("/opt/dss/share/dss")
    product.mkdir(parents=True, mode=0o755)
    DSSCTL.write_text("#!/usr/bin/python3\nimport sys\nsys.path[:0]=['/src/client/src','/src/shared/src']\n"
                      "from dss_client.cli.main import main\nraise SystemExit(main())\n", encoding="utf-8")
    DSSCTL.chmod(0o755)
    restart = "docker.restart"
    uptime = "system.uptime"
    _source(config / "client.yaml", {"version": 2, "mode": "standalone"})
    _source(config / "security.yaml", {
        "version": 2, "allowed_capabilities": [restart, uptime, "system.memory"],
        "independent_diagnostics": settings.get("diagnostics", [uptime]),
        "constraints": {restart: {"containers": targets, "minimum_decision": "approval"}},
    })
    _source(product / "capabilities.yaml", {"version": 2, "available": {
        uptime: {"routes": [{"backend": "local_guard", "argv": list(SYSTEM_COMMANDS[uptime])}]},
        "system.memory": {"routes": [{"backend": "local_guard", "argv": list(SYSTEM_COMMANDS["system.memory"])}]},
        restart: {"routes": [{"backend": "broker", "handler": restart}], "changes_state": True,
                  "required_scope": ["containers"], "constraints": ["containers", "cooldown_seconds"],
                  "parameters": {"container": {"type": "text", "required": True}}},
    }})
    _source(product / "default-policy.yaml", {"version": 2, "default_action": "deny", "permissions": {}})
    _source(config / "policy.yaml", {"version": 2, "default_action": "deny",
                                     "permissions": {uptime: {"decision": "allow"}}})
    policy = PolicyAdministrator(activation=installed)
    preview = policy.preview()
    policy.apply(preview["confirmation"])
    binding = BindingAdministrator(policy)
    ack = binding.register(CenterTrust(**settings["trust"]), settings["machine_id"], settings["token"], actor=0)
    assert ack["policy_acknowledged"]

    guard = pwd.getpwnam("dss-guard")
    EXECUTION_LOG.mkdir(mode=0o700, parents=True)
    GUARD_EXECUTION_LOG.mkdir(mode=0o700, parents=True)
    os.chown(GUARD_EXECUTION_LOG, guard.pw_uid, guard.pw_gid)
    _serve()


def _serve():
    from dss_client.native_guard.service import GUARD_SOCKET

    engine = _BOOT_VIEW + _DISPATCH_VIEW + ('\nimport logging; from dss_client.handlers import docker; from pathlib import Path; '
              'docker._SOCKET=Path("/run/dss-engine/docker.sock"); '
              'logging.basicConfig(filename="/run/dss-p0/managed-broker.log", level=logging.WARNING)')
    stop = CONTROL / "managed-stop"
    restart_requested = CONTROL / "managed-restart"
    with _quota(), _worker(
        GUARD_SOCKET, "dss_client.native_guard.service", "dss-guard", audience=pwd.getpwnam("devops").pw_gid,
        no_new_privileges=True, prepare=_BOOT_VIEW,
    ):
        deadline = monotonic() + 240
        while not stop.exists():
            with _broker(prepare=engine) as broker:
                (CONTROL / "managed-ready").write_text(str(broker.pid), encoding="ascii")
                while not stop.exists() and not restart_requested.exists():
                    assert monotonic() < deadline, "managed Client worker was not stopped"
                    sleep(.1)
            restart_requested.unlink(missing_ok=True)


def main():
    command, *arguments = sys.argv[1:]
    if command == "serve":
        assert os.geteuid() == 0 and os.environ.get("DSS_P0_FIXTURE") == "1" and Path("/.dockerenv").is_file()
        _serve()
        return 0
    if command == "redeem":
        code = sys.stdin.read().strip()
        assert len(code) == 8 and code.isascii() and code.isdecimal()
        print(_tty_admin("redeem", arguments[0], code=code).decode(), end="")
        return 0
    assert command == "ssh"
    result = ssh("devops", " ".join([str(DSSCTL), *arguments]))
    sys.stderr.write(result.stderr)
    sys.stdout.write(result.stdout)
    return result.returncode


if __name__ == "__main__":
    raise SystemExit(main())
