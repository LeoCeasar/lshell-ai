"""Exercise packaged units under an isolated Linux systemd manager."""

import json
import os
import secrets
import subprocess
from time import monotonic, sleep

import pytest


IMAGE = os.environ.get("DSS_T10_RUNTIME_IMAGE")
pytestmark = pytest.mark.skipif(not IMAGE or os.environ.get("DSS_P0_FIXTURE") == "1",
                                reason="set DSS_T10_RUNTIME_IMAGE to the isolated systemd test image")

_RUN = r'''
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import grp
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import pwd
import stat
import subprocess
from time import monotonic, sleep
from threading import Thread

from dss_client.policy.activation import PolicyActivation
from dss_client.broker.transport import request_once
from dss_client.handlers.system import SYSTEM_COMMANDS
from dss_client.policy.compiler import compile_policy
from dss_client.policy.merge import build_effective_policy
from dss_client.policy.registry import Registry
from dss_shared.canonical import canonical_bytes
from dss_shared.policy import Boundary, PolicyTable
from dss_shared.protocol import Request


def run(*argv, check=True):
    reply = subprocess.run(argv, capture_output=True, text=True, timeout=30)
    if check:
        assert reply.returncode == 0, reply.stdout + reply.stderr
    return reply


def systemctl(*argv, check=True):
    return run("/usr/bin/systemctl", *argv, check=check)


def state(unit):
    return systemctl("is-active", unit, check=False).stdout.strip()


def wait_socket(path):
    deadline = monotonic() + 5
    while not path.is_socket() and monotonic() < deadline:
        sleep(.03)
    assert path.is_socket(), f"missing socket {path}"
    return path.stat()


def stop_client():
    systemctl("stop", "dss-client.target")
    units = tuple(f"dss-{name}.service" for name in ("broker", "guard", "http", "runtime"))
    deadline = monotonic() + 12
    while True:
        states = [state(unit) for unit in units]
        if states == ["inactive"] * len(units) and not any(runtime.glob("*.sock")):
            return
        if monotonic() >= deadline:
            raise AssertionError((units, states, sorted(runtime.glob("*.sock"))))
        sleep(.05)


def principal(unit, user):
    expected = pwd.getpwnam(user).pw_uid
    pid = int(systemctl("show", "-p", "MainPID", "--value", unit).stdout)
    assert pid > 1
    process = Path("/proc") / str(pid)
    fields = dict(line.split(":", 1) for line in (process / "status").read_text().splitlines() if ":" in line)
    assert set(map(int, fields["Uid"].split())) == {expected}
    assert fields["NoNewPrivs"].strip() == "1"
    if expected:
        assert int(fields["CapEff"], 16) == 0
    if unit == "dss-guard.service":
        assert (process / "ns/net").readlink() != Path("/proc/self/ns/net").readlink()
    cgroup = Path("/sys/fs/cgroup") / (process / "cgroup").read_text().strip().split(":", 2)[2].removeprefix("/")
    assert int((cgroup / "memory.max").read_text()) <= 512 * 1024**2
    assert int((cgroup / "pids.max").read_text()) <= 64
    assert (cgroup / "cpu.max").read_text().split()[0] != "max"


def peer(user, path, operation):
    return run("/usr/sbin/runuser", "-u", user, "--", "/opt/dss/bin/python", "-I", "-c", """
import json, sys
from dss_client.broker.transport import request_once
from dss_shared.protocol import Request
try:
    reply = request_once(sys.argv[1], Request(sys.argv[2], {}))
except PermissionError:
    print(json.dumps({"code": "DAC_DENIED"}))
else:
    print(json.dumps({"code": reply.code}))
""", str(path), operation)


def verify_approved_operations():
    class Probe(BaseHTTPRequestHandler):
        def do_GET(self):
            calls.append(self.path)
            self.send_response(204)
            self.end_headers()

        def log_message(self, *_args):
            pass

    calls = []
    available = {
        "system.uptime": {"routes": [{"backend": "local_guard", "argv": list(SYSTEM_COMMANDS["system.uptime"])}]},
        "api.health": {"routes": [{"backend": "broker", "handler": "api.health"}], "constraints": ["services"],
                       "required_scope": ["services"], "parameters": {"service": {"type": "text"}}},
    }
    registry = Registry.from_data({"version": 2, "available": available})
    boundary = Boundary.from_data({"version": 2, "allowed_capabilities": list(available),
                                   "constraints": {"api.health": {"services": ["sample"]}}})
    defaults = PolicyTable.from_data({"version": 2, "default_action": "deny",
                                      "permissions": {"system.uptime": {"decision": "allow"},
                                                      "api.health": {"decision": "restrict"}}})
    effective = build_effective_policy(registry, boundary, defaults)
    activation = PolicyActivation()
    generation = activation.next_generation()
    with ThreadingHTTPServer(("127.0.0.1", 0), Probe) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            health = canonical_bytes({"version": 1, "policy_generation": generation, "services": {
                "sample": {"address": "127.0.0.1", "port": server.server_port, "path": "/health"},
            }})
            run("/usr/sbin/usermod", "--shell", "/opt/dss/bin/dss-shell", "devops")
            Path("/var/log/lshell").mkdir(mode=0o755, exist_ok=True)
            activation.publish(compile_policy(effective, generation=generation, cli_enabled=True, health_config=health),
                               health_config=health)
            prefix = ("/usr/sbin/runuser", "-u", "devops", "--", "/opt/dss/bin/dssctl")
            uptime = json.loads(run(*prefix, "system", "uptime").stdout)
            assert uptime["code"] == "OK" and "load average" in uptime["result"]["stdout"]
            query = json.loads(run(*prefix, "api", "health", "sample").stdout)
            assert query["result"]["data"] == {"service": "sample", "healthy": True, "status": 204}
            assert calls == ["/health"]
        finally:
            server.shutdown()
            thread.join()
    for backend, operation, user in (("guard", "system.uptime", "dss-guard"), ("broker", "api.health", "dss-http")):
        rows = [json.loads(line) for path in Path(f"/var/log/dss/{backend}").glob("*.jsonl") for line in path.read_text().splitlines()]
        assert any(row["operation"] == operation and row["executor_uid"] == pwd.getpwnam(user).pw_uid
                   and row["uid"] == pwd.getpwnam("devops").pw_uid for row in rows), (backend, rows)


runtime = Path("/run/dss")
account = pwd.getpwnam("devops")
run("/usr/bin/systemd-tmpfiles", "--create", "/etc/tmpfiles.d/dss.conf")
PolicyActivation().initialize()
names = sorted(str(path) for path in Path("/opt/dss/share/dss/systemd").iterdir())
run("/usr/bin/systemd-analyze", "verify", *names)
systemctl("start", "dss-client.target")
assert state("dss-client.target") == "active"
assert state("dss-audit-rotate@root.timer") == state("dss-audit-rotate@dss-guard.timer") == "active"

for name, group, mode in (
    ("broker.sock", "devops", 0o660), ("admin.sock", "root", 0o600),
    ("guard-policy.sock", "dss-runtime", 0o660), ("guard.sock", "devops", 0o660),
    ("health.sock", "root", 0o600),
):
    info = wait_socket(runtime / name)
    assert (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) == (0, grp.getgrnam(group).gr_gid, mode)

assert json.loads(peer("devops", runtime / "broker.sock", "client.status").stdout)["code"] == "OK"
assert json.loads(peer("devops", runtime / "admin.sock", "client.status").stdout)["code"] == "DAC_DENIED"
assert json.loads(peer("devops", runtime / "health.sock", "client.status").stdout)["code"] == "DAC_DENIED"
assert json.loads(peer("aiops", runtime / "guard.sock", "system.uptime").stdout)["code"] == "DAC_DENIED"
assert json.loads(peer("devops", runtime / "guard.sock", "system.uptime").stdout)["code"] != "OK"
assert request_once(runtime / "health.sock", Request("api.health", {})).status == "error"
for name, user in (("broker", "root"), ("guard", "dss-guard"), ("http", "dss-http")):
    principal(f"dss-{name}.service", user)

slots = runtime / "operation-slots" / str(account.pw_uid)
inodes = [path.stat().st_ino for path in sorted(slots.iterdir())]
assert len(inodes) == 3 and len(set(inodes)) == 3
log_owners = [(Path(f"/var/log/dss/{area}").stat().st_uid, stat.S_IMODE(Path(f"/var/log/dss/{area}").stat().st_mode))
              for area in ("broker", "guard")]
assert log_owners == [(0, 0o700), (pwd.getpwnam("dss-guard").pw_uid, 0o700)]

verify_approved_operations()
for area, user in (("broker", "root"), ("guard", "dss-guard")):
    account = pwd.getpwnam(user)
    log_directory = Path("/var/log/dss") / area
    old = datetime.now(timezone.utc).date() - timedelta(days=31)
    old_file = log_directory / f"{old}.jsonl"
    old_file.touch(mode=0o600)
    os.chown(old_file, account.pw_uid, account.pw_gid)
    systemctl("start", f"dss-audit-rotate@{user}.service")
    assert not old_file.exists()
    assert list(log_directory.glob("*.jsonl"))
PolicyActivation().gate.pause()
assert json.loads(peer("devops", runtime / "broker.sock", "client.status").stdout)["code"] == "POLICY_PAUSED"
stop_client()
systemctl("start", "dss-client.target")
wait_socket(runtime / "broker.sock")
assert [path.stat().st_ino for path in sorted(slots.iterdir())] == inodes
assert json.loads(peer("devops", runtime / "broker.sock", "client.status").stdout)["code"] == "POLICY_PAUSED"
stop_client()
run("/usr/sbin/useradd", "--non-unique", "--uid", str(pwd.getpwnam("dss-guard").pw_uid),
    "--no-create-home", "--shell", "/usr/sbin/nologin", "fixture-uid-alias")
assert systemctl("start", "dss-client.target", check=False).returncode != 0
assert state("dss-broker.service") != "active" and not any(runtime.glob("*.sock"))
run("/usr/sbin/userdel", "fixture-uid-alias")
for group in ("devops", "dss-runtime"):
    systemctl("reset-failed")
    run("/usr/sbin/usermod", "--gid", group, "aiops")
    assert systemctl("start", "dss-client.target", check=False).returncode != 0
    assert state("dss-broker.service") != "active" and not any(runtime.glob("*.sock"))
    run("/usr/sbin/usermod", "--gid", "aiops", "aiops")
systemctl("reset-failed")
systemctl("start", "dss-client.target")
wait_socket(runtime / "broker.sock")
stop_client()
print(json.dumps({"checked": ["units", "uids", "cgroups", "dac", "restart", "pause", "tmpfiles", "queries", "aliases", "retention"]}))
'''


def docker(*arguments, **kwargs):
    return subprocess.run(["docker", *arguments], capture_output=True, text=True, timeout=120, **kwargs)


def test_packaged_client_units_serve_only_their_intended_peers_under_systemd():
    name = "dss-runtime-" + secrets.token_hex(6)
    label = "org.dss.fixture=" + name
    # Only the isolated test manager needs cgroup and namespace privileges.
    result = docker("run", "-d", "--name", name, "--label", label, "--network", "none",
                    "--privileged", "--cgroupns", "private", "--tmpfs", "/run", "--tmpfs", "/run/lock", IMAGE)
    assert result.returncode == 0, result.stderr
    try:
        deadline = monotonic() + 25
        while monotonic() < deadline:
            probe = docker("exec", name, "systemctl", "show", "-p", "Version", "--value")
            if probe.returncode == 0 and probe.stdout.strip():
                break
            sleep(.25)
        else:
            pytest.fail(probe.stderr + docker("logs", name).stderr)
        observed = docker("exec", "-i", name, "/opt/dss/bin/python", "-I", "-", input=_RUN)
        if observed.returncode:
            details = docker("exec", name, "journalctl", "--no-pager", "-n", "80", "-u", "dss-*")
            pytest.fail(observed.stderr + observed.stdout + details.stdout + details.stderr)
        assert json.loads(observed.stdout)["checked"] == [
            "units", "uids", "cgroups", "dac", "restart", "pause", "tmpfiles", "queries", "aliases", "retention",
        ]
    finally:
        inspection = docker("inspect", "--format", '{{index .Config.Labels "org.dss.fixture"}}', name)
        if inspection.returncode == 0 and inspection.stdout.strip() == name:
            docker("rm", "-f", name)
