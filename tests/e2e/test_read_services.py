"""Verify supervised non-root read workers and audit in isolated Linux."""

from contextlib import contextmanager
import grp
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import pwd
import shutil
from socketserver import UnixStreamServer
import struct
import subprocess
from threading import Thread
from time import monotonic, sleep

import pytest

from test_os_boundary import _as, _runtime
from test_ssh import ssh


pytestmark = pytest.mark.skipif(
    os.environ.get("DSS_P0_FIXTURE") != "1" or os.geteuid() != 0 or not Path("/.dockerenv").is_file(),
    reason="requires the disposable Linux DSS fixture",
)


@contextmanager
def _active(available, constraints, permissions, *, health_config=None, managed=None):
    from dss_client.policy.compiler import compile_policy
    from dss_client.policy.gate import PublicationGate
    from dss_client.policy.merge import build_effective_policy
    from dss_client.policy.publisher import CandidateStore
    from dss_client.policy.registry import Registry
    from dss_shared.policy import Boundary, PolicyTable

    location = Path("/var/lib/dss")
    location.mkdir(mode=0o755)
    try:
        PublicationGate().initialize()
        registry = Registry.from_data({"version": 2, "available": available})
        boundary = Boundary.from_data({
            "version": 2, "allowed_capabilities": list(available), "constraints": constraints,
        })
        defaults = PolicyTable.from_data({"version": 2, "default_action": "deny", "permissions": permissions})
        rules = (build_effective_policy(registry, boundary, defaults) if managed is None else
                 build_effective_policy(registry, boundary, defaults, mode="managed", managed=defaults))
        compiled = compile_policy(rules, generation=41, cli_enabled=True, health_config=health_config, managed=managed)
        candidate = CandidateStore(location).stage(compiled)
        active = location / "active"
        shutil.copytree(candidate.path, active)
        active.chmod(0o755)
        for file in active.iterdir():
            file.chmod(0o644)
        pin = location / "approved-manifest.sha256"
        pin.write_text(candidate.manifest_digest + "\n")
        pin.chmod(0o644)
        yield compiled
    finally:
        shutil.rmtree(location)


@contextmanager
def _worker(path, module, user, *, audience, prepare="", no_new_privileges=False):
    from dss_client.broker.socket_server import bound_listener

    runner = """
import importlib
import os
import sys
descriptor = int(sys.argv[1])
if descriptor != 3:
    os.dup2(descriptor, 3)
    os.close(descriptor)
os.environ["LISTEN_PID"] = str(os.getpid())
os.environ["LISTEN_FDS"] = "1"
raise SystemExit(importlib.import_module(sys.argv[2]).main())
"""
    account = pwd.getpwnam(user)
    groups = {grp.getgrnam("dss-runtime").gr_gid}
    if audience:
        groups.add(audience)
    with bound_listener(path, group=audience, admin=audience == 0) as listener:
        fd = listener.fileno()
        confinement = ["/usr/bin/setpriv", "--no-new-privs"] if no_new_privileges else []
        process = subprocess.Popen(
            [*confinement, "/usr/bin/python3", "-c", prepare + "\n" + runner, str(fd), module],
            user=account.pw_uid, group=account.pw_gid, extra_groups=list(groups),
            pass_fds=(fd,), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            yield process
        finally:
            process.terminate()
            _, error = process.communicate(timeout=5)
            assert process.returncode == 0, error


@contextmanager
def _shell(compiled):
    from dss_client.policy.compiler import DSSCTL_ENTRY

    path = Path(DSSCTL_ENTRY)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as script:
        script.write(
            "#!/usr/bin/python3\nimport sys\nsys.path[:0] = ['/src/client/src', '/src/shared/src']\n"
            "from dss_client.cli.main import main\nraise SystemExit(main())\n",
        )
    path.chmod(0o755)
    conf = Path("/etc/lshell.conf")
    original = conf.read_text()
    try:
        conf.write_text(original.split("[devops]", 1)[0] + "path : ['/opt/dss/bin', '/home/devops']\n"
                        + compiled.lshell)
        yield DSSCTL_ENTRY
    finally:
        conf.write_text(original)
        path.unlink()


@contextmanager
def _quota():
    devops = pwd.getpwnam("devops")
    slots = _runtime() / "operation-slots" / str(devops.pw_uid)
    slots.mkdir(parents=True, mode=0o750)
    os.chown(slots, 0, devops.pw_gid)
    for i in range(3):
        slot = slots / f"slot-{i}"
        slot.touch(mode=0o640)
        os.chown(slot, 0, devops.pw_gid)
    try:
        yield
    finally:
        shutil.rmtree(slots.parent)


@contextmanager
def _broker(*, prepare="", expected_exit=0):
    from dss_client.broker.socket_server import ADMIN_SOCKET, USER_SOCKET
    from dss_client.broker.transport import request_once
    from dss_shared.protocol import ProtocolError, Request

    _runtime()
    endpoints = (ADMIN_SOCKET, USER_SOCKET)

    def identity(path):
        try:
            stat = path.lstat()
            return stat.st_ino, stat.st_ctime_ns
        except FileNotFoundError:
            return None

    previous = {path: identity(path) for path in endpoints}
    process = subprocess.Popen(
        ["/usr/bin/python3", "-c", prepare + "\nfrom dss_client.broker.main import main; raise SystemExit(main())"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        deadline = monotonic() + 3
        while monotonic() < deadline:
            assert process.poll() is None
            if all((current := identity(path)) is not None and current != previous[path] for path in endpoints):
                try:
                    request_once(ADMIN_SOCKET, Request("admin.fixture_readiness", {}), timeout=0.15)
                except (OSError, ProtocolError):
                    pass
                else:
                    break
            sleep(0.02)
        else:
            pytest.fail("Broker did not open fresh, responsive sockets")
        yield process
    finally:
        if process.poll() is None:
            process.terminate()
        _, error = process.communicate(timeout=5)
        assert process.returncode == expected_exit, error


def test_guard_works_over_ssh_without_broker_and_audit_is_private():
    from dss_client.audit.execution_log import GUARD_EXECUTION_LOG
    from dss_client.handlers.system import SYSTEM_COMMANDS
    from dss_client.native_guard.service import GUARD_SOCKET
    from dss_client.broker.socket_server import USER_SOCKET

    _runtime()
    devops = pwd.getpwnam("devops")
    guard = pwd.getpwnam("dss-guard")
    GUARD_EXECUTION_LOG.mkdir(parents=True, mode=0o700)
    os.chown(GUARD_EXECUTION_LOG, guard.pw_uid, guard.pw_gid)
    commands = {"system.memory": "Mem:", "system.disk_usage": "Filesystem",
                "system.cpu": "lscpu", "system.uptime": "load average"}
    try:
        available = {op: {"routes": [{
            "backend": "local_guard", "argv": list(SYSTEM_COMMANDS[op]),
        }]} for op in commands}
        with _quota(), _active(
            available, {}, {op: {"decision": "allow"} for op in commands},
        ) as compiled, _shell(compiled) as entry, _worker(
            GUARD_SOCKET, "dss_client.native_guard.service", "dss-guard", audience=devops.pw_gid,
        ):
            assert not USER_SOCKET.exists()
            for op, expected in commands.items():
                arg = op.split(".")[1].replace("_", "-")
                result = ssh("devops", f"{entry} system {arg}")
                assert result.returncode == 0, result
                assert expected in json.loads(result.stdout)["result"]["stdout"]
            saved = next(GUARD_EXECUTION_LOG.glob("*.jsonl"))
            rows = [json.loads(line) for line in saved.read_text().splitlines()]
            assert [row["operation"] for row in rows] == list(commands)
            event = rows[0]
            assert event["uid"] == devops.pw_uid and event["executor_uid"] == guard.pw_uid
            assert event["argv"] == ["/usr/bin/free", "-h"] and "Mem:" in event["stdout"]
            direct = _as("devops", '''
import sys
try:
    open(sys.argv[1]).read()
except PermissionError:
    print("denied")
''', str(saved))
            assert direct.stdout.strip() == "denied"
            GUARD_EXECUTION_LOG.chmod(0o755)
            rejected = ssh("devops", f"{entry} system memory")
            data = json.loads(rejected.stdout)
            assert data["code"] == "AUDIT_UNAVAILABLE" and "result" not in data
    finally:
        shutil.rmtree(GUARD_EXECUTION_LOG.parent)


def test_managed_guard_confirms_each_online_query_through_its_own_socket():
    from time import time

    from dss_client.audit.execution_log import GUARD_EXECUTION_LOG
    from dss_client.broker.transport import request_once
    from dss_client.handlers.system import SYSTEM_COMMANDS
    from dss_client.native_guard.service import GUARD_SOCKET
    from dss_client.policy.snapshot import ManagedStamp, boot_clock
    from dss_shared.protocol import Request

    boot_id, boot_ms = boot_clock()
    now = int(time())
    stamp = ManagedStamp("a" * 32, 1, 1, "b" * 64, now, now + 120, boot_id, boot_ms + 120000)
    commands = ("system.memory", "system.uptime")
    available = {op: {"routes": [{"backend": "local_guard", "argv": list(SYSTEM_COMMANDS[op])}]} for op in commands}
    permissions = {op: {"decision": "allow", "requires_online": op == commands[0]} for op in commands}
    prepare = """
from pathlib import Path
from dss_client.authorization.remote import RemoteProvider

def confirms(self, snapshot):
    with Path('/var/lib/dss/confirmation-count').open('a') as observation:
        observation.write(str(snapshot.generation) + '\\n')
    return Path('/var/lib/dss/fixture-online').is_file()

RemoteProvider.confirms_online = confirms
"""
    guard, devops = pwd.getpwnam("dss-guard"), pwd.getpwnam("devops")
    _runtime()
    GUARD_EXECUTION_LOG.mkdir(parents=True, mode=0o700)
    os.chown(GUARD_EXECUTION_LOG, guard.pw_uid, guard.pw_gid)
    try:
        with (_quota(), _active(available, {}, permissions, managed=stamp) as policy, _shell(policy) as entry,
              _broker(prepare=prepare), _worker(GUARD_SOCKET, "dss_client.native_guard.service", "dss-guard", audience=devops.pw_gid)):
            online = Path("/var/lib/dss/fixture-online")
            checked = Path("/var/lib/dss/confirmation-count")
            online.touch()
            result = ssh("devops", f"{entry} system memory")
            assert result.returncode == 0 and "Mem:" in json.loads(result.stdout)["result"]["stdout"]
            assert checked.read_text().splitlines() == ["41"]

            online.unlink()
            result = ssh("devops", f"{entry} system memory")
            assert json.loads(result.stdout)["code"] == "POLICY_UNAVAILABLE"
            assert ssh("devops", f"{entry} system uptime").returncode == 0
            assert checked.read_text().splitlines() == ["41", "41"]
            path = Path("/run/dss/guard-policy.sock")
            asserted = request_once(path, Request("policy.confirm_online", {}))
            assert asserted.code == "IDENTITY_DENIED"
            assert _as("devops", "import os,sys; print(os.access(sys.argv[1], os.W_OK))", str(path)).stdout.strip() == "False"
            events = [json.loads(line) for item in GUARD_EXECUTION_LOG.glob("*.jsonl") for line in item.read_text().splitlines()]
            assert [row["operation"] for row in events] == list(commands)
            assert {row["executor_uid"] for row in events} == {guard.pw_uid}
    finally:
        shutil.rmtree(GUARD_EXECUTION_LOG.parent)


def test_nonroot_health_worker_accepts_only_broker_and_never_follows_redirects():
    from dss_client.audit.execution_log import EXECUTION_LOG
    from dss_client.broker.transport import request_once
    from dss_client.handlers.health_service import HEALTH_SOCKET
    from dss_shared.canonical import canonical_bytes
    from dss_shared.protocol import Request

    calls = []

    class LocalService(BaseHTTPRequestHandler):
        def do_GET(self):
            calls.append(self.path)
            self.send_response(302)
            self.send_header("Location", "/unexpected")
            self.end_headers()

        def log_message(self, *_args):
            pass

    op = "api.health"
    declared = {op: {
        "routes": [{"backend": "broker", "handler": op}], "constraints": ["services"],
        "required_scope": ["services"], "parameters": {"service": {"type": "text"}},
    }}
    config = Path("/etc/dss")
    config.mkdir(mode=0o755)
    EXECUTION_LOG.mkdir(parents=True, mode=0o700)
    _runtime()
    with ThreadingHTTPServer(("127.0.0.1", 0), LocalService) as httpd:
        thread = Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        try:
            file = config / "health.json"
            approved = canonical_bytes({"version": 1, "policy_generation": 41, "services": {
                "sample": {"address": "127.0.0.1", "port": httpd.server_port, "path": "/health"},
            }})
            file.write_bytes(approved)
            file.chmod(0o644)
            with _quota(), _active(
                declared, {op: {"services": ["sample"]}}, {op: {"decision": "restrict"}},
                health_config=approved,
            ) as compiled, _shell(compiled) as entry, _worker(
                HEALTH_SOCKET, "dss_client.handlers.health_service", "dss-http", audience=0,
            ), _broker():
                wrong = Request(op, {"service": "sample", "policy_generation": 40})
                assert request_once(HEALTH_SOCKET, wrong).code == "POLICY_UNAVAILABLE"
                actual = ssh("devops", f"{entry} api health sample")
                assert actual.returncode == 0, actual
                expected = {"service": "sample", "healthy": False, "status": 302}
                assert json.loads(actual.stdout)["result"]["data"] == expected
                record = json.loads(next(EXECUTION_LOG.glob("*.jsonl")).read_text())
                assert record["result"] == expected
                assert record["executor_uid"] == pwd.getpwnam("dss-http").pw_uid
                assert calls == ["/health"]
                file.write_bytes(approved + b" ")
                drift = ssh("devops", f"{entry} api health sample")
                assert json.loads(drift.stdout)["code"] == "OPERATION_UNAVAILABLE"
                assert calls == ["/health"]
                direct = _as("devops", '''
import sys
from dss_client.broker.transport import request_once
from dss_shared.protocol import Request
try:
    request_once(sys.argv[1], Request("api.health", {}))
except PermissionError:
    print("denied")
''', str(HEALTH_SOCKET))
                assert direct.stdout.strip() == "denied"
        finally:
            httpd.shutdown()
            thread.join()
            shutil.rmtree(config)
            shutil.rmtree(EXECUTION_LOG.parent)


def test_ssh_broker_filters_docker_reads_and_keeps_approval_independent_of_output():
    from dss_client.audit.execution_log import EXECUTION_LOG
    from dss_client.broker.socket_server import ADMIN_SOCKET
    from dss_client.broker.transport import request_once
    from dss_shared.protocol import Request

    socket = Path("/run/docker.sock")
    assert not socket.exists()
    cid = "b" * 64
    calls = []
    submissions = []

    class FakeDocker(BaseHTTPRequestHandler):
        def do_GET(self):
            calls.append(self.path)
            if self.path == "/v1.44/containers/sample/json":
                body = json.dumps({
                    "Id": cid, "Name": "/sample", "State": {"Status": "running", "Running": True},
                    "Config": {"Tty": False, "Env": ["KEY=unapproved-output"]},
                }).encode()
            elif self.path.startswith(f"/v1.44/containers/{cid}/logs?"):
                content = "ready\n已授权\npassword=local-test-value\n".encode()
                body = struct.pack("!B3xI", 1, len(content)) + content
            else:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            submissions.append(self.path)
            self.send_error(501)

        def log_message(self, *_args):
            pass

    def spec(name):
        return {
            "routes": [{"backend": "broker", "handler": name}], "constraints": ["containers"],
            "required_scope": ["containers"], "parameters": {"container": {"type": "text"}},
        }

    ops = ("docker.inspect", "docker.logs", "docker.ps", "docker.restart")
    EXECUTION_LOG.mkdir(parents=True, mode=0o700)
    try:
        with UnixStreamServer(str(socket), FakeDocker) as engine:
            socket.chmod(0o600)
            thread = Thread(target=engine.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
            thread.start()
            try:
                with _quota(), _active(
                    {op: spec(op) for op in ops[:2]} | {"docker.ps": {
                        "routes": [{"backend": "broker", "handler": "docker.ps"}],
                        "constraints": ["containers"], "required_scope": ["containers"],
                    }, "docker.restart": {**spec("docker.restart"), "changes_state": True}},
                    {op: {"containers": ["sample"]} for op in ops[:3]} | {
                        "docker.restart": {"containers": ["sample"], "minimum_decision": "approval"},
                    }, {op: {"decision": "restrict"} for op in ops[:3]} | {"docker.restart": {"decision": "approval"}},
                ) as compiled, _shell(compiled) as entry, _broker():
                    enabled = request_once(ADMIN_SOCKET, Request("admin.config.authorization", {"provider": "local"}))
                    assert enabled.status == "ok"
                    wrong = ssh("devops", f"{entry} docker inspect outside")
                    assert json.loads(wrong.stdout)["code"] == "POLICY_DENIED" and calls == []
                    shown = ssh("devops", f"{entry} docker inspect sample")
                    assert shown.returncode == 0, shown
                    assert json.loads(shown.stdout)["result"]["data"]["id"] == cid
                    assert "unapproved-output" not in shown.stdout
                    logs = ssh("devops", f"{entry} docker logs sample")
                    assert logs.returncode == 0, logs
                    assert json.loads(logs.stdout)["result"]["stdout"] == "ready\n已授权\npassword=[REDACTED]\n"
                    listed = ssh("devops", f"{entry} docker ps")
                    assert listed.returncode == 0, listed
                    assert json.loads(listed.stdout)["result"]["data"]["containers"][0]["id"] == cid
                    rows = [json.loads(line) for line in next(EXECUTION_LOG.glob("*.jsonl")).read_text().splitlines()]
                    assert [row["operation"] for row in rows] == list(ops[:3])
                    assert rows[0]["result"]["id"] == cid
                    assert "local-test-value" not in str(rows)
                    requested = ssh("devops", f"{entry} docker restart sample")
                    assert requested.returncode == 0, requested
                    pending = json.loads(requested.stdout)
                    assert pending["status"] == "pending"
                    status = ssh("devops", f"{entry} approval result {pending['request_id']}")
                    assert status.returncode == 0, status
                    assert json.loads(status.stdout)["result"]["state"] == "PENDING"
                    assert not submissions
            finally:
                engine.shutdown()
                thread.join()
    finally:
        socket.unlink(missing_ok=True)
        shutil.rmtree(EXECUTION_LOG.parent)
