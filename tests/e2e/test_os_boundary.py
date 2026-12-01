"""Exercise DSS boundaries inside the disposable Linux/OpenSSH fixture."""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import pwd
import shutil
import subprocess
from tempfile import mkdtemp
from threading import Event, Thread
from time import monotonic, sleep

import pytest


pytestmark = pytest.mark.skipif(
    os.environ.get("DSS_P0_FIXTURE") != "1" or os.geteuid() != 0,
    reason="requires the disposable Linux DSS fixture",
)


@contextmanager
def _service(path, callback, *, user="devops", admin=False):
    from dss_client.broker.socket_server import Endpoint, bound_listener, serve

    identity = pwd.getpwnam(user)
    stop = Event()
    endpoint = Endpoint(frozenset({identity.pw_uid}), callback)
    with bound_listener(path, group=identity.pw_gid, admin=admin) as listener:
        thread = Thread(target=serve, args=(listener, endpoint, stop))
        thread.start()
        try:
            yield
        finally:
            stop.set()
            thread.join(4)
            assert not thread.is_alive()


def _as(user, script, *args):
    result = subprocess.run(
        ["/usr/sbin/runuser", "-u", user, "--", "/usr/bin/python3", "-c", script, *args],
        text=True, capture_output=True, timeout=10, check=False,
    )
    assert result.returncode == 0, result
    return result


def _runtime():
    runtime = Path("/run/dss")
    runtime.mkdir(mode=0o755, exist_ok=True)
    return runtime


def test_runtime_recreates_slots_without_replacing_inodes_or_accepting_links(monkeypatch):
    from dss_client.broker import runtime
    from dss_client.broker.execution import OperationSlots
    from dss_shared.policy import PolicyError

    account = pwd.getpwnam("devops")
    base = Path(mkdtemp(prefix="dss-runtime-slots-", dir=_runtime()))
    slots = OperationSlots(base / "operation-slots" / str(account.pw_uid), group=account.pw_gid)
    monkeypatch.setattr(runtime.OperationSlots, "for_uid", lambda uid: slots if uid == account.pw_uid else None)
    try:
        rename = Path.rename

        def interrupted(path, destination):
            if destination in (slots.directory.parent, slots.directory / "slot-1") and destination == failure:
                raise OSError("injected runtime interruption")
            return rename(path, destination)

        for failure in (slots.directory.parent, slots.directory / "slot-1"):
            with monkeypatch.context() as crash:
                crash.setattr(Path, "rename", interrupted)
                with pytest.raises(OSError, match="injected runtime interruption"):
                    runtime.prepare_slots(account)
            assert not failure.exists()
        preserved_slot = (slots.directory / "slot-0").stat().st_ino
        runtime.prepare_slots(account)
        assert (slots.directory / "slot-0").stat().st_ino == preserved_slot
        paths = sorted(slots.directory.iterdir())
        originals = [file.stat() for file in paths]
        assert len(paths) == 3
        assert all(file.st_uid == 0 and file.st_gid == account.pw_gid and file.st_mode & 0o777 == 0o640 for file in originals)
        runtime.prepare_slots(account)
        assert [file.stat().st_ino for file in paths] == [info.st_ino for info in originals]
        with slots.hold():
            runtime.prepare_slots(account)
        paths[0].chmod(0o660)
        with pytest.raises(PolicyError, match="unprotected operation slot"):
            runtime.prepare_slots(account)
        assert paths[0].stat().st_mode & 0o777 == 0o660
        paths[0].chmod(0o640)
        paths[1].unlink()
        paths[1].symlink_to(paths[0])
        with pytest.raises(OSError):
            runtime.prepare_slots(account)
        assert paths[1].is_symlink()
    finally:
        shutil.rmtree(base)


def test_real_linux_identities_are_validated_by_both_socket_endpoints():
    from dss_client.broker.transport import request_once
    from dss_shared.protocol import Request, Response

    seen = []

    def dispatch(actual, request):
        seen.append((actual.uid, request.operation))
        return Response("ok", "OK", result={"uid": actual.uid, "gid": actual.gid})

    runtime = _runtime()
    user_socket = runtime / "broker.sock"
    admin_socket = runtime / "admin.sock"
    request_script = '''
import sys
from dss_client.broker.transport import request_once
from dss_shared.canonical import canonical_bytes
from dss_shared.protocol import Request
try:
    reply = request_once(sys.argv[1], Request("client.status", {})).as_data()
except PermissionError:
    reply = {"code": "SOCKET_PERMISSION_DENIED"}
print(canonical_bytes(reply).decode())
'''
    devops = pwd.getpwnam("devops")
    with _service(user_socket, dispatch), _service(admin_socket, dispatch, user="root", admin=True):
        assert user_socket.stat().st_mode & 0o777 == 0o660
        assert admin_socket.stat().st_mode & 0o777 == 0o600
        allowed = json.loads(_as("devops", request_script, str(user_socket)).stdout)
        assert allowed["result"] == {"uid": devops.pw_uid, "gid": devops.pw_gid}
        # Exercise the inner boundary even if the ordinary process can reach the socket.
        user_socket.chmod(0o666)
        denied = json.loads(_as("aiops", request_script, str(user_socket)).stdout)
        assert denied["code"] == "IDENTITY_DENIED"
        denied_admin = json.loads(_as("devops", request_script, str(admin_socket)).stdout)
        assert denied_admin["code"] == "SOCKET_PERMISSION_DENIED"
        assert request_once(admin_socket, Request("admin.status", {})).result["uid"] == 0
    assert seen == [(devops.pw_uid, "client.status"), (0, "admin.status")]
    assert not user_socket.exists() and not admin_socket.exists()


def test_fixed_dssctl_path_works_through_ssh_and_has_no_exec_subcommand():
    from dss_client.authorization.disabled import DisabledProvider
    from dss_client.broker.dispatch import UserDispatcher
    from dss_client.policy.compiler import DSSCTL_ENTRY, compile_policy
    from dss_client.policy.snapshot import Snapshot
    from test_ssh import ssh

    compiled = compile_policy({}, generation=29, cli_enabled=True)
    snapshot = Snapshot.from_bytes(compiled.effective)
    dispatch = UserDispatcher(lambda: snapshot, DisabledProvider(), {})
    path = Path(DSSCTL_ENTRY)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "#!/usr/bin/python3\nimport sys\n"
        "sys.path[:0] = ['/src/client/src', '/src/shared/src']\n"
        "from dss_client.cli.main import main\nraise SystemExit(main())\n",
        encoding="utf-8",
    )
    path.chmod(0o755)
    conf = Path("/etc/lshell.conf")
    original = conf.read_text()
    try:
        baseline = original.split("[devops]", 1)[0] + "path : ['/opt/dss/bin', '/home/devops']\n"
        conf.write_text(baseline + compiled.lshell)
        with _service(_runtime() / "broker.sock", dispatch):
            status = ssh("devops", f"{DSSCTL_ENTRY} status")
            assert status.returncode == 0, status
            assert json.loads(status.stdout)["result"]["policy_generation"] == 29
            forbidden = ssh("devops", f"{DSSCTL_ENTRY} exec")
            assert forbidden.returncode != 0, forbidden
            assert json.loads(forbidden.stdout)["code"] == "INVALID_ARGUMENTS"
    finally:
        conf.write_text(original)
        path.unlink()


def test_guard_returns_bounded_output_as_devops_without_broker():
    from dss_client.policy.compiler import compile_policy
    from dss_client.policy.publisher import CandidateStore
    from dss_client.policy.snapshot import Snapshot, load_activated_snapshot
    from dss_shared.canonical import canonical_bytes
    from dss_shared.policy import PolicyError

    runtime = _runtime()
    store_dir = Path(mkdtemp(prefix="fixture-guard-", dir=runtime))
    store_dir.chmod(0o755)
    snapshot = Snapshot.from_bytes(canonical_bytes({
        "mode": "standalone", "generation": 15,
        "rules": {"system.uptime": {
            "decision": "allow", "reason": "allowed_by_policy", "requires_online": False,
            "route": {"backend": "local_guard", "argv": ["/usr/bin/printf", "sample-output"]},
            "constraints": {"max_output_bytes": 6, "timeout_seconds": 1},
            "parameters": {},
        }},
    }))
    bundle = CandidateStore(store_dir).stage(compile_policy(snapshot.rules, generation=15))
    bundle.path.chmod(0o755)
    policy = bundle.path / "guard.json"
    policy.chmod(0o644)
    (bundle.path / "manifest.json").chmod(0o644)
    pin = store_dir / "approved.sha256"
    pin.write_text(bundle.manifest_digest + "\n")
    pin.chmod(0o644)
    assert not (runtime / "broker.sock").exists()
    try:
        actual = _as("devops", '''
import json
from pathlib import Path
import sys
from dss_client.native_guard.runner import Guard
from dss_client.policy.snapshot import load_activated_snapshot
from dss_shared.protocol import Request
records = []
result = Guard(
    lambda: load_activated_snapshot(Path(sys.argv[1]), pin=Path(sys.argv[2])),
    audit=records.append,
)(
    Request("system.uptime", {}),
)
print(json.dumps({"code": result.code, "capture": dict(result.result), "uid": records[0].uid}))
''', str(policy), str(pin))
        policy.write_bytes(policy.read_bytes() + b" ")
        with pytest.raises(PolicyError, match="file drift"):
            load_activated_snapshot(policy, pin=pin)
    finally:
        shutil.rmtree(store_dir)
    result = json.loads(actual.stdout)
    assert result["uid"] == pwd.getpwnam("devops").pw_uid
    assert result["code"] == "OUTPUT_LIMIT"
    assert result["capture"]["stdout"] == "sample"
    assert result["capture"]["truncated"] is True


def test_guard_timeout_and_cleanup_of_benign_subprocesses_as_devops():
    result = _as("devops", '''
import json
from pathlib import Path
import sys
from time import monotonic, sleep
from dss_client.native_guard.runner import capture_fixed

delay = capture_fixed(("/usr/bin/sleep", "3"), max_output=128, timeout=0.05)
worker = """
import subprocess
import sys
child = subprocess.Popen(
    ["/usr/bin/sleep", "5"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
)
print(child.pid, flush=True)
"""
captured = capture_fixed((str(Path(sys.executable).resolve()), "-c", worker),
                         max_output=128, timeout=1)
proc = Path("/proc") / captured.stdout.strip() / "stat"
deadline = monotonic() + 1
alive = True
while monotonic() < deadline:
    try:
        alive = proc.read_text().rsplit(")", 1)[1].split()[0] != "Z"
    except (FileNotFoundError, ProcessLookupError):
        alive = False
    if not alive:
        break
    sleep(0.01)
print(json.dumps({"timeout": delay.timed_out, "exit": captured.exit_code, "child_alive": alive}))
''')
    assert json.loads(result.stdout) == {"timeout": True, "exit": 0, "child_alive": False}


@pytest.fixture
def operation_gate():
    from dss_client.policy.gate import PublicationGate

    gate = PublicationGate()
    gate.directory.parent.mkdir(mode=0o755)
    try:
        gate.initialize()
        yield gate
    finally:
        shutil.rmtree(gate.directory.parent)


def test_service_entry_restarts_cleanly_after_sigterm(operation_gate):
    from dss_client.broker.socket_server import ADMIN_SOCKET, USER_SOCKET

    _runtime()
    for _ in range(2):
        broker = subprocess.Popen(
            ["/usr/bin/python3", "-c",
             "from dss_client.broker.main import main; raise SystemExit(main())"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            deadline = monotonic() + 3
            while monotonic() < deadline and not (USER_SOCKET.exists() and ADMIN_SOCKET.exists()):
                assert broker.poll() is None, broker.communicate(timeout=1)
                sleep(0.02)
            assert USER_SOCKET.exists() and ADMIN_SOCKET.exists()
            actual = _as("devops", '''
from dss_client.cli.main import main
raise SystemExit(main(["status"]))
''')
            assert json.loads(actual.stdout)["result"] == {"broker": True, "policy_available": False}
        finally:
            broker.terminate()
            _, error = broker.communicate(timeout=4)
            assert broker.returncode == 0, error
            assert not USER_SOCKET.exists() and not ADMIN_SOCKET.exists()


def test_operation_quota_is_shared_between_root_broker_and_unprivileged_processes():
    from dss_client.broker.execution import OperationSlots

    directory = Path(mkdtemp(prefix="fixture-slots-", dir=_runtime()))
    group = pwd.getpwnam("devops").pw_gid
    os.chown(directory, 0, group)
    directory.chmod(0o750)
    slot = directory / "slot-0"
    slot.touch(mode=0o640)
    os.chown(slot, 0, group)
    slots = OperationSlots(directory, group=group, count=1)
    program = '''
from pathlib import Path
import sys
from dss_client.broker.execution import OperationBusy, OperationSlots
try:
    with OperationSlots(Path(sys.argv[1]), group=int(sys.argv[2]), count=1).hold():
        print("available")
except OperationBusy:
    print("busy")
except PermissionError:
    print("denied")
'''
    try:
        with slots.hold():
            assert _as("devops", program, str(directory), str(group)).stdout.strip() == "busy"
        assert _as("devops", program, str(directory), str(group)).stdout.strip() == "available"
        assert _as("aiops", program, str(directory), str(group)).stdout.strip() == "denied"
    finally:
        shutil.rmtree(directory)
