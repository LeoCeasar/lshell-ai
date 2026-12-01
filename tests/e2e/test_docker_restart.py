"""Real Docker restart through SSH and the dedicated administrative CLI."""

import errno
import json
import os
from pathlib import Path
import pwd
import pty
import re
import select
import shutil
import signal
import sqlite3
from time import monotonic, sleep

import pytest

from test_read_services import _active, _broker, _quota, _shell
from test_ssh import HOST, PORT, ssh, ssh_options


ENGINE = Path("/run/dss-engine")
ADMIN = Path("/opt/dss/bin/dss-admin")
pytestmark = pytest.mark.skipif(
    os.environ.get("DSS_P0_FIXTURE") != "1" or "DSS_RESTART_TARGETS" not in os.environ
    or os.geteuid() != 0 or not Path("/.dockerenv").is_file(),
    reason="run with tests/e2e/run_docker_restart.py in a dedicated local Docker fixture",
)


def _admin(user, *args):
    return ssh(user, f"sudo -n {ADMIN} " + " ".join(args))


def _tty_admin(verb, request_id, *, code=None):
    pid, terminal = pty.fork()
    if pid == 0:
        user = "p0maint"
        os.execv("/usr/bin/ssh", ["/usr/bin/ssh", *ssh_options(user), "-p", PORT, "-tt", f"{user}@{HOST}",
                                  f"sudo -n {ADMIN} approval {verb} {request_id}"])
    output, sent = bytearray(), False
    waited = False
    try:
        deadline = monotonic() + 8
        while monotonic() < deadline and select.select([terminal], [], [], max(0, deadline - monotonic()))[0]:
            try:
                chunk = os.read(terminal, 4096)
            except OSError as error:
                if error.errno != errno.EIO:
                    raise
                break
            if not chunk:
                break
            output.extend(chunk)
            if code is not None and not sent and b"Approval code: " in output:
                os.write(terminal, code.encode("ascii") + b"\n")
                sent = True
        if monotonic() >= deadline:
            pytest.fail("trusted-terminal approval did not complete")
        _, status = os.waitpid(pid, 0)
        waited = True
        assert os.waitstatus_to_exitcode(status) == 0, "interactive administration failed"
        if code is not None and (not sent or code.encode("ascii") in output):
            pytest.fail("input was not read privately by the terminal")
        return bytes(output)
    finally:
        os.close(terminal)
        if not waited:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            os.waitpid(pid, 0)


def _result(entry, request_id):
    deadline = monotonic() + 12
    while monotonic() < deadline:
        result = ssh("devops", f"{entry} approval result {request_id}")
        assert result.returncode == 0, result.stderr
        result = json.loads(result.stdout)["result"]
        if result["state"] in ("FAILED", "UNKNOWN", "REVOKED") or (result["state"] == "SUCCESS" and not result["output_log_missing"]):
            return result
        sleep(0.05)
    pytest.fail("approved operation did not report a result")


@pytest.fixture
def admin_shell():
    ADMIN.parent.mkdir(parents=True, exist_ok=True)
    sudoers = Path("/etc/sudoers.d/dss-test-local-approval")
    with ADMIN.open("x", encoding="utf-8") as script:
        script.write("#!/usr/bin/python3\nimport sys\nsys.path[:0]=['/src/client/src','/src/shared/src']\n"
                     "from dss_client.admin.main import main\nraise SystemExit(main())\n")
    ADMIN.chmod(0o755)
    with sudoers.open("x", encoding="ascii") as rules:
        rules.write(f"p0admin ALL=(root) NOPASSWD: {ADMIN} config set authorization.provider local, {ADMIN} approval approve *\n"
                    f"p0maint ALL=(root) NOPASSWD: {ADMIN} approval generate-code *, {ADMIN} approval redeem *\n")
    sudoers.chmod(0o440)
    try:
        yield
    finally:
        sudoers.unlink()
        ADMIN.unlink()


def test_standalone_direct_approval_and_private_short_code_restart_live_containers(monkeypatch, admin_shell):
    from dss_client.audit.execution_log import EXECUTION_LOG
    from dss_client.handlers import docker

    targets = json.loads(os.environ["DSS_RESTART_TARGETS"])
    assert len(targets) == 2 and (ENGINE / "docker.sock").is_socket()
    monkeypatch.setattr(docker, "_SOCKET", ENGINE / "docker.sock")

    def started(name):
        body, truncated = docker._get(f"/v1.44/containers/{name}/json", limit=16384, deadline=monotonic() + 5)
        assert not truncated
        return json.loads(body)["State"]["StartedAt"]

    before = {name: started(name) for name in targets}
    available = {"docker.restart": {
        "routes": [{"backend": "broker", "handler": "docker.restart"}], "changes_state": True,
        "required_scope": ["containers"], "constraints": ["containers", "cooldown_seconds"],
        "parameters": {"container": {"type": "text"}},
    }}
    limits = {"docker.restart": {"containers": list(targets), "minimum_decision": "approval", "cooldown_seconds": 1800}}
    permissions = {"docker.restart": {"decision": "approval"}}
    prepare = 'from dss_client.handlers import docker; from pathlib import Path; docker._SOCKET=Path("/run/dss-engine/docker.sock")'
    EXECUTION_LOG.mkdir(mode=0o700, parents=True)
    try:
        with _quota(), _active(available, limits, permissions) as compiled, _shell(compiled) as entry, _broker(prepare=prepare):
            direct, manual = sorted(targets)
            disabled = ssh("devops", f"{entry} docker restart {direct}")
            assert json.loads(disabled.stdout)["code"] == "AUTHORIZATION_UNAVAILABLE"
            assert not (ENGINE / "submissions.txt").exists()
            enabled = _admin("p0admin", "config", "set", "authorization.provider", "local")
            assert enabled.returncode == 0, enabled.stderr

            requests = {}
            for name in (direct, manual):
                call = ssh("devops", f"{entry} docker restart {name}")
                assert call.returncode == 0, call.stderr
                pending = json.loads(call.stdout)
                assert pending["status"] == "pending"
                requests[name] = pending["request_id"]
            assert not (ENGINE / "submissions.txt").exists()
            assert all(started(name) == before[name] for name in targets)

            approved = _admin("p0admin", "approval", "approve", requests[direct])
            assert approved.returncode == 0, approved.stderr
            assert _result(entry, requests[direct])["state"] == "SUCCESS"
            assert started(direct) != before[direct] and started(manual) == before[manual]

            non_tty = _admin("p0maint", "approval", "generate-code", requests[manual])
            assert non_tty.returncode != 0 and not non_tty.stdout
            output = _tty_admin("generate-code", requests[manual])
            match = re.search(rb"Approval code: ([0-9]{8})", output)
            if not match:
                pytest.fail("no privately issued code on the trusted terminal")
            code = match.group(1).decode("ascii")
            assert started(manual) == before[manual]
            _tty_admin("redeem", requests[manual], code=code)
            assert _result(entry, requests[manual])["state"] == "SUCCESS"
            assert started(manual) != before[manual]
            assert (ENGINE / "submissions.txt").read_text().splitlines() == [targets[direct], targets[manual]]

            logs = [row for file in EXECUTION_LOG.glob("*.jsonl") for row in file.read_text().splitlines()]
            if any(code in row for row in logs):
                pytest.fail("short code leaked into execution logs")
            records = [json.loads(row) for row in logs]
            completed = [row for row in records if row["phase"] == "result"]
            assert {row["request_id"] for row in completed} == set(requests.values())
            with sqlite3.connect("/var/lib/dss/authorization/local.sqlite3") as database:
                for target, approval_event, actor in ((direct, "approved", "p0admin"), (manual, "code_redeemed", "p0maint")):
                    events = database.execute("SELECT event,timestamp,actor FROM audit WHERE request=? ORDER BY id",
                                              (requests[target],)).fetchall()
                    by_event = {name: (timestamp, uid) for name, timestamp, uid in events}
                    assert by_event[approval_event][1] == pwd.getpwnam(actor).pw_uid
                    approved, observed, dispatched = (by_event[name][0] for name in
                                                       (approval_event, "approval_observed", "dispatch_started"))
                    assert approved <= observed <= dispatched <= approved + 2
    finally:
        shutil.rmtree(EXECUTION_LOG)
