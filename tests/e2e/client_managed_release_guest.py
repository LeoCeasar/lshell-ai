"""Commands run inside the disposable, formally activated Managed release VM."""

import errno
import json
import os
from pathlib import Path
import select
import signal
import sqlite3
import subprocess
from time import monotonic, sleep, time
from urllib.error import HTTPError

# The harness configures networking and provides the isolated center credentials,
# target IDs, and verified SSH helpers before running this program.


def configure_engine_socket():
    units = Path("/etc/systemd/system")
    (units / "dss-fixture-engine.socket").write_text(
        "[Socket]\nListenStream=/run/docker.sock\nSocketMode=0600\n", encoding="ascii",
    )
    (units / "dss-fixture-engine.service").write_text(
        "[Service]\nExecStart=/usr/lib/systemd/systemd-socket-proxyd 10.0.2.101:9445\n", encoding="ascii",
    )
    run("systemctl", "daemon-reload")
    run("systemctl", "start", "dss-fixture-engine.socket")
    assert Path("/run/docker.sock").is_socket()


def center_admin(method, path, payload=None):
    body = json.dumps(payload).encode("ascii") if payload is not None else None
    request = Request(TRUST["url"] + "/api/v1" + path, data=body, method=method,
                      headers={"Content-Type": "application/json", "Authorization": "Bearer " + ADMIN_TOKEN})
    try:
        result = urlopen(request, context=context, timeout=15)
    except HTTPError as error:
        result = error
    with result:
        return result.status, json.load(result)


def register():
    config = {"version": 2, "allowed_capabilities": ["docker.restart"], "independent_diagnostics": [],
              "constraints": {"docker.restart": {"containers": sorted(TARGETS), "minimum_decision": "approval"}}}
    Path("/etc/dss/security.yaml").write_text(json.dumps(config), encoding="ascii")
    script = '''
import json, sys
from dss_client.admin.binding import BindingAdministrator
from dss_client.admin.policy import PolicyAdministrator
from dss_client.authorization.center import CenterTrust
params = json.load(sys.stdin)
policy = PolicyAdministrator()
policy.apply(policy.preview()["confirmation"])
manager = BindingAdministrator(policy)
result = manager.register(CenterTrust(**params["trust"]), params["machine"], params["token"], actor=0)
assert result["policy_acknowledged"] and result["binding_generation"] == 1
'''
    result = subprocess.run(
        ("/opt/dss/bin/python", "-I", "-B", "-c", script), text=True, capture_output=True, check=False, timeout=60,
        input=json.dumps({"trust": TRUST, "machine": MACHINE, "token": ENROLLMENT}),
    )
    assert result.returncode == 0, result.stderr


def wait_for(observe, explanation, *, timeout=55):
    deadline = monotonic() + timeout
    while monotonic() < deadline:
        if result := observe():
            return result
        sleep(.3)
    raise AssertionError(explanation)


def ssh_json(*arguments, status=0):
    result = run(*ssh_args("devops", "/opt/dss/bin/dssctl", *arguments), status=status)
    return json.loads(result.stdout)


def admin_status():
    return json.loads(run("/opt/dss/bin/dss-admin", "server", "status").stdout)


def publish(version, allowed):
    policy = {"machine_id": MACHINE, "expected_binding_generation": 1, "expected_version": version,
              "policy": {"version": 2, "default_action": "deny", "permissions": {
                  "docker.restart": {"decision": "approval", "constraints": {"containers": sorted(allowed)}},
              }}}
    status, response = center_admin("PUT", "/policies", policy)
    if status == 409:
        assert response["code"] == "POLICY_CONFIRMATION_REQUIRED"
        policy["confirmation_digest"] = response["details"]["confirmation_digest"]
        status, response = center_admin("PUT", "/policies", policy)
    assert status == 200, response
    next_version = response["document"]["policy_version"]
    assert next_version > version
    def applied_status():
        status = admin_status()
        return status if status["policy_version"] == next_version and not status["paused"] else None

    applied = wait_for(applied_status, f"the Broker did not apply center policy {next_version}")
    assert applied["binding_generation"] == 1 and applied["mode"] == "managed"

    def acknowledged():
        result = subprocess.run(("/opt/dss/bin/dss-admin", "server", "sync"), capture_output=True,
                                text=True, timeout=15, check=False)
        if result.returncode == 1 and "another policy publication is running" in result.stderr:
            return None
        assert result.returncode == 0, result.stderr
        return json.loads(result.stdout)

    report = wait_for(acknowledged, f"could not verify the center acknowledgement for policy {next_version}")
    assert report["policy_version"] == next_version and report["policy_acknowledged"]
    return applied


def submit(target):
    value = ssh_json("docker", "restart", target)
    assert value["status"] == "pending", value
    return value["request_id"]


def detail(identifier):
    status, value = center_admin("GET", f"/requests/{identifier}")
    assert status == 200, value
    return value


def check_result(identifier, expected):
    def ready():
        local = ssh_json("approval", "result", identifier)["result"]
        return local if local["state"] == expected else None

    wait_for(ready, f"SSH did not report {expected} for the request")


def approve(identifier):
    status, reply = center_admin("POST", f"/requests/{identifier}/approve", {})
    assert status == 200 and reply["state"] == "APPROVED", reply


def generate_code(identifier):
    status, reply = center_admin("POST", f"/requests/{identifier}/generate-code", {})
    assert status == 200 and reply["state"] == "CODE_ISSUED"
    return reply["code"], reply["expires_at"]


def redeem(identifier, code, *, error=None):
    pid, terminal = os.forkpty()
    if pid == 0:
        os.execv("/opt/dss/bin/dss-admin", ("dss-admin", "approval", "redeem", identifier))
    output = b""
    sent = False
    waited = False
    deadline = monotonic() + 25
    try:
        while monotonic() < deadline:
            if not select.select([terminal], [], [], 1)[0]:
                continue
            try:
                chunk = os.read(terminal, 4096)
            except OSError as failure:
                if failure.errno != errno.EIO:
                    raise
                break
            if not chunk:
                break
            output += chunk
            if not sent and b"Approval code:" in output:
                os.write(terminal, code.encode("ascii") + b"\n")
                sent = True
        assert monotonic() < deadline, "the administrator terminal timed out"
        status = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
        waited = True
        assert code.encode("ascii") not in output, "the administrator terminal echoed the credential"
        diagnostic = output.replace(code.encode("ascii"), b"[redacted]").decode("utf-8", errors="replace")
        assert sent and status == (1 if error else 0), diagnostic
        assert (error.encode("ascii") if error else b'"state": "APPROVED"') in output, diagnostic
    finally:
        os.close(terminal)
        if not waited:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            os.waitpid(pid, 0)


def application_version(expected):
    script = "from importlib.metadata import version; print(version('dss_client'))"
    assert run("/opt/dss/bin/python", "-I", "-B", "-c", script).stdout.strip() == expected
    status = ssh_json("status")["result"]
    assert status["mode"] == "managed" and status["policy_available"] is True


configure_engine_socket()
register()
initial = publish(1, TARGETS)
application_version("0.1.0")
source = submit(DIRECT)
approve(source)
check_result(source, "SUCCESS")
wait_for(lambda: (detail(source)["result"] or {}).get("state") == "SUCCESS", "missing center result before upgrade")
print("DSS_MANAGED_RELEASE_SOURCE_EXECUTED", flush=True)

run("/src/client/deploy/upgrade-client.sh", "--wheelhouse", "/candidate")
application_version("0.1.1")
check_result(source, "SUCCESS")
old = submit(DIRECT)
code, expiry = generate_code(old)
selected = publish(initial["policy_version"], [MANUAL])
check_result(old, "REVOKED")
assert time() < expiry
redeem(old, code, error="BINDING_CHANGED")
assert time() < expiry
assert ssh_json("docker", "restart", DIRECT, status=1)["code"] == "POLICY_DENIED"
print("DSS_MANAGED_RELEASE_CANDIDATE_TIGHTENED", flush=True)

run("/src/client/deploy/rollback-client.sh")
application_version("0.1.0")
assert admin_status() == selected
assert ssh_json("docker", "restart", DIRECT, status=1)["code"] == "POLICY_DENIED"
check_result(old, "REVOKED")
check_result(source, "SUCCESS")
redeem(old, code, error="BINDING_CHANGED")
current = submit(MANUAL)
current_code, _ = generate_code(current)
redeem(current, current_code)
check_result(current, "SUCCESS")
wait_for(lambda: (detail(current)["result"] or {}).get("state") == "SUCCESS", "missing center result after rollback")
redeem(current, current_code, error="CODE_UNAVAILABLE")
for identifier, expected in ((source, (403, "POLICY_DENIED")), (current, (409, "INVALID_REQUEST_STATE"))):
    response, reply = center_admin("POST", f"/requests/{identifier}/approve", {})
    assert (response, reply["code"]) == expected
    assert detail(identifier)["state"] == "SUCCESS"
assert detail(old)["state"] == "REVOKED" and detail(old)["result"] is None
status, audit = center_admin("GET", "/audit")
assert status == 200
consumptions = [row["request_id"] for row in reversed(audit["events"]) if row["action"] == "grant_consumed"]
assert consumptions == [source, current]
with sqlite3.connect("file:/var/lib/dss/authorization/local.sqlite3?mode=ro", uri=True) as db:
    assert {value for (value,) in db.execute("SELECT resource FROM submitted_resources")} == set(TARGETS.values())
    rows = db.execute("SELECT request FROM audit WHERE event='submitted' ORDER BY id").fetchall()
    assert rows == [(source,), (current,)]
assert run(*ssh_args("aiops", "id -un")).stdout.strip() == "aiops"
print("DSS_MANAGED_RELEASE_ROLLBACK_EXECUTED", flush=True)
