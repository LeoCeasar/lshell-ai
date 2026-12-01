"""Managed Web approval through two independent Linux Clients and real SSH."""

from contextlib import ExitStack
import json
import os
import re
import secrets
import subprocess
from threading import Event, Thread
from time import monotonic, sleep

import pytest


WORKER = "/src/tests/e2e/managed_client_worker.py"
CONTROL = "/run/dss-p0"

pytestmark = pytest.mark.skipif(
    not os.environ.get("DSS_T09_CLIENT_IMAGE") or os.environ.get("DSS_P0_FIXTURE") == "1",
    reason="set DSS_T09_CLIENT_IMAGE on a Docker host to run the dual Linux Client matrix",
)


def _wait(observe, message, *, timeout=15, interval=.1):
    deadline = monotonic() + timeout
    while monotonic() < deadline:
        result = observe()
        if result:
            return result
        sleep(interval)
    pytest.fail(message)


def _relay(command, container, label, targets, stack, *, restart_barrier=None):
    from run_tls_ingress import _docker

    names = {target: name for name, target in targets.items()}
    calls = []

    def dispatch(value):
        if (not isinstance(value, dict) or set(value) != {"id", "method"}
                or not isinstance(target := value["id"], str) or target not in names
                or value["method"] not in ("GET", "POST")):
            return 403, ""
        checked = _docker("inspect", "--type", "container", target, check=False)
        if checked.returncode:
            return 502, ""
        [actual] = json.loads(checked.stdout)
        if (actual["Id"] != target or actual["Name"] != "/" + names[target]
                or actual["Config"]["Labels"].get("org.dss.fixture") != label):
            return 403, ""
        if value["method"] == "GET":
            state = {key: actual["State"][key] for key in ("StartedAt", "Status", "Running")}
            return 200, json.dumps({"Id": target, "Name": actual["Name"], "State": state})
        calls.append(target)
        restarted = _docker("restart", "--time", "5", target, check=False)
        if restarted.returncode == 0 and restart_barrier is not None:
            observed, resume = restart_barrier
            observed.set()
            if not resume.wait(18):
                return 502, ""
        return (502 if restarted.returncode else 204), ""

    process = subprocess.Popen(["docker", *command], text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE)

    def serve():
        try:
            while line := process.stdout.readline(512):
                if not line.endswith("\n"):
                    return
                try:
                    status, body = dispatch(json.loads(line))
                except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError):
                    status, body = 502, ""
                process.stdin.write(json.dumps({"status": status, "body": body}) + "\n")
                process.stdin.flush()
        except (BrokenPipeError, OSError):
            return

    thread = Thread(target=serve, name="dss-fixture-engine-relay", daemon=True)

    def close():
        ownership = _docker("inspect", "--type", "container", "--format",
                            '{{index .Config.Labels "org.dss.fixture"}}', container, check=False)
        if ownership.returncode == 0 and ownership.stdout.strip() == label:
            _docker("rm", "-f", container, check=False)
        try:
            process.wait(timeout=5)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)
            thread.join(timeout=5)
            process.stdin.close()
            process.stdout.close()
        assert not thread.is_alive(), "fixture Engine relay did not stop"

    stack.callback(close)
    thread.start()
    return calls


@pytest.fixture
def topology(request):
    from run_tls_ingress import _docker
    from run_web_ingress import BOOTSTRAP_WEB
    from test_managed_tls import packaged_center

    options = getattr(request, "param", {})
    image = os.environ["DSS_T09_CLIENT_IMAGE"]
    prefix = "dss-t09-" + secrets.token_hex(5)
    label = "org.dss.fixture=" + prefix
    network, volume, proxy = (f"{prefix}-{part}" for part in ("network", "socket", "engine"))
    mount = f"type=volume,source={volume},target=/run/dss-engine"
    names = {style: f"{prefix}-{style}" for style in ("direct", "manual")}
    workers = {style: f"{name}-client" for style, name in names.items()}

    def remove():
        members = _docker("ps", "-aq", "--filter", "label=" + label, check=False).stdout.split()
        if members:
            _docker("rm", "-f", *members, check=False)
        for resource, name in (("volume", volume), ("network", network)):
            owner = _docker(resource, "inspect", "--format", '{{index .Labels "org.dss.fixture"}}', name, check=False)
            if owner.returncode == 0 and owner.stdout.strip() == prefix:
                _docker(resource, "rm", name, check=False)

    with ExitStack() as stack:
        stack.callback(remove)
        subnet = os.environ.get("DSS_T09_SUBNET")
        address = ["--subnet", subnet] if subnet else []
        created = _docker("network", "create", "--internal", "--label", label, *address, network, check=False)
        assert created.returncode == 0, created.stderr
        center = stack.enter_context(packaged_center(network=network, bootstrap_script=BOOTSTRAP_WEB,
                                                    ingress_faults=options.get("ingress_faults", False),
                                                    lease_seconds=options.get("lease_seconds")))
        _docker("volume", "create", "--label", label, volume)
        targets = {}
        for name in names.values():
            target = _docker("create", "--network", "none", "--label", label, "--name", name,
                             "--entrypoint", "/usr/bin/sleep", image, "600").stdout.strip()
            targets[name] = target
            _docker("start", target)
        restart_barrier = None
        if options.get("hold_restart_ack", False):
            center.restart_observed = Event()
            center.release_restart = Event()
            restart_barrier = center.restart_observed, center.release_restart
        calls = _relay(["run", "-i", "--network", "none", "--label", label, "--name", proxy, "--mount", mount,
                        "--env", "DSS_RESTART_TARGETS=" + json.dumps(targets), "--entrypoint", "/usr/bin/python3", image,
                        "/src/tests/e2e/restart_engine_proxy.py", "--mediated"], proxy, prefix, targets, stack,
                       restart_barrier=restart_barrier)
        _wait(lambda: not _docker("exec", proxy, "test", "-S", "/run/dss-engine/docker.sock", check=False).returncode,
              "isolated Engine proxy did not become ready")

        def provision(style):
            worker = workers[style]
            restartable = options.get("restartable", False)
            entry = ["--entrypoint", "/bin/sh"] if restartable else []
            command = ["/src/tests/e2e/restart_managed_ssh.sh"] if restartable else ["sleep", "600"]
            _docker("run", "-d", "--init", "--network", network, "--label", label, "--name", worker,
                    "--mount", mount + ",readonly",
                    "--env", "DSS_P0_FIXTURE=1", *entry, image, *command)
            trust = {**center.trust.as_data(), "url": center.client_url}
            diagnostics = [] if restartable and style == "manual" else ["system.uptime"]
            allowed_targets = list(names.values()) if options.get("shared_targets", False) else [names[style]]
            setup = json.dumps({"machine_id": worker, "target": names[style], "trust": trust, "token": center.issue(worker),
                                "diagnostics": diagnostics, "targets": allowed_targets,
                                "trace_dispatch": options.get("hold_restart_ack", False)})
            _wait(lambda: not _docker("exec", worker, "test", "-f", CONTROL + "/sshd.pid", check=False).returncode,
                  "isolated OpenSSH did not become ready")
            _docker("exec", "-i", worker, "sh", "-c",
                    f"umask 077; cat >{CONTROL}/managed-setup.json", value=setup)
            _docker("exec", "-d", worker, "sh", "-c", f"python3 -m pytest -q {WORKER} >{CONTROL}/managed.log 2>&1; "
                    f"printf '%s' $? >{CONTROL}/managed-exit")

            def ready():
                early = _docker("exec", worker, "test", "-e", CONTROL + "/managed-exit", check=False)
                if early.returncode == 0:
                    pytest.fail(_docker("exec", worker, "cat", CONTROL + "/managed.log").stdout)
                return not _docker("exec", worker, "test", "-e", CONTROL + "/managed-ready", check=False).returncode

            _wait(ready, "Linux managed Client did not become ready")

        for style in names:
            provision(style)
        yield center, workers, names, targets, calls, network
        for worker in workers.values():
            _docker("exec", worker, "touch", CONTROL + "/managed-stop")
        for worker in workers.values():
            _wait(lambda: not _docker("exec", worker, "test", "-e", CONTROL + "/managed-exit", check=False).returncode,
                  "Linux managed Client did not stop cleanly")
            assert _docker("exec", worker, "cat", CONTROL + "/managed-exit").stdout == "0", _docker(
                "exec", worker, "cat", CONTROL + "/managed.log").stdout


def _policy(center, worker, allowed, *, previous=1, online=False, memory=False):
    draft = {"machine_id": worker, "expected_binding_generation": 1, "expected_version": previous,
             "policy": {"version": 2, "default_action": "deny", "permissions": {
                 "docker.restart": {"decision": "approval", "constraints": {"containers": sorted(allowed)}},
                 "system.uptime": {"decision": "allow", "requires_online": online},
             }}}
    if memory:
        draft["policy"]["permissions"]["system.memory"] = {"decision": "allow"}
    code, applied = center.administrator("PUT", "/policies", draft)
    if previous == 1:
        assert code == 409
    if code == 409:
        assert applied["code"] == "POLICY_CONFIRMATION_REQUIRED"
        draft["confirmation_digest"] = applied["details"]["confirmation_digest"]
        code, applied = center.administrator("PUT", "/policies", draft)
    assert code == 200
    return applied["document"]["policy_version"]


def _web_approve(page, factors, request, verb):
    page.get_by_role("row").filter(has_text=request).get_by_role("button", name="查看详情").click()
    page.get_by_role("button", name=verb, exact=True).click()
    page.get_by_role("checkbox", name="我已核对该申请和目标资源。").check()
    page.get_by_role("dialog").get_by_label("验证器动态码").fill(factors.next())
    page.get_by_role("button", name="确认" + verb).click()


def _web_session(browser, center, factors, machine):
    from playwright.sync_api import expect
    from run_web_ingress import PASSWORD

    # Python and both Clients verify the pinned TLS CA. Chromium isolates its exception to this fixture context.
    page = browser.new_page(ignore_https_errors=True)
    page.goto(center.trust.url)
    page.get_by_label("管理员账号").fill("tester")
    page.get_by_label("密码", exact=True).fill(PASSWORD)
    page.get_by_label("验证器动态码").fill(factors.next())
    page.get_by_role("button", name="登录", exact=True).click()
    expect(page.get_by_text(machine, exact=True)).to_be_visible()
    return page


_EXECUTION_EVIDENCE = """
import json, sqlite3, sys
from pathlib import Path
request = sys.argv[1]
with sqlite3.connect('file:/var/lib/dss/authorization/local.sqlite3?mode=ro', uri=True) as db:
    visits = db.execute('SELECT event,timestamp FROM audit WHERE request=? ORDER BY id', (request,)).fetchall()
records = []
for file in sorted(Path('/var/log/dss/broker').glob('*.jsonl')):
    for line in file.read_text().splitlines():
        row = json.loads(line)
        if row['request_id'] == request:
            records.append(row)
print(json.dumps({'visits': visits, 'records': records}))
"""


@pytest.mark.parametrize("topology", [{"ingress_faults": True}], indirect=True)
def test_managed_https_loss_retains_consumption_and_result_without_replaying(topology):
    from run_tls_ingress import _docker

    center, workers, names, targets, calls, network = topology
    batch = "/api/v1/audit/batch"
    fields = {"event_id", "request_id", "state", "elapsed_ms", "error_code", "log_missing"}

    def execute(style, *args):
        return _docker("exec", workers[style], *args).stdout

    def ssh(style, *args):
        return json.loads(execute(style, "python3", WORKER, "ssh", *args))

    def submit(style):
        response = ssh(style, "docker", "restart", names[style])
        assert response["status"] == "pending"
        return response["request_id"]

    def approve(request):
        status, response = center.administrator("POST", f"/requests/{request}/approve", {})
        assert status == 200 and response["state"] == "APPROVED"

    def remote_result(request):
        status, response = center.administrator("GET", f"/requests/{request}")
        assert status == 200
        return response["result"]

    def events(request):
        status, response = center.administrator("GET", "/audit")
        assert status == 200
        return [row for row in response["events"] if row["request_id"] == request]

    def report(rows, path, request, dropped):
        return next((row for row in rows if row["path"] == path and row["drop"] == dropped
                     and any(item["request_id"] == request for item in row.get("summaries", ()))), None)

    def net(style, verb):
        _docker("network", verb, network, workers[style])

    def restart(style):
        ready = CONTROL + "/managed-ready"
        before = execute(style, "cat", ready)
        execute(style, "touch", CONTROL + "/managed-restart")
        _wait(lambda: (pid := execute(style, "cat", ready)).isdigit() and pid != before,
              "Broker did not reopen its sockets under a new process")

    def outbox(style, request):
        statement = """
import json, sqlite3, sys
with sqlite3.connect('file:/var/lib/dss/authorization/local.sqlite3?mode=ro', uri=True) as db:
    row = db.execute('SELECT summary_closed, payload, disposition FROM remote_requests LEFT JOIN remote_outbox USING(request_id) '
                     'WHERE request_id=?', (sys.argv[1],)).fetchone()
print(json.dumps([row[0], json.loads(row[1]) if row[1] else None, row[2]]))
"""
        return json.loads(execute(style, "python3", "-c", statement, request))

    def started(style):
        return _docker("inspect", "--format", "{{.State.StartedAt}}", names[style]).stdout.strip()

    for style, worker in workers.items():
        version = _policy(center, worker, [names[style]])
        _wait(lambda: json.loads(execute(style, "python3", "-m", "dss_client.admin.main", "server", "status"))[
            "policy_version"] == version, "Client did not apply the signed policy")

    unconfirmed = submit("direct")
    consume_path = f"/api/v1/requests/{unconfirmed}/consume"
    before_consume = started("direct")
    center.rules(after=[consume_path])
    approve(unconfirmed)
    committed = _wait(lambda: next((row for row in center.observations() if row["path"] == consume_path), None),
                      "fixture did not intercept the consumption transaction")
    assert (committed["status"], committed["state"], committed["drop"]) == (200, "CONSUMED", "after")
    _wait(lambda: f"POST {consume_path} 444" in center.closed_connections(), "TLS ingress did not close the consumption reply")
    _wait(lambda: ssh("direct", "approval", "result", unconfirmed)["result"]["state"] == "UNKNOWN",
          "Linux Broker did not retain uncertain consumption")
    _wait(lambda: outbox("direct", unconfirmed) == [1, None, None], "unknown result was not acknowledged")
    assert remote_result(unconfirmed)["state"] == "UNKNOWN"
    stale = submit("direct")
    net("direct", "disconnect")
    restart("direct")
    assert ssh("direct", "approval", "result", unconfirmed)["result"]["state"] == "UNKNOWN"
    approve(stale)
    assert sum(row["action"] == "grant_consumed" for row in events(unconfirmed)) == 1
    assert not calls and started("direct") == before_consume

    completed = submit("manual")
    result_path = f"/api/v1/requests/{completed}/result"
    before_restart = started("manual")
    center.rules(before=[batch], after=[result_path])
    approve(completed)
    received = _wait(lambda: report(center.observations(), result_path, completed, "after"),
                     "fixture did not intercept the committed status summary")
    assert received["status"] == 200
    _wait(lambda: f"POST {result_path} 444" in center.closed_connections(), "TLS ingress did not close the result reply")
    retained = outbox("manual", completed)
    assert retained[0] == 0 and retained[2] == "retry" and set(retained[1]) == fields
    event_id = retained[1]["event_id"]
    [envelope] = received["summaries"]
    assert envelope == {"request_id": completed, "event_id": event_id, "keys": sorted(fields)}
    assert remote_result(completed)["state"] == "SUCCESS"
    _wait(lambda: report(center.observations(), batch, completed, "before"), "retry did not encounter the blocked ingress")
    assert "center status delivery deferred" in execute("manual", "cat", CONTROL + "/managed-broker.log")
    net("manual", "disconnect")
    try:
        restart("manual")
        assert outbox("manual", completed) == retained
        local_result = ssh("manual", "approval", "result", completed)["result"]
        assert local_result["state"] == "SUCCESS" and not local_result["output_log_missing"]
        disk = json.loads(execute("manual", "python3", "-c", _EXECUTION_EVIDENCE, completed))["records"]
        assert [row["phase"] for row in disk] == ["preflight", "result"]
        assert disk[-1]["argv"] == ["docker.restart", targets[names["manual"]]] and disk[-1]["exit_code"] == 0
    finally:
        center.rules()
        net("manual", "connect")
    resent = _wait(lambda: report(center.observations(), batch, completed, None),
                   "persisted execution summary was not retried after reconnect")
    assert resent["status"] == 200 and resent["summaries"] == [envelope] and resent["duplicates"] == [event_id]
    _wait(lambda: outbox("manual", completed) == [1, None, None], "duplicate receipt did not close the outbox row")
    assert sum(row["action"] == "execution_summary" for row in events(completed)) == 1
    assert calls == [targets[names["manual"]]] and started("manual") != before_restart

    cooling = submit("manual")
    net("manual", "disconnect")
    try:
        approve(cooling)
        [approved] = [row["timestamp"] for row in events(cooling) if row["action"] == "approved"]
        assert ssh("manual", "approval", "result", cooling)["result"]["state"] == "PENDING"
    finally:
        reconnect = center.clock_ns()
        net("manual", "connect")
    notice = _wait(lambda: next((row for row in center.observations() if cooling in row.get("notices", ())), None),
                   "approval poll did not receive the outstanding notification")
    assert notice["status"] == 200 and 0 <= notice["time_ns"] - reconnect < 5_000_000_000
    _wait(lambda: ssh("manual", "approval", "result", cooling)["result"]["state"] == "FAILED",
          "reconnected Client did not immediately attempt the cooling resource")
    outcome = ssh("manual", "approval", "result", cooling)["result"]
    assert outcome["reason"] == "RESOURCE_COOLDOWN"
    proof = json.loads(execute("manual", "python3", "-c", _EXECUTION_EVIDENCE, cooling))
    [observed] = [stamp for kind, stamp in proof["visits"] if kind == "approval_observed"]
    [dispatched] = [stamp for kind, stamp in proof["visits"] if kind == "dispatch_started"]
    assert approved <= observed <= dispatched and 0 <= dispatched - reconnect // 1_000_000_000 <= 4
    assert all(row["path"] != f"/api/v1/requests/{cooling}/consume" for row in center.observations())
    assert calls == [targets[names["manual"]]] and started("direct") == before_consume
    assert sum(row["action"] == "grant_consumed" for row in events(unconfirmed)) == 1
    assert ssh("direct", "approval", "result", unconfirmed)["result"]["state"] == "UNKNOWN"
    print(f"reconnected approval: approved={approved}, observed={observed}, dispatched={dispatched} (UTC seconds), "
          f"notice after {(notice['time_ns'] - reconnect) // 1_000_000} ms")

    def expired_at_center():
        status, response = center.administrator("GET", f"/requests/{stale}")
        assert status == 200
        return response["state"] == "EXPIRED"

    # Leave the first Client offline past the actual grant expiration while the other Client completes its flow.
    _wait(expired_at_center, "offline grant did not expire at the center", timeout=130, interval=1)
    assert ssh("direct", "approval", "result", stale)["result"]["state"] == "PENDING"
    net("direct", "connect")
    _wait(lambda: ssh("direct", "approval", "result", stale)["result"]["state"] == "EXPIRED",
          "recovered Client did not observe the expired request")
    stale_proof = json.loads(execute("direct", "python3", "-c", _EXECUTION_EVIDENCE, stale))
    assert not stale_proof["records"] and {kind for kind, _ in stale_proof["visits"]}.isdisjoint({
        "approval_observed", "dispatch_started", "submitted",
    })
    assert all(stale not in row.get("notices", ()) and row["path"] != f"/api/v1/requests/{stale}/consume"
               for row in center.observations())
    assert calls == [targets[names["manual"]]] and started("direct") == before_consume


def test_web_approval_and_private_short_code_submit_once_across_two_linux_clients(topology):
    from playwright.sync_api import expect, sync_playwright
    from run_tls_ingress import _docker
    from run_web_ingress import Otp

    center, workers, names, targets, calls, network = topology

    def ssh(style, *args, check=True):
        return _docker("exec", workers[style], "python3", WORKER, "ssh", *args, check=check)

    def started():
        return {style: _docker("inspect", "--format", "{{.State.StartedAt}}", name).stdout.strip()
                for style, name in names.items()}

    def status(style):
        return admin(style, "status")

    def admin(style, verb):
        result = _docker("exec", workers[style], "python3", "-m", "dss_client.admin.main", "server", verb)
        return json.loads(result.stdout)

    def successful(style, request):
        local = json.loads(ssh(style, "approval", "result", request).stdout)["result"]
        code, remote = center.administrator("GET", "/requests/" + request)
        assert code == 200
        if local["state"] != "SUCCESS" or local["output_log_missing"] or remote["state"] != "SUCCESS":
            return False
        summary = remote["result"]
        assert set(summary) == {"state", "elapsed_ms", "error_code", "log_missing", "recorded_at"}
        assert summary["state"] == "SUCCESS" and summary["error_code"] is None and not summary["log_missing"]
        return True

    def audit_events(request):
        status_code, response = center.administrator("GET", "/audit")
        assert status_code == 200
        return [row for row in response["events"] if row["request_id"] == request]

    def local_evidence(style, request):
        return json.loads(_docker("exec", workers[style], "python3", "-c", _EXECUTION_EVIDENCE, request).stdout)

    for style, worker in workers.items():
        initial = status(style)
        assert (initial["mode"], initial["machine_id"], initial["policy_version"]) == ("managed", worker, 1)
        version = _policy(center, worker, names.values())
        _wait(lambda: status(style)["policy_version"] == version, "background sync did not apply the center policy")

    before = started()
    requests = {}
    for style, other in (("direct", "manual"), ("manual", "direct")):
        blocked = ssh(style, "docker", "restart", names[other], check=False)
        assert blocked.returncode != 0 and json.loads(blocked.stdout)["code"] == "POLICY_DENIED"
        response = json.loads(ssh(style, "docker", "restart", names[style]).stdout)
        assert response["status"] == "pending"
        requests[style] = response["request_id"]
    for style, other in (("direct", "manual"), ("manual", "direct")):
        denied = ssh(style, "approval", "status", requests[other], check=False)
        assert denied.returncode != 0 and json.loads(denied.stdout)["code"] == "REQUEST_NOT_FOUND"
    assert started() == before and calls == []

    factors = Otp()
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=os.environ.get("DSS_T09_BROWSER"), headless=True)
        page = _web_session(browser, center, factors, workers["manual"])
        page.get_by_role("button", name="待审批").click()
        _web_approve(page, factors, requests["direct"], "直接授权执行")
        expect(page.get_by_role("status").filter(has_text=requests["direct"] + " · 已批准")).to_be_visible()
        _wait(lambda: successful("direct", requests["direct"]), "web approval did not reach Linux execution and center result")
        assert started()["direct"] != before["direct"] and started()["manual"] == before["manual"]
        assert calls == [targets[names["direct"]]]

        _web_approve(page, factors, requests["manual"], "生成一次性密码")
        output = page.locator("dialog output")
        expect(output).to_have_text(re.compile(r"^[0-9]{8}$"))
        code = output.inner_text()
        page.get_by_role("button", name="关闭", exact=True).click()
        issued = next(row for row in audit_events(requests["manual"]) if row["action"] == "code_issued")

        def heartbeat_after_issuance():
            machines = page.evaluate("async () => (await (await fetch('/management/machines')).json()).machines")
            return any(row["machine_id"] == workers["manual"] and row["last_seen"] > issued["timestamp"] for row in machines)

        _wait(heartbeat_after_issuance, "manual Client did not contact the center after code issuance")
        status_code, waiting = center.administrator("GET", "/requests/" + requests["manual"])
        assert status_code == 200 and waiting["state"] == "CODE_ISSUED" and waiting["result"] is None
        waiting_evidence = local_evidence("manual", requests["manual"])
        assert not waiting_evidence["records"]
        assert {kind for kind, _ in waiting_evidence["visits"]}.isdisjoint({"approval_observed", "dispatch_started"})
        assert started()["manual"] == before["manual"] and len(calls) == 1
        wrong = _docker("exec", "-i", workers["direct"], "python3", WORKER, "redeem", requests["manual"],
                        value=code, check=False)
        assert wrong.returncode != 0
        redeemed = _docker("exec", "-i", workers["manual"], "python3", WORKER, "redeem", requests["manual"], value=code)
        _wait(lambda: successful("manual", requests["manual"]), "redeemed short code did not reach Linux and center result")
        assert started()["manual"] != before["manual"]
        assert calls == [targets[names["direct"]], targets[names["manual"]]]
        replay = _docker("exec", "-i", workers["manual"], "python3", WORKER, "redeem", requests["manual"],
                         value=code, check=False)
        assert replay.returncode != 0
        if any(code in result.stdout or code in result.stderr for result in (wrong, redeemed, replay)):
            pytest.fail("terminal input appeared in a response")
        assert calls == [targets[names["direct"]], targets[names["manual"]]]
        browser.close()

    for style, event in (("direct", "approved"), ("manual", "code_redeemed")):
        request = requests[style]
        events = audit_events(request)
        requester_uid = int(_docker("exec", workers[style], "id", "-u", "devops").stdout)
        full_id = targets[names[style]]
        assert all(row["machine_id"] == workers[style] and row["generation"] == 1 for row in events)
        assert all(row["request_context"] == {"requester_uid": requester_uid, "operation": "docker.restart",
                   "parameters": {"container": names[style]}, "resource_id": full_id, "policy_generation": 2}
                   for row in events)
        [grant] = [row for row in events if row["action"] == "grant_consumed"]
        [summary] = [row for row in events if row["action"] == "execution_summary"]
        [decision] = [row for row in events if row["action"] == event]
        assert grant["actor_type"] == summary["actor_type"] == "machine" and summary["details"] == {"state": "SUCCESS"}
        if style == "direct":
            assert decision["actor_type"] == issued["actor_type"] == "administrator" and decision["actor"] == issued["actor"]
        else:
            maintainer_uid = _docker("exec", workers[style], "id", "-u", "p0maint").stdout.strip()
            assert decision["actor_type"] == "reported_local_admin" and decision["actor"] == maintainer_uid
        audit_json = json.dumps(events)
        if code in audit_json or any(field in audit_json for field in ('"stdout"', '"stderr"')):
            pytest.fail("center audit exposed execution output or a terminal secret")

        evidence = local_evidence(style, request)
        phases = [row["phase"] for row in evidence["records"]]
        assert phases == ["preflight", "result"]
        result = evidence["records"][-1]
        assert result["exit_code"] == 0 and result["uid"] == requester_uid and result["argv"] == ["docker.restart", full_id]
        observed = [stamp for kind, stamp in evidence["visits"] if kind == "approval_observed"]
        dispatched = [stamp for kind, stamp in evidence["visits"] if kind == "dispatch_started"]
        assert len(observed) == len(dispatched) == 1
        approved = decision["timestamp"]
        assert approved <= observed[0] <= dispatched[0] and dispatched[0] - approved <= 4
        print(f"{style}: approval={approved}, observed={observed[0]}, dispatched={dispatched[0]} (UTC seconds)")

    # Both Linux Clients had the same central target set. Now give one an online-only
    # rule and disconnect only its network interface while keeping the center healthy.
    online_version = _policy(center, workers["direct"], names.values(), previous=2, online=True)
    _wait(lambda: status("direct")["policy_version"] == online_version, "online-only query policy did not apply")
    assert ssh("direct", "system", "uptime").returncode == 0
    _docker("network", "disconnect", network, workers["direct"])
    assert ssh("direct", "system", "uptime", check=False).returncode != 0
    assert ssh("manual", "system", "uptime").returncode == 0
    assert status("direct")["mode"] == "managed" and status("direct")["policy_version"] == online_version
    recovered = _policy(center, workers["direct"], [names["direct"]], previous=online_version)
    _docker("network", "connect", network, workers["direct"])
    _wait(lambda: status("direct")["policy_version"] == recovered, "signed policy did not recover after reconnect")
    assert ssh("direct", "system", "uptime").returncode == 0

    _docker("network", "disconnect", network, workers["manual"])
    assert status("manual")["mode"] == "managed"
    assert ssh("manual", "system", "uptime").returncode == 0
    standalone = admin("manual", "unregister")
    assert standalone["mode"] == "standalone" and standalone["pending_retirements"] == 1
    assert ssh("manual", "system", "uptime").returncode == 0
    _docker("network", "connect", network, workers["manual"])
    _wait(lambda: status("manual")["pending_retirements"] == 0, "explicit unbind was not acknowledged after reconnect")
    assert status("manual")["mode"] == "standalone" and status("direct")["mode"] == "managed"
    assert calls == [targets[names["direct"]], targets[names["manual"]]]


def test_group_publish_and_rollback_converge_with_different_local_boundaries(topology):
    from playwright.sync_api import sync_playwright
    from run_tls_ingress import _docker
    from run_web_ingress import Otp

    center, workers, names, _targets, calls, network = topology
    factors = Otp()
    group = "fixture-group"

    def ssh(style, *args, check=True):
        return _docker("exec", workers[style], "python3", WORKER, "ssh", *args, check=check)

    def policy_status(style):
        raw = _docker("exec", workers[style], "python3", "-m", "dss_client.admin.main", "server", "status").stdout
        return json.loads(raw)

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=os.environ.get("DSS_T09_BROWSER"), headless=True)
        page = _web_session(browser, center, factors, workers["direct"])

        def post(path, payload):
            status, result = page.evaluate("""async ({path, payload}) => {
                const session = await (await fetch('/management/session')).json();
                const response = await fetch('/management/policy/' + path, {method: 'POST',
                    headers: {'Content-Type': 'application/json', 'X-DSS-CSRF': session.csrf},
                    body: JSON.stringify(payload)});
                return [response.status, await response.json()];
            }""", {"path": path, "payload": payload})
            assert status == 200, result
            return result

        def publish(candidate, machines, *, step_up=False):
            preview = post("preview", {"candidate": candidate})
            assert {row["machine_id"] for row in preview["machines"]} == set(machines)
            assert preview["requires_otp"] is step_up
            body = {"candidate": candidate, "confirmation": preview["digest"]}
            if step_up:
                body["otp"] = factors.next()
            released = post("publish", body)
            assert set(released["versions"]) == set(machines)
            return released

        def applied(versions):
            def confirmed():
                machines = page.evaluate("async () => (await (await fetch('/management/machines')).json()).machines")
                received = {row["machine_id"]: row for row in machines if row["machine_id"] in versions}
                return received.keys() == versions.keys() and all(
                    row["group"] == group and row["published_version"] == row["confirmed_version"] == versions[worker]
                    and row["application_state"] == "applied" for worker, row in received.items())

            _wait(confirmed, "center did not receive both Linux application receipts")
            for style, worker in workers.items():
                if worker in versions:
                    assert policy_status(style)["policy_version"] == versions[worker]

        def group_edit(changes, machines, *, step_up=False):
            return publish({"scope": "group", "target": group, "action": "edit", "changes": changes}, machines, step_up=step_up)

        assert group_edit({}, []) == {"group_version": 1, "versions": {}}
        for worker in workers.values():
            joined = publish({"scope": "machine", "target": worker, "action": "edit", "changes": {}, "group": group}, [worker])
            applied(joined["versions"])

        enabled = group_edit({"system.uptime": {"decision": "allow"}, "docker.restart": {
            "decision": "approval", "constraints": {"containers": sorted(names.values())},
        }}, workers.values(), step_up=True)
        assert enabled["group_version"] == 2
        applied(enabled["versions"])
        for style, other in (("direct", "manual"), ("manual", "direct")):
            denied = ssh(style, "docker", "restart", names[other], check=False)
            assert denied.returncode != 0 and json.loads(denied.stdout)["code"] == "POLICY_DENIED"
            owned = ssh(style, "docker", "restart", names[style])
            assert json.loads(owned.stdout)["status"] == "pending"
            assert ssh(style, "system", "uptime").returncode == 0

        machine_rule = publish({"scope": "machine", "target": workers["direct"], "action": "edit", "changes": {
            "system.uptime": {"decision": "allow", "requires_online": True},
        }}, [workers["direct"]])
        applied(machine_rule["versions"])
        tightened = group_edit({"system.uptime": {"decision": "deny"}}, workers.values())
        applied(tightened["versions"])
        assert ssh("direct", "system", "uptime").returncode == 0
        assert ssh("manual", "system", "uptime", check=False).returncode != 0

        rollback = publish({"scope": "group", "target": group, "action": "rollback", "version": enabled["group_version"]},
                           workers.values(), step_up=True)
        assert rollback["group_version"] == 4
        assert all(rollback["versions"][worker] > version for worker, version in tightened["versions"].items())
        applied(rollback["versions"])
        assert ssh("direct", "system", "uptime").returncode == ssh("manual", "system", "uptime").returncode == 0
        _docker("network", "disconnect", network, workers["direct"])
        try:
            assert ssh("direct", "system", "uptime", check=False).returncode != 0
            assert ssh("manual", "system", "uptime").returncode == 0
        finally:
            _docker("network", "connect", network, workers["direct"])
        _wait(lambda: ssh("direct", "system", "uptime", check=False).returncode == 0,
              "single-machine online rule did not recover after the group rollback")
        assert calls == []
        browser.close()
