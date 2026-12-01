"""Two-center retirement and late-message isolation on actual Linux Clients."""

import json

import pytest

from test_managed_tls import packaged_center
from test_managed_two_clients import CONTROL, WORKER, _EXECUTION_EVIDENCE, _policy, _wait, pytestmark, topology


PROBE = "/src/tests/e2e/managed_rebind_probe.py"
_OLD_NOTICES = """
import json, sys
from pathlib import Path
from dss_server.clients.registry import Machine
from dss_server.database.storage import Database
from dss_server.main import _center
db = Database(Path('/var/lib/dss-center/center.sqlite3'))
center = _center(db, Path('/etc/dss-center/pki'))
with db.write() as conn:
    print(json.dumps(center.approvals.notices(conn, Machine(sys.argv[1], 1))))
"""
_LOCAL_ISSUE = """
import json, re, sys
sys.path.insert(0, '/src/tests/e2e')
from test_ssh import ssh
reply = ssh('p0maint', f'sudo -n /opt/dss/bin/dss-admin approval generate-code {sys.argv[1]}', stdin='')
output = reply.stdout + reply.stderr
print(json.dumps({'status': reply.returncode, 'denied': 'AUTHORIZATION_UNAVAILABLE' in output,
                  'has_code': bool(re.search(r'Approval code: [0-9]{8}', output))}))
"""


@pytest.mark.parametrize("topology", [{"ingress_faults": True}], indirect=True)
def test_offline_unbind_recovery_and_old_center_messages_cannot_change_new_binding(topology):
    from run_tls_ingress import _docker

    old, workers, names, targets, calls, network = topology
    machine, target = workers["direct"], names["direct"]

    def execute(*args, value=None, check=True):
        return _docker("exec", "-i", machine, *args, value=value, check=check)

    def policy_command(*args, check=True):
        return execute("python3", "-m", "dss_client.admin.main", "server", *args, check=check)

    def status():
        return json.loads(policy_command("status").stdout)

    def probe(*args, value=None, check=True):
        result = execute("python3", PROBE, *args, value=value, check=check)
        return json.loads(result.stdout) if check else result

    def invoke_admin(action):
        def attempt():
            result = policy_command(action, check=False)
            if result.returncode and "another policy publication is running" in result.stderr:
                return None
            assert result.returncode == 0, result.stderr
            return json.loads(result.stdout)
        return _wait(attempt, f"admin {action} did not obtain the publication lock")

    def ssh(*args, check=True):
        return execute("python3", WORKER, "ssh", *args, check=check)

    def submit():
        pending = json.loads(ssh("docker", "restart", target).stdout)
        assert pending["status"] == "pending"
        return pending["request_id"]

    def local_result(request):
        return json.loads(ssh("approval", "result", request).stdout)["result"]

    def approve(center, request):
        code, response = center.administrator("POST", f"/requests/{request}/approve", {})
        assert code == 200 and response["state"] == "APPROVED"

    def request_state(center, request):
        code, data = center.administrator("GET", f"/requests/{request}")
        assert code == 200
        return data["state"]

    def started():
        return _docker("inspect", "--format", "{{.State.StartedAt}}", target).stdout.strip()

    old_version = _policy(old, machine, [target])
    _wait(lambda: status()["policy_version"] == old_version, "old center policy did not become active")
    old_started = started()
    lost = submit()
    result_path = f"/api/v1/requests/{lost}/result"
    old.rules(after=[f"/api/v1/requests/{lost}/consume"], before=[result_path, "/api/v1/audit/batch"])
    approve(old, lost)
    _wait(lambda: any(row["path"] == result_path and row["drop"] == "before" for row in old.observations()),
          "Linux Client did not retain an actual summary for the old binding")
    assert local_result(lost)["state"] == "UNKNOWN" and request_state(old, lost) == "CONSUMED"
    saved = probe("remember", lost)

    late = submit()
    _docker("network", "disconnect", network, old.ingress)
    assert status()["mode"] == "managed" and ssh("system", "uptime").returncode == 0
    local_issue = json.loads(execute("python3", "-c", _LOCAL_ISSUE, late).stdout)
    assert local_issue["status"] != 0 and local_issue["denied"] and not local_issue["has_code"]
    approve(old, late)
    [notice] = json.loads(_docker("exec", old.container, "python", "-c", _OLD_NOTICES, machine).stdout)
    assert notice["request_id"] == late and local_result(late)["state"] == "PENDING"

    def interrupt():
        result = probe("interrupt-unbind", check=False)
        if result.returncode != 77 and "another policy publication is running" in result.stderr:
            return False
        assert result.returncode == 77, result.stderr
        return True

    _wait(interrupt, "offline unbind did not reach its durable invalidation point")
    interrupted = status()
    assert interrupted["mode"] == "managed" and interrupted["phase"] == "retiring" and interrupted["paused"]
    old_pid = execute("cat", CONTROL + "/managed-ready").stdout
    execute("touch", CONTROL + "/managed-restart")
    _wait(lambda: (pid := execute("cat", CONTROL + "/managed-ready").stdout).isdigit() and pid != old_pid,
          "Broker did not restart during the incomplete offline transition")
    assert status()["phase"] == "retiring" and ssh("status", check=False).returncode != 0
    stand = invoke_admin("unregister")
    assert stand["mode"] == "standalone" and stand["authorization"] == "disabled" and stand["pending_retirements"] == 1
    assert ssh("system", "uptime").returncode == 0 and local_result(late)["state"] == "REVOKED"
    assert local_result(lost)["state"] == "UNKNOWN" and calls == [] and started() == old_started

    with packaged_center(network=network, ingress_faults=True, test_host="fixture-next-center") as new:
        assert (old.trust.tls_ca != new.trust.tls_ca and old.trust.machine_ca != new.trust.machine_ca
                and old.trust.policy_signer != new.trust.policy_signer)
        replacement = probe("register", value=json.dumps({"machine": machine, "token": new.issue(machine),
                                                         "trust": {**new.trust.as_data(), "url": new.client_url}}))
        assert replacement["machine"] == saved["machine"] and replacement["generation"] == saved["generation"] == 1
        assert replacement["serial"] != saved["serial"] and replacement["local"] > saved["local"]
        assert status()["pending_retirements"] == 1
        assert _policy(new, machine, [target]) == old_version
        _wait(lambda: status()["policy_version"] == old_version, "new center policy did not become active")
        active = probe("binding")
        fresh, untouched = submit(), submit()
        new.rules(approval_notices=[notice, {**notice, "request_id": untouched}])
        _wait(lambda: any({late, untouched} <= set(row.get("notices", ())) and row["status"] == 200 for row in new.observations()),
              "authenticated new-center polling did not carry the exact old notice")
        assert probe("binding") == active and local_result(late)["state"] == "REVOKED"
        assert local_result(untouched)["state"] == "PENDING" and calls == [] and started() == old_started

        old.rules()
        _docker("network", "connect", "--alias", old.test_host, network, old.ingress)
        _wait(lambda: status()["pending_retirements"] == 0, "old center retirement receipt did not clear the old event")
        rejected = probe("results-and-receipt")
        assert rejected["receipt"] == saved["serial"] and probe("binding") == active
        assert rejected["old_result_at_new"] == rejected["old_batch_at_new"] == {"code": "REQUEST_NOT_FOUND", "status": 404}
        assert rejected["retired_result_at_old"] == {"code": "MACHINE_IDENTITY_DENIED", "status": 401}
        assert rejected["old_retirement_at_new"] == {"code": "RETIREMENT_PROOF_DENIED", "status": 401}
        assert rejected["old_identity_at_new"]["status"] in (400, 401, 403)
        assert request_state(old, late) == "REVOKED" and request_state(old, lost) == "CONSUMED"
        assert request_state(new, fresh) == "PENDING" and local_result(late)["state"] == "REVOKED"
        evidence = json.loads(execute("python3", "-c", _EXECUTION_EVIDENCE, late).stdout)
        assert not evidence["records"] and not {"dispatch_started", "submitted"}.intersection(kind for kind, _ in evidence["visits"])

        assert notice["grant_expires_at"] > new.clock_ns() // 1_000_000_000 and status()["lease_expires_at"] > notice["grant_expires_at"]
        approve(new, fresh)
        _wait(lambda: request_state(new, fresh) == "SUCCESS", "new binding could not complete its own request")
        assert notice["grant_expires_at"] > new.clock_ns() // 1_000_000_000
        assert any(row.get("notices") == [late, untouched, fresh] and row["status"] == 200 for row in new.observations())
        assert local_result(untouched)["state"] == "PENDING" and request_state(new, untouched) == "PENDING"
        untouched_evidence = json.loads(execute("python3", "-c", _EXECUTION_EVIDENCE, untouched).stdout)
        assert not untouched_evidence["records"] and not {"remote_approved", "dispatch_started"}.intersection(
            kind for kind, _ in untouched_evidence["visits"])
        assert local_result(fresh)["state"] == "SUCCESS" and probe("binding") == active
        assert calls == [targets[target]] and started() != old_started
