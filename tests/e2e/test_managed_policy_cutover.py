"""A signed policy cutover drains a submitted change and revokes an unused grant."""

import json

import pytest

from test_managed_two_clients import CONTROL, WORKER, _EXECUTION_EVIDENCE, _policy, _wait, pytestmark, topology


@pytest.mark.parametrize("topology", [{"ingress_faults": True, "hold_restart_ack": True, "shared_targets": True}], indirect=True)
@pytest.mark.parametrize("observed", [False, True])
def test_center_tightening_preserves_submitted_result_and_revokes_unused_grant(topology, observed):
    from run_tls_ingress import _docker

    center, workers, names, targets, calls, _network = topology
    worker, target, unused_target = workers["direct"], names["direct"], names["manual"]

    def run(*args, check=True):
        return _docker("exec", worker, *args, check=check)

    def ssh(*args, check=True):
        return run("python3", WORKER, "ssh", *args, check=check)

    def status():
        return json.loads(run("python3", "-m", "dss_client.admin.main", "server", "status").stdout)

    def submit(name):
        result = json.loads(ssh("docker", "restart", name).stdout)
        assert result["status"] == "pending"
        return result["request_id"]

    def approve(request):
        code, result = center.administrator("POST", f"/requests/{request}/approve", {})
        assert code == 200 and result["state"] == "APPROVED"

    def remote(request):
        code, result = center.administrator("GET", f"/requests/{request}")
        assert code == 200
        return result

    def started():
        return _docker("inspect", "--format", "{{.State.StartedAt}}", target).stdout.strip()

    def evidence(request):
        return json.loads(run("python3", "-c", _EXECUTION_EVIDENCE, request).stdout)

    version = _policy(center, worker, names.values())
    _wait(lambda: status()["policy_version"] == version, "Client did not apply the original signed policy")
    first, waiting = submit(target), submit(unused_target)
    waiting_consume = f"/api/v1/requests/{waiting}/consume"
    before = started()
    try:
        approve(first)
        assert center.restart_observed.wait(12), "real target did not acknowledge the restart"
        assert calls == [targets[target]] and started() != before
        assert remote(first)["state"] == "CONSUMED" and remote(first)["result"] is None
        # The first response holds the fixture Engine listener. In the observed branch the second task
        # can start, but its separate target cannot be resolved until that listener is released.
        if not observed:
            center.rules(before=["/api/v1/clients/heartbeat"])
        approve(waiting)
        if observed:
            _wait(lambda: waiting in run("cat", CONTROL + "/dispatch-held", check=False).stdout.splitlines(),
                  "Client did not enter the policy gate for the second approved attempt")
            assert {"remote_approved", "dispatch_started"} <= {kind for kind, _ in evidence(waiting)["visits"]}
        assert remote(waiting)["state"] == "APPROVED" and not evidence(waiting)["records"]
        assert all(row["path"] != waiting_consume for row in center.observations())
        policy = {"machine_id": worker, "expected_binding_generation": 1, "expected_version": version,
                  "policy": {"version": 2, "default_action": "deny", "permissions": {
                      "docker.restart": {"decision": "deny"}, "system.uptime": {"decision": "allow"},
                  }}}
        code, updated = center.administrator("PUT", "/policies", policy)
        assert code == 200 and updated["document"]["policy_version"] == version + 1
        assert remote(waiting)["state"] == "REVOKED" and remote(first)["state"] == "CONSUMED"
        _wait(lambda: status()["paused"], "Client did not stop admission while draining the old execution")
        assert status()["policy_version"] == version and ssh("status", check=False).returncode != 0
    finally:
        center.release_restart.set()
        center.rules()

    _wait(lambda: status()["policy_version"] == version + 1 and not status()["paused"],
          "Client did not install the tightened policy after draining")
    _wait(lambda: remote(first)["state"] == "SUCCESS", "already submitted result did not reach the center")
    first_result = json.loads(ssh("approval", "result", first).stdout)["result"]
    waiting_result = json.loads(ssh("approval", "result", waiting).stdout)["result"]
    assert first_result["state"] == "SUCCESS" and not first_result["output_log_missing"]
    assert waiting_result["state"] == "REVOKED" and remote(waiting)["result"] is None
    assert [row["phase"] for row in evidence(first)["records"]] == ["preflight", "result"]
    written = evidence(waiting)
    consumptions = [row for row in center.observations() if row["path"] == waiting_consume]
    if observed:
        assert [row["phase"] for row in written["records"]] == ["preflight"]
        assert [(row["status"], row["error"]) for row in consumptions] == [(403, "POLICY_DENIED")]
        assert waiting_result["reason"] == "CENTER_REVOKED"
        assert sum(kind == "center_consumption_denied" for kind, _ in written["visits"]) == 1
    else:
        assert not written["records"] and consumptions == []
        assert {kind for kind, _ in written["visits"]}.isdisjoint({"remote_approved", "dispatch_started"})
    assert calls == [targets[target]]
    denied = ssh("docker", "restart", target, check=False)
    assert denied.returncode != 0 and json.loads(denied.stdout)["code"] == "POLICY_DENIED"
