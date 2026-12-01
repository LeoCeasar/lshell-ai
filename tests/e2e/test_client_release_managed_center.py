"""Verify an installed Managed Client survives version changes against the packaged center."""

import json
import os
from pathlib import Path
import secrets
from time import time

import pytest

from test_client_install import _RUN
from test_client_release_preview import release_guest
from test_managed_two_clients import _wait


_DEPLOY = "/src/client/deploy"
_IMAGE = os.environ.get("DSS_T10_MANAGED_RELEASE_IMAGE")
pytestmark = pytest.mark.skipif(not _IMAGE, reason="set DSS_T10_MANAGED_RELEASE_IMAGE to the Managed release fixture")
_PYTHON = "/opt/dss/bin/python"
_PROBE = "/root/dss-release-center-probe.py"
_INSTALL = _RUN.split("session = old = None", 1)[0] + r'''
run("/usr/bin/systemctl", "start", "ssh.socket")
run(entry, *(value if value != "/wheelhouse" else "/source-release" for value in args))
compare_controls()
assert_held_by_listener()
'''
_CENTER_STATE = '''
import json, sqlite3, sys
with sqlite3.connect("file:/var/lib/dss-center/center.sqlite3?mode=ro", uri=True) as db:
    row = db.execute("SELECT generation,active,applied_version,application_state,applied_digest,last_seen "
                     "FROM clients WHERE machine_id=?", (sys.argv[1],)).fetchall()
print(json.dumps(row))
'''
_CLIENT_STATE = '''
import sqlite3, sys
with sqlite3.connect("file:/var/lib/dss/authorization/local.sqlite3?mode=ro", uri=True) as db:
    assert db.execute("SELECT COUNT(*) FROM submitted_resources").fetchone() == (0,)
    for request, expected in zip(sys.argv[1::2], sys.argv[2::2], strict=True):
        assert db.execute("SELECT state FROM requests WHERE id=?", (request,)).fetchone() == (expected,)
'''


def test_managed_release_uses_live_center_and_keeps_new_policy_on_rollback():
    from run_tls_ingress import _docker
    from test_managed_tls import packaged_center

    network = "dss-t10-managed-release-" + secrets.token_hex(5)
    label = "org.dss.fixture=" + network
    subnet = os.environ.get("DSS_T10_MANAGED_RELEASE_SUBNET")
    address = ["--subnet", subnet] if subnet else []
    created = _docker("network", "create", "--internal", "--label", label, *address, network, check=False)
    assert created.returncode == 0, created.stderr
    try:
        with packaged_center(network=network) as center, release_guest(network=network, image=_IMAGE) as guest:
            def run(*args, value=None):
                result = _docker("exec", "-i", guest, *args, value=value, check=False)
                if result.returncode:
                    pytest.fail(result.stderr, pytrace=False)
                return result.stdout.strip()

            def probe(*args, value=None):
                return run(_PYTHON, "-I", "-B", _PROBE, *args, value=value)

            def version():
                script = "from importlib.metadata import version; print(version('dss_client'))"
                return run(_PYTHON, "-I", "-B", "-c", script)

            def broker_invocation():
                assert run("systemctl", "is-active", "dss-broker.service") == "active"
                invocation = run("systemctl", "show", "dss-broker.service", "-p", "InvocationID", "--value")
                assert len(invocation) == 32 and int(invocation, 16) != 0
                return invocation

            def publish(previous, targets):
                payload = {"machine_id": guest, "expected_binding_generation": 1, "expected_version": previous,
                           "policy": {"version": 2, "default_action": "deny", "permissions": {
                               "docker.restart": {"decision": "approval", "constraints": {"containers": targets}},
                           }}}
                status, reply = center.administrator("PUT", "/policies", payload)
                if status == 409:
                    assert reply["code"] == "POLICY_CONFIRMATION_REQUIRED"
                    payload["confirmation_digest"] = reply["details"]["confirmation_digest"]
                    status, reply = center.administrator("PUT", "/policies", payload)
                assert status == 200, reply
                return reply["document"]

            def center_state():
                response = _docker("exec", center.container, "python", "-c", _CENTER_STATE, guest)
                [state] = json.loads(response.stdout)
                return state

            def applied(document, *, resumed=False):
                expected = [1, 1, document["policy_version"], "applied", document["policy_digest"]]
                earlier = center_state()[-1] if resumed else 0

                def confirmed():
                    state = center_state()
                    return state[:5] == expected and state[-1] > earlier

                _wait(confirmed, "The running Broker did not acknowledge the signed center policy", timeout=30)
                status = json.loads(probe("state"))
                assert status["mode"] == "managed" and status["binding_generation"] == 1
                assert status["policy_version"] == document["policy_version"]
                assert status["policy_digest"] == document["policy_digest"]
                return status

            run("/usr/bin/python3", "-I", "-", "fresh", value=_INSTALL)
            _docker("cp", str(Path(__file__).with_name("client_release_center_probe.py")), guest + ":" + _PROBE)
            trust = {**center.trust.as_data(), "url": center.client_url}
            enrollment = {"trust": trust, "machine": guest, "token": center.issue(guest)}
            enrolled = json.loads(probe("register", value=json.dumps(enrollment)))
            assert enrolled["policy_version"] == 1 and version() == "0.1.0"
            initial_policy = publish(1, ["release-target", "new-target"])
            initial = applied(initial_policy)
            assert initial["restart_targets"] == ["new-target", "release-target"]
            old = probe("request", "release-target")
            old_path = f"/requests/{old}"
            status, issued = center.administrator("POST", old_path + "/generate-code", {})
            assert status == 200 and issued["state"] == "CODE_ISSUED"
            old_code = issued["code"]
            run(_PYTHON, "-I", "-B", "-c", _CLIENT_STATE, old, "PENDING")

            source_service = broker_invocation()
            run(_DEPLOY + "/upgrade-client.sh", "--wheelhouse", "/candidate")
            assert version() == "0.1.1" and applied(initial_policy, resumed=True) == initial
            candidate_service = broker_invocation()
            assert candidate_service != source_service
            tightened = publish(initial_policy["policy_version"], ["new-target"])
            after_upgrade = applied(tightened)
            assert after_upgrade["policy_generation"] > initial["policy_generation"]
            assert after_upgrade["pin"] != initial["pin"]
            assert after_upgrade["restart_targets"] == ["new-target"]
            probe("deny-target", "release-target")
            assert time() < issued["expires_at"]
            probe("reject-old-code", old, value=old_code)
            assert time() < issued["expires_at"]
            after_request = probe("request", "new-target")

            run(_DEPLOY + "/rollback-client.sh")
            assert version() == "0.1.0" and applied(tightened, resumed=True) == after_upgrade
            assert broker_invocation() not in (source_service, candidate_service)
            assert all(after_upgrade[key] == initial[key] for key in ("serial", "certificate", "overrides", "ledger"))
            probe("deny-target", "release-target")
            probe("reject-old-code", old, value=old_code)
            current_request = probe("request", "new-target")
            run(_PYTHON, "-I", "-B", "-c", _CLIENT_STATE, old, "REVOKED", after_request, "PENDING",
                current_request, "PENDING")
            status, terminal = center.administrator("GET", old_path)
            assert status == 200 and terminal["state"] == "REVOKED" and terminal["result"] is None
            status, pending = center.administrator("GET", f"/requests/{current_request}")
            assert status == 200 and pending["state"] == "PENDING"
    finally:
        owner = _docker("network", "inspect", "--format", '{{index .Labels "org.dss.fixture"}}', network, check=False)
        if owner.returncode == 0 and owner.stdout.strip() == network:
            _docker("network", "rm", network)
