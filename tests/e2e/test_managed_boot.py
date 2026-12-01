"""Recreate all Client processes while retaining the protected disk state."""

import json
import os
import select
import subprocess
from time import monotonic

import pytest

from test_managed_two_clients import CONTROL, WORKER, _policy, _wait, pytestmark, topology


_INTERACTIVE_SSH = """
import os, sys
sys.path.insert(0, '/src/tests/e2e')
from test_ssh import HOST, PORT, ssh_options
os.execv('/usr/bin/ssh', ['ssh', *ssh_options('devops', HOST), '-p', str(PORT), '-tt', f'devops@{HOST}'])
"""


def _interactive_memory(session, code):
    session.stdin.write(b"/opt/dss/bin/dssctl system memory\n")
    session.stdin.flush()
    expected = f'"code":"{code}"'.encode("ascii")
    observed = bytearray()
    deadline = monotonic() + 5
    while expected not in observed and select.select([session.stdout], [], [], max(0, deadline - monotonic()))[0]:
        reply = os.read(session.stdout.fileno(), 4096)
        if not reply or monotonic() >= deadline:
            break
        observed.extend(reply)
    assert expected in observed and session.poll() is None, observed.decode(errors="replace")


@pytest.mark.parametrize("topology", [{"restartable": True, "lease_seconds": 45}], indirect=True)
def test_full_client_restart_offline_respects_boot_identity_and_lease_expiry(topology, request):
    from run_tls_ingress import _docker

    center, workers, names, _targets, calls, network = topology

    def execute(style, *args, check=True):
        return _docker("exec", workers[style], *args, check=check)

    def ssh(style, *args, check=True):
        return execute(style, "python3", WORKER, "ssh", *args, check=check)

    def persisted(style):
        return json.loads(execute(style, "cat", "/var/lib/dss/active/effective.json").stdout)

    def identity(style):
        reply = ssh(style, "status")
        return json.loads(reply.stdout)["result"]

    def settled(style):
        local = execute(style, "python3", "-m", "dss_client.admin.main", "server", "status")
        if json.loads(local.stdout)["paused"]:
            return False
        entry = ssh(style, "status", check=False)
        return entry.returncode == 0 and json.loads(entry.stdout)["result"]["policy_available"]

    def now():
        return int(_docker("exec", center.container, "python", "-c", "from time import time; print(int(time()))").stdout)

    def started(style):
        return _docker("inspect", "--format", "{{.State.StartedAt}}", workers[style]).stdout.strip()

    def start_offline(style):
        _docker("start", workers[style])
        assert started(style) != prior_starts[style]
        attached = _docker("inspect", "--format", "{{json .NetworkSettings.Networks}}", workers[style]).stdout
        assert network not in json.loads(attached)
        _wait(lambda: execute(style, "test", "-f", CONTROL + "/sshd.pid", check=False).returncode == 0,
              "fresh OpenSSH daemon did not start")
        execute(style, "sh", "-c", f"test ! -e {CONTROL}/managed-ready && test ! -S /run/dss/broker.sock")
        _docker("exec", "-d", workers[style], "sh", "-c", f"python3 {WORKER} serve >{CONTROL}/managed.log 2>&1; "
                f"printf '%s' $? >{CONTROL}/managed-exit")

        def ready():
            result = execute(style, "cat", CONTROL + "/managed-exit", check=False)
            if result.returncode == 0:
                pytest.fail(execute(style, "cat", CONTROL + "/managed.log").stdout)
            return execute(style, "test", "-f", CONTROL + "/managed-ready", check=False).returncode == 0

        _wait(ready, "fresh Broker and Guard did not become ready")
        boot_id = execute(style, "cat", "/run/dss/fixture-boot-id").stdout.strip()
        assert boot_id != leases[style]["boot_id"]
        assert persisted(style)["managed"] == leases[style]
        return boot_id

    def assert_restricted(style):
        client = identity(style)
        assert client["mode"] == "managed" and client["binding_generation"] == leases[style]["binding_generation"]
        assert not client["policy_available"] and client["authorization"] == "unavailable"
        assert ssh(style, "system", "memory", check=False).returncode != 0
        uptime = ssh(style, "system", "uptime", check=False)
        assert (uptime.returncode == 0) == (style == "direct")
        blocked = ssh(style, "docker", "restart", names[style], check=False)
        assert blocked.returncode != 0 and json.loads(blocked.stdout)["code"] == "POLICY_UNAVAILABLE"
        assert calls == []

    versions = {style: _policy(center, worker, [names[style]], memory=True) for style, worker in workers.items()}
    prior_starts = {style: started(style) for style in workers}
    for style in workers:
        _wait(lambda: persisted(style)["managed"]["policy_version"] == versions[style] and identity(style)["policy_available"],
              "normal signed policy did not become active")
        assert ssh(style, "system", "uptime").returncode == ssh(style, "system", "memory").returncode == 0

    for style, worker in workers.items():
        _docker("network", "disconnect", network, worker)
        assert ssh(style, "system", "memory").returncode == 0
    active = {style: persisted(style) for style in workers}
    leases = {style: data["managed"] for style, data in active.items()}

    live = subprocess.Popen(["docker", "exec", "-i", workers["manual"], "python3", "-c", _INTERACTIVE_SSH],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

    def close_ssh():
        if live.poll() is None:
            live.kill()
        live.communicate(timeout=5)

    request.addfinalizer(close_ssh)
    _interactive_memory(live, "OK")

    def stop(style):
        _docker("kill", "--signal", "KILL", workers[style])
        assert _docker("inspect", "--format", "{{.State.Running}}", workers[style]).stdout.strip() == "false"

    stop("direct")
    boots = {"direct": start_offline("direct")}
    assert_restricted("direct")
    assert now() < leases["direct"]["expires_at"]
    _wait(lambda: now() >= max(item["expires_at"] for item in leases.values()),
          "the center-signed leases did not reach actual wall-clock expiry", timeout=48, interval=1)
    assert_restricted("direct")
    assert started("manual") == prior_starts["manual"] and persisted("manual")["managed"] == leases["manual"]
    _interactive_memory(live, "POLICY_UNAVAILABLE")
    assert_restricted("manual")
    stop("manual")
    assert live.wait(timeout=5) != 0
    boots["manual"] = start_offline("manual")
    assert_restricted("manual")

    for style, worker in workers.items():
        _docker("network", "connect", network, worker)
        _wait(lambda: settled(style) and persisted(style)["managed"]["boot_id"] == boots[style],
              "Client did not obtain and compile a fresh signed lease on reconnect")
        renewed = persisted(style)
        stamp = renewed["managed"]
        assert (stamp["serial"], stamp["policy_version"]) == (leases[style]["serial"], versions[style])
        assert renewed["generation"] > active[style]["generation"] and stamp["expires_at"] > leases[style]["expires_at"]
        assert ssh(style, "system", "uptime").returncode == ssh(style, "system", "memory").returncode == 0

    records = execute("direct", "sh", "-c", "cat /var/log/dss/guard/*.jsonl").stdout.splitlines()
    diagnostics = [row for line in records if (row := json.loads(line))["result"].get("independent_diagnostic")]
    assert len(diagnostics) == 2 and all(row["operation"] == "system.uptime" for row in diagnostics)
    assert calls == []
