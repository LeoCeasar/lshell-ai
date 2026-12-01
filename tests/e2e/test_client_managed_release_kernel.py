"""Test a formally activated Client against real mTLS and isolated Docker targets."""

from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import secrets
import subprocess

import pytest

from test_client_kernel import GUEST_COMMON


IMAGE = os.environ.get("DSS_T10_MANAGED_RELEASE_KERNEL_IMAGE")
pytestmark = pytest.mark.skipif(not IMAGE, reason="set DSS_T10_MANAGED_RELEASE_KERNEL_IMAGE for the Linux VM fixture")

NETWORK = r'''
import socket
import ssl
from urllib.request import Request, urlopen

links = sorted(path.name for path in Path("/sys/class/net").iterdir() if path.name != "lo")
assert len(links) == 1, f"expected the private fixture NIC, got {links}"
Path("/etc/systemd/network/05-dss-fixture.network").write_text(
    f"[Match]\nName={links[0]}\n[Network]\nAddress=10.0.2.15/24\nLinkLocalAddressing=no\nIPv6AcceptRA=no\n",
    encoding="ascii",
)
run("systemctl", "start", "systemd-networkd.service")
run("/usr/lib/systemd/systemd-networkd-wait-online", "--interface=" + links[0], "--ipv4", "--timeout=20")
with socket.create_connection(("10.0.2.100", 9123), timeout=5) as stream, stream.makefile("rb") as clock:
    seconds = clock.readline(32).strip()
    assert seconds.isdigit() and len(seconds) == 10
# The minimal guest has no RTC driver. Keep TLS certificate and lease time checks enabled.
run("date", "-u", "-s", "@" + str(int(seconds) + 1))
with Path("/etc/hosts").open("a", encoding="ascii") as hosts:
    hosts.write("\n10.0.2.100 fixture-center\n")
context = ssl.create_default_context(cadata=TRUST["tls_ca"])
compatibility = Request(TRUST["url"] + "/api/compatibility", headers={"X-DSS-API-Versions": "1"})
with urlopen(compatibility, context=context, timeout=10) as response:
    assert response.read() == b'{"version":1}'
print("DSS_MANAGED_RELEASE_CENTER_TRANSPORT", flush=True)
'''


@contextmanager
def release_network():
    from run_tls_ingress import _docker

    prefix = "dss-t10-" + secrets.token_hex(5)
    label = "org.dss.fixture=" + prefix
    network = prefix + "-network"
    subnet = os.environ.get("DSS_T10_MANAGED_RELEASE_SUBNET")
    address = ["--subnet", subnet] if subnet else []
    result = _docker("network", "create", "--internal", "--label", label, *address, network, check=False)
    assert result.returncode == 0, result.stderr
    try:
        yield network, prefix, label
    finally:
        owner = _docker("network", "inspect", "--format", '{{index .Labels "org.dss.fixture"}}', network, check=False)
        if owner.returncode == 0 and owner.stdout.strip() == prefix:
            _docker("network", "rm", network)


def run_release_vm(network, name, label, content, expected, *, timeout):
    from run_tls_ingress import _docker

    try:
        result = subprocess.run(
            ["docker", "run", "--rm", "-i", "--network", network, "--name", name, "--label", label,
             "--env", "DSS_KERNEL_MANAGED_NETWORK=1", IMAGE],
            input=content, capture_output=True, text=True, timeout=timeout, check=False,
        )
        if result.returncode or any(marker not in result.stdout for marker in (*expected, "DSS_KERNEL_FIXTURE_EXIT=0")):
            pytest.fail(result.stderr + result.stdout, pytrace=False)
    finally:
        owner = _docker("inspect", "--format", '{{index .Config.Labels "org.dss.fixture"}}', name, check=False)
        if owner.returncode == 0 and owner.stdout.strip() == label.partition("=")[2]:
            _docker("rm", "-f", name)


def test_vm_center_transport_is_authenticated():
    from test_managed_tls import packaged_center

    with release_network() as (network, prefix, label), packaged_center(network=network) as center:
        trust = {**center.trust.as_data(), "url": center.client_url}
        content = f"TRUST = {trust!r}\n" + GUEST_COMMON + NETWORK
        run_release_vm(network, prefix + "-kernel", label, content, ("DSS_MANAGED_RELEASE_CENTER_TRANSPORT",), timeout=140)


def test_managed_vm_preserves_real_ssh_and_once_only_docker_restart_across_release():
    from run_tls_ingress import _docker
    from test_client_disable_kernel import GUEST_ACTIVATE, GUEST_SESSION
    from test_client_kernel import GUEST_PREPARE
    from test_managed_tls import packaged_center
    from test_managed_two_clients import _relay, _wait

    with (release_network() as (network, prefix, label),
          packaged_center(network=network, admin_lifetime=1800) as center, ExitStack() as stack):
        direct, manual = prefix + "-direct", prefix + "-manual"
        targets = {}
        for name in (direct, manual):
            identifier = _docker("create", "--network", "none", "--label", label, "--name", name,
                                 "--entrypoint", "/usr/bin/sleep", IMAGE, "1800").stdout.strip()
            targets[name] = identifier
            stack.callback(_docker, "rm", "-f", identifier, check=False)
            _docker("start", identifier)

        def started(identifier):
            return _docker("inspect", "--format", "{{.State.StartedAt}}", identifier).stdout.strip()

        before = {name: started(identifier) for name, identifier in targets.items()}
        engine = prefix + "-engine"
        proxy = Path(__file__).with_name("restart_engine_proxy.py").read_text(encoding="utf-8")
        calls = _relay([
            "run", "-i", "--user", "0", "--network", network, "--network-alias", "fixture-engine",
            "--label", label, "--name", engine,
            "--env", "DSS_RESTART_TARGETS=" + json.dumps(targets), "--entrypoint", "python",
            os.environ.get("DSS_T10_CENTER_IMAGE", "lshell-dss-t09-server:local"), "-c", proxy, "--mediated-tcp",
        ], engine, prefix, targets, stack)
        _wait(lambda: _docker("exec", engine, "python", "-c",
                              "import socket; socket.create_connection(('127.0.0.1', 9445), 1).close()",
                              check=False).returncode == 0, "isolated TCP Engine relay did not start")

        machine = prefix + "-client"
        inputs = {"TRUST": {**center.trust.as_data(), "url": center.client_url}, "MACHINE": machine,
                  "ENROLLMENT": center.issue(machine, lifetime=600), "ADMIN_TOKEN": center.administrator_token,
                  "TARGETS": targets, "DIRECT": direct, "MANUAL": manual}
        values = "".join(f"{key} = {value!r}\n" for key, value in inputs.items())
        guest = Path(__file__).with_name("client_managed_release_guest.py").read_text(encoding="utf-8")
        session = GUEST_SESSION.replace("timeout=180, check=False", "timeout=480, check=False")
        preparation = GUEST_PREPARE.replace('"/wheelhouse"', '"/source-release"')
        content = values + session + NETWORK + preparation + GUEST_ACTIVATE + guest
        expected = ("DSS_MANAGED_RELEASE_SOURCE_EXECUTED", "DSS_MANAGED_RELEASE_CANDIDATE_TIGHTENED",
                    "DSS_MANAGED_RELEASE_ROLLBACK_EXECUTED")
        run_release_vm(network, prefix + "-kernel", label, content, expected, timeout=1480)
        assert calls == [targets[direct], targets[manual]]
        assert all(started(identifier) != before[name] for name, identifier in targets.items())
