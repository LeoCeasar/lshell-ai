"""Exercise the deployed Client UID firewall in a private Linux network namespace."""

import os
import secrets
from time import monotonic, sleep

import pytest

from test_client_install import docker


IMAGE = os.environ.get("DSS_T10_NETWORK_IMAGE")
pytestmark = pytest.mark.skipif(not IMAGE or os.environ.get("DSS_P0_FIXTURE") == "1",
                                reason="set DSS_T10_NETWORK_IMAGE to the Client network fixture image")

_RUN = r'''
import json
import os
from pathlib import Path
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor


def run(*args, check=True, timeout=100):
    result = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    if check and result.returncode:
        raise AssertionError((args, result.returncode, result.stdout, result.stderr))
    return result


def nft(*args):
    return run("/usr/sbin/nft", *args).stdout


def access(user, family, kind, address):
    return run("/usr/sbin/runuser", "-u", user, "--", "/usr/bin/python3", "-I", "-c", """
import json, socket, sys
with socket.socket(int(sys.argv[1]), int(sys.argv[2])) as sock:
    sock.settimeout(.5)
    sock.connect(tuple(json.loads(sys.argv[3])))
    sock.sendall(b'Client network fixture')
""", str(family), str(kind), json.dumps(address), check=False, timeout=5)


def tcp(family, address, *, blocked):
    with socket.socket(family) as listener:
        listener.bind(address)
        listener.listen()
        listener.settimeout(.25)
        destination = listener.getsockname()
        if blocked:
            with ThreadPoolExecutor(1) as tasks:
                attempt = tasks.submit(access, "devops", family, socket.SOCK_STREAM, destination)
                try:
                    connection, _ = listener.accept()
                except TimeoutError:
                    pass
                else:
                    connection.close()
                    raise AssertionError("devops reached the TCP listener")
                reply = attempt.result()
                assert reply.returncode != 0 and "timed out" in reply.stderr, reply.stderr
        for user in ("root", "aiops", "dss-http") if blocked else ("devops",):
            reply = access(user, family, socket.SOCK_STREAM, destination)
            assert reply.returncode == 0, (user, reply.stderr)
            connection, _ = listener.accept()
            with connection:
                assert connection.recv(128) == b"Client network fixture"


def udp(family, address, *, blocked):
    with socket.socket(family, socket.SOCK_DGRAM) as listener:
        listener.bind(address)
        listener.settimeout(.25)
        destination = listener.getsockname()
        if blocked:
            access("devops", family, socket.SOCK_DGRAM, destination)
            try:
                listener.recv(128)
            except TimeoutError:
                pass
            else:
                raise AssertionError("devops reached the UDP listener")
        for user in ("root", "aiops", "dss-http") if blocked else ("devops",):
            reply = access(user, family, socket.SOCK_DGRAM, destination)
            assert reply.returncode == 0, (user, reply.stderr)
            assert listener.recv(128) == b"Client network fixture"


def dropped():
    objects = json.loads(nft("-n", "-j", "list", "table", "inet", "dss_devops"))["nftables"]
    return next(item["rule"]["expr"][1]["counter"]["packets"] for item in objects if "rule" in item)


with open("/etc/hosts", "a") as hosts:
    hosts.write("127.0.1.1 " + os.uname().nodename + "\n")
run("/usr/sbin/useradd", "--create-home", "--user-group", "--shell", "/bin/sh", "aiops")
Path("/run/sshd").mkdir(mode=0o755, exist_ok=True)
run("/usr/bin/ssh-keygen", "-A")
run("/usr/bin/systemctl", "start", "ssh.socket")
run("/src/client/deploy/install-client.sh", "--prepare", "--wheelhouse", "/wheelhouse",
    "--source", "127.0.0.1/32", "--ssh-control-user", "aiops")
nft("add", "table", "inet", "site_fixture")
nft("add", "chain", "inet", "site_fixture", "output", "{ type filter hook output priority 10; policy accept; }")
nft("add", "rule", "inet", "site_fixture", "output", "ip", "daddr", "127.0.0.2", "accept")
other = nft("-n", "-j", "list", "table", "inet", "site_fixture")
for family, address in ((socket.AF_INET, ("127.0.0.1", 0)), (socket.AF_INET6, ("::1", 0))):
    tcp(family, address, blocked=False)
    udp(family, address, blocked=False)
nft("add", "table", "inet", "dss_devops")
foreign = nft("-n", "-j", "list", "table", "inet", "dss_devops")
start = ("/usr/bin/systemctl", "start", "dss-network.service")
assert run(*start, check=False).returncode != 0
assert nft("-n", "-j", "list", "table", "inet", "dss_devops") == foreign
nft("delete", "table", "inet", "dss_devops")
template = Path("/opt/dss/share/dss/network/devops.nft")
valid = template.read_bytes()
template.write_bytes(b"add table inet template_side_effect\n" + valid)
assert run(*start, check=False).returncode != 0
assert "template_side_effect" not in nft("-j", "list", "tables")
assert "dss_devops" not in nft("-j", "list", "tables")
template.write_bytes(valid)
run(*start)
check = ("/opt/dss/bin/dss-network", "--check")
run(*check)
rules = nft("-n", "-j", "list", "table", "inet", "dss_devops")
run("/usr/bin/systemctl", "restart", "dss-network.service")
assert rules == nft("-n", "-j", "list", "table", "inet", "dss_devops")
assert other == nft("-n", "-j", "list", "table", "inet", "site_fixture")
for family, address in ((socket.AF_INET, ("127.0.0.1", 0)), (socket.AF_INET6, ("::1", 0))):
    for protocol in (tcp, udp):
        before = dropped()
        protocol(family, address, blocked=True)
        assert dropped() > before
status = run("/usr/sbin/runuser", "-u", "devops", "--", "/opt/dss/bin/dssctl", "status", check=False)
assert json.loads(status.stdout)["code"] == "POLICY_PAUSED"
nft("delete", "table", "inet", "dss_devops")
run("/usr/bin/systemctl", "is-active", "dss-network.service")
assert run(*check, check=False).returncode != 0
run("/usr/bin/systemctl", "restart", "dss-network.service")
run(*check)
objects = json.loads(nft("-n", "-j", "list", "table", "inet", "dss_devops"))["nftables"]
chain = next(item["chain"]["name"] for item in objects if "chain" in item)
nft("add", "rule", "inet", "dss_devops", chain, "accept")
drift = nft("-n", "-j", "list", "table", "inet", "dss_devops")
assert run(*check, check=False).returncode != 0
assert run("/usr/bin/systemctl", "restart", "dss-network.service", check=False).returncode != 0
assert nft("-n", "-j", "list", "table", "inet", "dss_devops") == drift
assert other == nft("-n", "-j", "list", "table", "inet", "site_fixture")
'''


def test_client_network_blocks_only_the_dedicated_uid_on_ipv4_and_ipv6():
    name = "dss-network-" + secrets.token_hex(6)
    label = "org.dss.fixture=" + name
    created = docker("run", "-d", "--name", name, "--label", label, "--network", "none", "--privileged",
                     "--cgroupns", "private", "--tmpfs", "/run", "--tmpfs", "/run/lock", IMAGE)
    assert created.returncode == 0, created.stderr
    try:
        deadline = monotonic() + 20
        while monotonic() < deadline:
            ready = docker("exec", name, "systemctl", "show", "-p", "Version", "--value")
            if ready.returncode == 0 and ready.stdout.strip():
                break
            sleep(.25)
        else:
            pytest.fail(ready.stderr)
        result = docker("exec", "-i", name, "/usr/bin/python3", "-I", "-", input=_RUN)
        if result.returncode:
            details = docker("exec", name, "journalctl", "--no-pager", "-n", "25", "-u", "dss-network.service")
            pytest.fail(result.stdout + result.stderr + details.stdout + details.stderr)
    finally:
        owner = docker("inspect", "--format", '{{index .Config.Labels "org.dss.fixture"}}', name)
        if owner.returncode == 0 and owner.stdout.strip() == name:
            docker("rm", "-f", name)
