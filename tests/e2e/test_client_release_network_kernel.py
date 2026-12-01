"""Exercise real nftables release commands and interrupted boot recovery."""

import os
import subprocess

import pytest

from test_client_disable_kernel import GUEST_ACTIVATE, GUEST_SESSION
from test_client_kernel import GUEST_PREPARE
from test_client_network import _RUN as NETWORK_FIXTURE


IMAGE = os.environ.get("DSS_T10_NFT_RELEASE_KERNEL_IMAGE")
pytestmark = pytest.mark.skipif(not IMAGE, reason="set DSS_T10_NFT_RELEASE_KERNEL_IMAGE for the nftables release VM")

_TRAFFIC = NETWORK_FIXTURE.split("def access(", 1)[1].split('with open("/etc/hosts"', 1)[0]
_GUEST = GUEST_SESSION.replace("timeout=180, check=False", "timeout=480, check=False") + r'''
import socket
from concurrent.futures import ThreadPoolExecutor

mark = Path("/root/dss-network-release-reboot.json")
ownership = Path("/var/lib/dss-install/nftables-owner")
firewall = Path("/etc/nftables.conf")
nft_binary = "/usr/sbin/nft"
python = "/opt/dss/bin/python"
scripts = Path("/src/client/deploy")
upgrade = scripts / "upgrade-client.sh"
rollback = scripts / "rollback-client.sh"
wheelhouse = "/network-candidate"
boot_id = Path("/proc/sys/kernel/random/boot_id").read_text()


def nft(*args):
    return run(nft_binary, *args).stdout


def network_objects(table, *, handles=True):
    objects = [row for row in json.loads(nft("-a", "-n", "-j", "list", "table", "inet", table))["nftables"]
               if "metainfo" not in row]
    if not handles:
        for row in objects:
            for fields in row.values():
                fields.pop("handle", None)
    return objects


# The packet fixture uses subprocess.run with an explicit expected timeout for denied peers.
def run_access(*args, **kwargs):
    return subprocess.run(args, capture_output=True, text=True, **kwargs)


def access(''' + _TRAFFIC.replace('return run("/usr/sbin/runuser"', 'return run_access("/usr/sbin/runuser"') + r'''
def check_packets():
    for family, address in ((socket.AF_INET, ("127.0.0.1", 0)), (socket.AF_INET6, ("::1", 0))):
        for protocol in (tcp, udp):
            before = dropped()
            protocol(family, address, blocked=True)
            assert dropped() > before


def version():
    script = "from importlib.metadata import version; print(version('dss_client'))"
    return run(python, "-I", "-B", "-c", script).stdout.strip()


def check_gate(*, held):
    assert run(*ssh_args("aiops", "id -un")).stdout.strip() == "aiops"
    if held:
        ssh_hold()
        assert not receipt.exists() and not list(Path("/run/dss").glob("*.sock"))
        assert "masked" in run("systemctl", "start", "dss-network.service", status=1).stderr
    else:
        assert json.loads(run(*ssh_args("devops", "/opt/dss/bin/dssctl status")).stdout)["code"] == "OK"
        run("/opt/dss/bin/dss-network", "--check")
        assert receipt.exists()


if mark.exists():
    proof = json.loads(mark.read_bytes())
    assert proof["boot"] != boot_id and proof["ledger"] == ledger.stat().st_ino
    assert proof["owner"] == ownership.read_text() and proof["firewall"] == firewall.read_text()
    run("systemctl", "is-active", "nftables.service")
    active_site = network_objects("dss_fixture_site", handles=False)
    assert proof["site"] == active_site, (proof["site"], active_site)
    site_at_boot = network_objects("dss_fixture_site")
    assert version() == "0.1.6"
    check_gate(held=True)
    assert "dss_devops" not in nft("-j", "list", "tables")
    run(upgrade, "--wheelhouse", wheelhouse)
    check_gate(held=False)
    selected = network_objects("dss_devops")
    assert selected[2]["rule"]["comment"] == "DSS egress release-2"
    assert selected[1]["chain"]["name"] == "output_" + proof["owner"].strip()
    check_packets()
    run(rollback)
    restored = network_objects("dss_devops")
    assert version() == "0.1.0" and "comment" not in restored[2]["rule"]
    assert restored[:2] == selected[:2]
    assert site_at_boot == network_objects("dss_fixture_site")
    assert base64.b64encode(config.read_bytes()).decode() == proof["ssh"]
    assert proof["ledger"] == ledger.stat().st_ino
    check_gate(held=False)
    check_packets()
    print("DSS_NFT_RELEASE_BOOT_AND_ROLLBACK_VERIFIED", flush=True)
    sys.exit(0)
''' + GUEST_PREPARE.replace('"/wheelhouse"', '"/source-release"') + r'''
with firewall.open("a", encoding="ascii") as stream:
    stream.write("\ntable inet dss_fixture_site {\n    chain site_control {\n    }\n}\n")
run(nft_binary, "-c", "-f", firewall)
run("systemctl", "enable", "nftables.service")
''' + GUEST_ACTIVATE + r'''
assert version() == "0.1.0"
check_gate(held=False)
check_packets()
run(python, "-I", "-B", "-c", """
import json, pwd, subprocess
from dss_client.platform.nft_transaction import read_generation, replace_owned_rule
from dss_shared.policy import PolicyError

def nft(*args):
    return subprocess.check_output(('/usr/sbin/nft', *args), text=True)

table = 'dss_devops'
uid = pwd.getpwnam('devops').pw_uid
def rule():
    rows = json.loads(nft('-n', '-a', '-j', 'list', 'table', 'inet', table))['nftables']
    return next(row['rule'] for row in rows if 'rule' in row)

old = rule()
chain, handle = old['chain'], old['handle']
generation = read_generation()
replace_owned_rule(table, chain, handle, uid, generation=generation, revision='site-edit')
site_edit = rule()
assert site_edit['handle'] == handle
try:
    replace_owned_rule(table, chain, handle, uid, generation=generation, revision='stale')
except PolicyError as exc:
    assert 'changed' in str(exc), exc
else:
    raise AssertionError('the kernel accepted a stale nftables generation')
assert rule() == site_edit
replace_owned_rule(table, chain, handle, uid, generation=read_generation(), revision=None)
assert 'comment' not in rule()
""")
print("DSS_NFT_RELEASE_GENERATION_CONFLICT_VERIFIED", flush=True)
original = network_objects("dss_devops")
site_before_switch = network_objects("dss_fixture_site")
proof = {"boot": boot_id, "ledger": ledger.stat().st_ino, "owner": ownership.read_text(),
         "firewall": firewall.read_text(), "site": network_objects("dss_fixture_site", handles=False),
         "ssh": base64.b64encode(config.read_bytes()).decode()}
controller = """
import subprocess, sys
sys.path.insert(0, '/src/client/deploy')
import release_command

maintain = release_command._maintain
worker = chr(10).join((
    'import os, sys',
    'sys.path.insert(0, "/src/client/deploy")',
    'from dss_client.platform import network',
    'import release_maintenance',
    'commit = network.replace_owned_rule',
    'def after_commit(*args, **kwargs):',
    '    commit(*args, **kwargs)',
    '    os._exit(76)',
    'network.replace_owned_rule = after_commit',
    'raise SystemExit(release_maintenance.main(sys.argv[1:]))',
))

def intercept(action, data, descriptor, **options):
    if action != 'resume-release':
        return maintain(action, data, descriptor, **options)
    result = subprocess.run(('/opt/dss/bin/python', '-I', '-B', '-c', worker, action, data['token'],
                             '--install-lock-fd', str(descriptor), '--exchange-dir', str(options['exchange'].directory),
                             '--destination', 'published'), pass_fds=(descriptor,), check=False)
    raise ValueError('nftables fixture release worker exit ' + str(result.returncode))

release_command._maintain = intercept
raise SystemExit(release_command.main(['upgrade', '--wheelhouse', '/network-candidate']))
"""
result = run("/usr/bin/python3", "-I", "-B", "-c", controller, status=1)
assert "nftables fixture release worker exit 76" in result.stderr, result.stderr
check_gate(held=True)
selected = network_objects("dss_devops")
assert selected[:2] == original[:2] and selected[2]["rule"]["comment"] == "DSS egress release-2"
assert site_before_switch == network_objects("dss_fixture_site")
check_packets()
mark.write_text(json.dumps(proof))
print("DSS_NFT_RELEASE_COMMITTED_HELD", flush=True)
sys.exit(75)
'''


def test_network_release_retains_site_rules_and_recovers_after_commit_and_reboot():
    result = subprocess.run(["docker", "run", "--rm", "-i", "--network", "none", IMAGE], input=_GUEST,
                            timeout=1350, capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "DSS_NFT_RELEASE_GENERATION_CONFLICT_VERIFIED" in result.stdout, result.stdout
    assert "DSS_NFT_RELEASE_COMMITTED_HELD" in result.stdout, result.stdout
    assert "DSS_NFT_RELEASE_BOOT_AND_ROLLBACK_VERIFIED" in result.stdout, result.stdout
    assert "DSS_KERNEL_FIXTURE_EXIT=0" in result.stdout, result.stdout
