"""Exercise the installed DSS login under an enforcing Ubuntu AppArmor profile."""

import os
import subprocess

import pytest

from test_client_kernel import GUEST_COMMON, GUEST_PREPARE


IMAGE = os.environ.get("DSS_T10_APPARMOR_IMAGE")
pytestmark = pytest.mark.skipif(not IMAGE, reason="set DSS_T10_APPARMOR_IMAGE to the Ubuntu guest fixture")

_GUEST = GUEST_COMMON + r"""
apparmor = "/opt/dss/bin/dss-apparmor"
profile = "/etc/apparmor.d/opt.dss.bin.dss-shell"
reboot = Path("/root/dss-apparmor-reboot")
if reboot.exists():
    assert reboot.read_text() != Path("/proc/sys/kernel/random/boot_id").read_text()
    run("/usr/bin/systemctl", "is-active", "apparmor.service")
    run(apparmor, "--check")
    print("DSS_APPARMOR_REBOOT_VERIFIED", flush=True)
    sys.exit()
""" + GUEST_PREPARE + r"""
import json
import socket


def ssh(user, command):
    return ("/usr/bin/ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5",
            "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
            "-i", "/run/dss-kernel-fixture-key", user + "@127.0.0.1", command)


parser = "/usr/sbin/apparmor_parser"
key_for("devops")
entry = Path("/opt/dss/bin/dss-shell")
assert entry.read_bytes().splitlines()[0] == b"#!/opt/dss/bin/python -IB"
run(apparmor, "--check", status=1)
site = Path("/run/dss-site-apparmor")
abi = "3.0" if freedesktop_os_release()["VERSION_ID"] == "22.04" else "4.0"
site.write_text(f"abi <abi/{abi}>,\nprofile dss-login /opt/dss/site-only {{ }}\n")
run(parser, "-K", "-a", site)
collision = run(apparmor, "--install", status=1)
assert "differs" in collision.stderr, collision.stderr
assert not Path(profile).exists()
run(parser, "-K", "-R", site)
run(apparmor, "--install")
published = Path(profile).stat()
assert published.st_uid == 0 and stat.S_IMODE(published.st_mode) == 0o644
run(apparmor, "--install")
run(apparmor, "--check")
assert Path(profile).stat().st_ino == published.st_ino
run(parser, "-K", "-r", site)
different = run(apparmor, "--check", status=1)
assert "differs" in different.stderr, different.stderr
run(parser, "-K", "-r", profile)
run(apparmor, "--check")
run(parser, "-K", "-R", profile)
run("/opt/dss/bin/python", "-I", "-c", '''
from dss_client.policy.activation import PolicyActivation, replace_protected_file
from dss_client.policy.platform_admission import ACTIVATED, BOOT_RECEIPT, expected_receipt, requirement
from dss_client.policy.compiler import compile_policy
from dss_client.policy.merge import build_effective_policy
from dss_client.policy.registry import Registry
from dss_shared.policy import Boundary, PolicyTable
activation = PolicyActivation()
operation = "system.uptime"
registry = Registry.from_data({"version": 2, "available": {
    operation: {"routes": [{"backend": "local_guard", "argv": ["/usr/bin/uptime"]}]},
}})
boundary = Boundary.from_data({"version": 2, "allowed_capabilities": [operation]})
selection = PolicyTable.from_data({"version": 2, "default_action": "deny", "permissions": {
    operation: {"decision": "allow"},
}})
effective = build_effective_policy(registry, boundary, selection)
activation.publish(compile_policy(effective, generation=activation.next_generation(), cli_enabled=True))
# This fixture isolates AppArmor before formal cutover. Supply the boot receipt for its controlled test.
installation = requirement(activation.gate.directory)
replace_protected_file(activation.gate.directory / ACTIVATED, installation)
replace_protected_file(BOOT_RECEIPT, expected_receipt(installation))
''')
run("/usr/bin/python3", "-I", "-c", '''
import base64, json, sys
from pathlib import Path
sys.path.insert(0, "/src/client/deploy")
import preflight
saved = json.loads(Path("/var/lib/dss-install/ssh-cutover.json").read_bytes())
candidate = preflight.candidate_sshd(base64.b64decode(saved["original"]),
                                     preflight.SSH_TEMPLATE.read_text(), ("127.0.0.1/32",))
Path("/etc/ssh/sshd_config").write_bytes(candidate)
''')
run("/usr/bin/systemctl", "reload", "ssh.service")
status = "/opt/dss/bin/dssctl status"
assert run(*ssh("root", "id -u")).stdout.strip() == "0"
assert run(*ssh("aiops", "id -un")).stdout.strip() == "aiops"
missing = run(*ssh("devops", status), status=1)
assert missing.stdout == "" and "DSS policy unavailable" in missing.stderr

account = pwd.getpwnam("devops")
writable = Path("/home/devops/fixture-inject")
writable.mkdir()
marker = writable / "unexpected-import"
injector = writable / "sitecustomize.py"
injector.write_text(f"open({str(marker)!r}, 'w').write('unexpected')\n")
os.chown(writable, account.pw_uid, account.pw_gid)
isolated = subprocess.run([entry, "-c", status], env={"PYTHONPATH": str(writable)},
                          user=account.pw_uid, group=account.pw_gid, extra_groups=[],
                          capture_output=True, text=True, timeout=10)
assert isolated.returncode == 1 and not marker.exists()

run(parser, "-K", "-a", profile)
try:
    run(apparmor, "--check")
    reply = run(*ssh("devops", status))
    assert json.loads(reply.stdout)["code"] == "OK"
    uptime = json.loads(run(*ssh("devops", "/opt/dss/bin/dssctl system uptime")).stdout)
    assert uptime["code"] == "OK" and "load average" in uptime["result"]["stdout"]
    assert "/opt/dss/bin/dssctl status" in Path("/var/log/dss/shell/devops.log").read_text()
    ctl = Path("/opt/dss/bin/dssctl")
    original = ctl.read_bytes()
    public = Path("/tmp/dss-readable-control")
    public.write_text("#!/bin/sh\nexit 0\n")
    public.chmod(0o755)
    assert run(*ssh("aiops", str(public))).returncode == 0
    sockets = []
    for address in ("/run/dss-unapproved.sock", "/run/dss/native-audit.sock", "\0dss-unapproved"):
        endpoint = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        endpoint.bind(address)
        if not address.startswith("\0"):
            os.chmod(address, 0o666)
        endpoint.listen()
        sockets.append(endpoint)
    ctl.write_text('''#!/opt/dss/bin/python -IB
import errno
import json
import mmap
import os
import socket
import subprocess
import sys

def denied(operation):
    try:
        operation()
    except OSError as error:
        assert error.errno in (errno.EPERM, errno.EACCES), error
    else:
        raise AssertionError("kernel permitted a restricted operation")

def connect(address):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as peer:
        peer.connect(address)

assert sys.argv[1:] == ["two  spaces", "c'd", "word with"]
with open("/proc/self/attr/apparmor/current") as attribute:
    assert attribute.read().strip() == "dss-login (enforce)"
denied(lambda: open("/tmp/dss-readable-control"))
denied(lambda: subprocess.run(["/tmp/dss-readable-control"], check=True))
denied(lambda: subprocess.run([f"/usr/bin/python{sys.version_info.major}.{sys.version_info.minor}", "-V"], check=True))
denied(lambda: subprocess.run(["/usr/bin/bash", "-c", "true"], check=True))
denied(lambda: connect("/run/dss-unapproved.sock"))
denied(lambda: connect("/run/dss/native-audit.sock"))
denied(lambda: connect("\\0dss-unapproved"))
with open("/home/devops/.lhistory", "ab+") as history:
    history.write(b"fixture\\n")
    history.flush()
    denied(lambda: mmap.mmap(history.fileno(), 0, prot=mmap.PROT_READ | mmap.PROT_EXEC))
print(json.dumps({"profile": "dss-login (enforce)", "pid": os.getpid()}))
''')
    try:
        probe_command = r'''/opt/dss/bin/dssctl 'two  spaces' "c'd" word\ with'''
        evidence = json.loads(run(*ssh("devops", probe_command)).stdout)
        assert evidence["profile"] == "dss-login (enforce)"
        args = ssh("devops", "")
        interactive = subprocess.run((*args[:-2], "-tt", args[-2]), input=probe_command + "\nexit\n",
                                     capture_output=True, text=True, timeout=30, check=False)
        assert interactive.returncode == 0, (interactive.stdout, interactive.stderr)
        assert '"profile": "dss-login (enforce)"' in interactive.stdout, interactive.stdout
    finally:
        ctl.write_bytes(original)
finally:
    if sys.exc_info()[0] is not None:
        audit = Path("/var/log/audit/audit.log")
        for line in audit.read_text().splitlines()[-1000:]:
            if 'apparmor="DENIED"' in line and 'profile="dss-login"' in line:
                print(line, flush=True)
run(parser, "-K", "-C", "-r", profile)
complain = run(*ssh("devops", status), status=1)
assert complain.stdout == "" and "DSS policy unavailable" in complain.stderr
drift = run(apparmor, "--check", status=1)
assert "differs" in drift.stderr, drift.stderr
assert run(*ssh("aiops", "id -un")).stdout.strip() == "aiops"
print("DSS_APPARMOR_SSH_VERIFIED", flush=True)
reboot.write_text(Path("/proc/sys/kernel/random/boot_id").read_text())
sys.exit(75)
"""


def test_installed_ssh_login_requires_app_armor_and_inherits_its_restrictions():
    result = subprocess.run(
        ["docker", "run", "--rm", "-i", "--network", "none", IMAGE],
        input=_GUEST, timeout=420, capture_output=True, text=True, check=False,
    )
    assert result.returncode == 0, result.stderr + result.stdout
    assert "DSS_KERNEL_FIXTURE_EXIT=0" in result.stdout, result.stdout
    assert "DSS_APPARMOR_SSH_VERIFIED" in result.stdout, result.stdout
    assert "DSS_APPARMOR_REBOOT_VERIFIED" in result.stdout, result.stdout
