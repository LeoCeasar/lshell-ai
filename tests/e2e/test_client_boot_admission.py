"""Run the installed boot-admission service on an isolated Ubuntu kernel."""

import os
import subprocess

import pytest

from test_client_kernel import GUEST_COMMON, GUEST_PREPARE


IMAGE = os.environ.get("DSS_T10_BOOT_IMAGE")
pytestmark = pytest.mark.skipif(not IMAGE, reason="set DSS_T10_BOOT_IMAGE to the Ubuntu guest fixture")

_GUEST = GUEST_COMMON + r"""
import base64
import grp
import json
import select
import socket

platform = "/opt/dss/bin/dss-platform-admission"
deploy = "/opt/dss/share/dss/deploy"
activate = deploy + "/activate-client.sh"
receipt = Path("/run/dss/platform-admission")
requirement = Path("/var/lib/dss/control/platform-required")
activated = requirement.with_name("platform-activated")
unit = "dss-platform-admission.service"
reboot = Path("/root/dss-platform-reboot")

def status(expected):
    user = pwd.getpwnam("devops")
    deadline = monotonic() + 15
    while not Path("/run/dss/broker.sock").is_socket() and monotonic() < deadline:
        sleep(0.1)
    result = subprocess.run(("/opt/dss/bin/dssctl", "status"), user=user.pw_uid, group=user.pw_gid, extra_groups=[],
                            capture_output=True, text=True, timeout=15)
    assert json.loads(result.stdout)["code"] == expected, (result.stdout, result.stderr)

if reboot.exists():
    assert reboot.read_text() != Path("/proc/sys/kernel/random/boot_id").read_text()
    deadline = monotonic() + 125
    while not receipt.is_file() and monotonic() < deadline:
        sleep(0.1)
    assert receipt.is_file(), run("/usr/bin/journalctl", "-b", "-u", unit, "-n", "25", "--no-pager").stdout
    assert receipt.read_bytes() != reboot.with_suffix(".receipt").read_bytes()
    status("OK")

    run("/usr/bin/systemctl", "stop", "dss-broker.service")
    run("/usr/bin/systemctl", "start", "dss-guard.socket", "dss-http.socket")
    for name, group, mode in (("admin.sock", "root", 0o600), ("broker.sock", "devops", 0o660),
                              ("guard-policy.sock", "dss-runtime", 0o660)):
        path = Path("/run/dss") / name
        if not path.exists():
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stale:
                stale.bind(str(path))
            os.chown(path, 0, grp.getgrnam(group).gr_gid)
            path.chmod(mode)
    result = run(platform, "--boot", status=1)
    assert "admin.sock did not reply" in result.stderr, result.stderr
    assert not receipt.exists()
    run("/usr/bin/systemctl", "start", "dss-client.target")
    run(platform, "--boot")
    status("OK")

    operation_lock = requirement.with_name("operation.lock")
    operation_lock.chmod(0o644)
    result = run(platform, "--boot", status=1)
    assert "operation lock" in result.stderr and not receipt.exists(), result.stderr
    status("POLICY_PAUSED")
    operation_lock.chmod(0o640)
    run(platform, "--boot")
    status("OK")

    profile = "/etc/apparmor.d/opt.dss.bin.dss-shell"
    run("/usr/sbin/apparmor_parser", "-K", "-C", "-r", profile)
    run("/opt/dss/bin/dss-platform-admission", "--boot", status=1)
    assert not receipt.exists()
    status("POLICY_PAUSED")
    assert activated.read_bytes() == requirement.read_bytes()
    print("DSS_PLATFORM_REBOOT_VERIFIED", flush=True)
    sys.exit()
""" + GUEST_PREPARE + r"""
assert requirement.is_file() and not activated.exists()
assert not receipt.exists()
run("/opt/dss/bin/dss-apparmor", "--install")
run("/opt/dss/bin/dss-kernel-audit", "--install")
run("/usr/bin/systemctl", "start", "nftables.service", "dss-network.service")
run(platform, "--verify")
run("/opt/dss/bin/python", "-I", "-c", '''
from dss_client.policy.activation import PolicyActivation
from dss_client.policy.compiler import compile_policy
activation = PolicyActivation()
activation.publish(compile_policy({}, generation=activation.next_generation(), cli_enabled=True))
assert not activation.gate.is_paused()
''')
status("POLICY_PAUSED")
uncommitted = run(platform, "--boot", status=1)
assert "formal activation" in uncommitted.stderr and not receipt.exists(), uncommitted.stderr

key_for("devops")
key = "/run/dss-kernel-fixture-key"
known = Path("/run/dss-activation-hosts")
host_key = Path("/etc/ssh/ssh_host_ed25519_key.pub").read_text().split()
known.write_text("dss-client-activation " + " ".join(host_key[:2]) + "\n")
ssh_config = Path("/etc/ssh/sshd_config")
hold = ssh_config.read_bytes()
journal = json.loads(Path("/var/lib/dss-install/ssh-cutover.json").read_bytes())
assert hold == base64.b64decode(journal["hold"])
options = ("--probe-host", "127.0.0.1", "--probe-source", "127.0.0.1", "--denied-source", "127.0.0.2",
           "--known-hosts", str(known), "--control-key", key, "--control-user", "aiops")
correct = (*options, "--devops-key", key)
if PASSWORD_MODE:
    from secrets import token_hex
    password = token_hex(24)
    configured = subprocess.run(("/usr/sbin/chpasswd",), input="devops:" + password + "\n",
                                capture_output=True, text=True, timeout=8)
    assert configured.returncode == 0
    correct_file = Path("/run/dss-good-password")
    wrong_file = Path("/run/dss-wrong-password")
    for path, payload in ((correct_file, password), (wrong_file, token_hex(24))):
        path.write_text(payload + "\n")
        path.chmod(0o600)
    wrong = (*correct, "--password-file", str(wrong_file))
    correct += ("--password-file", str(correct_file))
else:
    wrong_key = "/run/dss-wrong-key"
    run("/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-f", wrong_key, "-N", "")
    wrong = (*options, "--devops-key", wrong_key)

manager = subprocess.Popen(("/usr/bin/ssh", "-F", "/dev/null", "-o", "BatchMode=yes",
                            "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={known}",
                            "-o", "HostKeyAlias=dss-client-activation", "-i", key, "aiops@127.0.0.1",
                            "printf 'ready\n'; exec cat"), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE)

def check_existing(payload):
    manager.stdin.write(payload)
    manager.stdin.flush()
    assert select.select([manager.stdout], [], [], 8)[0]
    assert manager.stdout.readline() == payload

try:
    assert select.select([manager.stdout], [], [], 8)[0]
    assert manager.stdout.readline() == b"ready\n"
    failure = run(activate, *wrong, status=1)
    assert "allowed source" in failure.stderr, failure.stderr
    assert ("with password" if PASSWORD_MODE else "with public key") in failure.stderr, failure.stderr
    assert ssh_config.read_bytes() == hold and not receipt.exists() and not activated.exists()
    status("POLICY_PAUSED")
    check_existing(b"alive-after-failure\n")

    crashing = r'''
import os
import sys
sys.path.insert(0, "/opt/dss/share/dss/deploy")
import activate
original = activate._ssh
def stop_before_allowed(args, context, **options):
    if options["user"] == "devops" and options["source"] == args.probe_source:
        result = original(args, context, **options)
        assert result.returncode == 0, result.stderr
        for command in ("", "/opt/dss/bin/dssctl docker ps"):
            rejected = original(args, context, **{**options, "command": command})
            assert rejected.returncode == 1, (rejected.stdout, rejected.stderr)
            assert "DSS policy unavailable" in rejected.stderr, rejected.stderr
        os._exit(77)
    return original(args, context, **options)
activate._ssh = stop_before_allowed
raise SystemExit(activate.main())
'''
    run("/opt/dss/bin/python", "-I", "-B", "-c", crashing, *correct, status=77)
    assert receipt.read_bytes().startswith(b"probe:") and not activated.exists()
    assert ssh_config.read_bytes() != hold
    status("POLICY_PAUSED")
    check_existing(b"alive-after-interruption\n")

    interrupted_commit = r'''
import os
import sys
sys.path.insert(0, "/opt/dss/share/dss/deploy")
import activate
original = activate.replace_protected_file
def stop_after_commit(path, content, **options):
    if path == activate.admission.BOOT_RECEIPT and not content.startswith(b"probe:"):
        os._exit(78)
    return original(path, content, **options)
activate.replace_protected_file = stop_after_commit
raise SystemExit(activate.main())
'''
    run("/opt/dss/bin/python", "-I", "-B", "-c", interrupted_commit, *correct, status=78)
    assert activated.read_bytes() == requirement.read_bytes()
    status("POLICY_PAUSED")
    run(activate, *correct)
    assert activated.read_bytes() == requirement.read_bytes()
    status("OK")
    check_existing(b"alive-after-activation\n")
    interactive = subprocess.run(
        ("/usr/bin/ssh", "-F", "/dev/null", "-tt", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
         "-o", f"UserKnownHostsFile={known}", "-o", "HostKeyAlias=dss-client-activation", "-i", key, "devops@127.0.0.1"),
        input="/opt/dss/bin/dssctl status\n/usr/bin/id -un\n/opt/dss/bin/dssctl status\nexit\n",
        capture_output=True, text=True, timeout=30,
    )
    assert interactive.returncode == 0, (interactive.stdout, interactive.stderr)
    assert interactive.stdout.count('"policy_available":true') == 2 and "forbidden" in interactive.stdout
    run(activate, *correct)
    assert ssh_config.read_bytes() != hold
finally:
    manager.terminate()
    manager.communicate(timeout=8)

reboot.write_text(Path("/proc/sys/kernel/random/boot_id").read_text())
reboot.with_suffix(".receipt").write_bytes(receipt.read_bytes())
print("DSS_PLATFORM_INSTALL_VERIFIED", flush=True)
sys.exit(75)
"""


@pytest.mark.parametrize("password_mode", [False, True], ids=["public-key", "password-opt-in"])
def test_activation_recovers_and_reverifies_platform_on_boot(password_mode):
    guest = f"PASSWORD_MODE = {password_mode!r}\n" + _GUEST
    if password_mode:
        args = '"--source", "127.0.0.1/32", "--ssh-control-user", "aiops")'
        assert guest.count(args) == 1
        guest = guest.replace(args, args[:-1] + ', "--allow-password")')
    result = subprocess.run(
        ["docker", "run", "--rm", "-i", "--network", "none", IMAGE],
        input=guest, timeout=600, capture_output=True, text=True, check=False,
    )
    assert result.returncode == 0, result.stderr + result.stdout
    assert "DSS_KERNEL_FIXTURE_EXIT=0" in result.stdout, result.stdout
    assert "DSS_PLATFORM_INSTALL_VERIFIED" in result.stdout, result.stdout
    assert "DSS_PLATFORM_REBOOT_VERIFIED" in result.stdout, result.stdout
