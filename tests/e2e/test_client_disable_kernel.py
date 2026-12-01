"""Disable the installed Client on Ubuntu with real SSH, AppArmor and reboot."""

import os
import subprocess

import pytest

from test_client_kernel import GUEST_COMMON, GUEST_PREPARE


IMAGE = os.environ.get("DSS_T10_DISABLE_IMAGE")
pytestmark = pytest.mark.skipif(not IMAGE, reason="set DSS_T10_DISABLE_IMAGE to the Ubuntu guest fixture")

GUEST_SESSION = GUEST_COMMON + r"""
import base64
import fcntl
import json
import select
import shutil

deploy = "/opt/dss/share/dss/deploy"
activate = deploy + "/activate-client.sh"
disable = deploy + "/disable-client.sh"
platform = "/opt/dss/bin/dss-platform-admission"
receipt = Path("/run/dss/platform-admission")
hold = Path("/var/lib/dss/control/platform-hold")
reboot = Path("/root/dss-disable-reboot")
config = Path("/etc/ssh/sshd_config")
site = Path("/etc/ssh/sshd_config.d/75-dss-fixture-site.conf")
site_config = b"Match User aiops\n    MaxSessions 4\nMatch all\n"
known = Path("/root/dss-disable-known-hosts")
key = "/root/dss-disable-key"
ledger = Path("/var/lib/dss/authorization/local.sqlite3")


def ssh_args(user, *command, tty=False):
    return ("/usr/bin/ssh", "-F", "/dev/null", "-tt" if tty else "-T", "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={known}",
            "-o", "HostKeyAlias=dss-client-activation", "-i", key, user + "@127.0.0.1", *command)


def paused_status():
    account = pwd.getpwnam("devops")
    deadline = monotonic() + 15
    while not Path("/run/dss/broker.sock").is_socket() and monotonic() < deadline:
        sleep(0.1)
    result = subprocess.run(("/opt/dss/bin/dssctl", "status"), user=account.pw_uid, group=account.pw_gid,
                            extra_groups=[], capture_output=True, text=True, timeout=15)
    assert json.loads(result.stdout)["code"] == "POLICY_PAUSED", (result.stdout, result.stderr)


def disabled_account():
    assert pwd.getpwnam("devops").pw_shell == "/usr/sbin/nologin"
    shadow = run("/usr/bin/getent", "-s", "files", "shadow", "devops").stdout.strip().split(":")
    assert shadow[1].startswith("!") and shadow[7] == "1"


def ssh_hold():
    saved = json.loads(Path("/var/lib/dss-install/ssh-cutover.json").read_bytes())
    assert config.read_bytes() == base64.b64decode(saved["hold"])
    run("/usr/bin/journalctl", "--sync")
    journal = run("/usr/bin/journalctl", "-b", "--no-pager", "-u", "ssh.service", "-n", "1", "--show-cursor").stdout
    cursor = journal.rsplit("-- cursor: ", 1)[1].strip()
    denied = run(*ssh_args("devops", "/opt/dss/bin/dssctl status"), status=255)
    run("/usr/bin/journalctl", "--sync")
    evidence = run("/usr/bin/journalctl", "-b", "--no-pager", "-u", "ssh.service", "--after-cursor", cursor,
                   "-o", "cat").stdout
    assert "User devops from 127.0.0.1 not allowed because listed in DenyUsers" in evidence, (denied.stderr, evidence)
"""


GUEST_ACTIVATE = r"""
key_for("devops")
shutil.copyfile("/run/dss-kernel-fixture-key", key)
os.chmod(key, 0o600)
pub = Path("/etc/ssh/ssh_host_ed25519_key.pub").read_text().split()
known.write_text("dss-client-activation " + " ".join(pub[:2]) + "\n")
run("/opt/dss/bin/dss-apparmor", "--install")
run("/opt/dss/bin/dss-kernel-audit", "--install")
run("/usr/bin/systemctl", "start", "nftables.service", "dss-network.service")
options = ("--probe-host", "127.0.0.1", "--probe-source", "127.0.0.1", "--denied-source", "127.0.0.2",
           "--known-hosts", str(known), "--devops-key", key, "--control-key", key, "--control-user", "aiops")
run(activate, *options)
"""


_GUEST = GUEST_SESSION + r"""
if reboot.exists():
    assert reboot.read_text() != Path("/proc/sys/kernel/random/boot_id").read_text()
    assert hold.is_file() and ledger.is_file()
    disabled_account()
    assert run(*ssh_args("aiops", "id -un")).stdout.strip() == "aiops"
    ssh_hold()
    result = run(platform, "--boot", status=1)
    assert "platform admission is held" in result.stderr and not receipt.exists(), result.stderr
    paused_status()
    assert not EXISTING or site.read_bytes() == site_config
    print("DSS_CLIENT_DISABLE_REBOOT_VERIFIED", flush=True)
    sys.exit()

if EXISTING:
    run("/usr/sbin/useradd", "--create-home", "--user-group", "--shell", "/bin/sh", "devops")
    site.write_bytes(site_config)
""" + GUEST_PREPARE + GUEST_ACTIVATE + r"""
ledger_inode = ledger.stat().st_ino
ssh_original = config.read_bytes()
managed = subprocess.Popen(ssh_args("aiops", "printf 'ready\n'; exec cat"), stdin=subprocess.PIPE,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
devops = subprocess.Popen(ssh_args("devops", tty=True), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT)

try:
    assert select.select([managed.stdout], [], [], 15)[0] and managed.stdout.readline() == b"ready\n"
    devops.stdin.write(b"/opt/dss/bin/dssctl status\n")
    devops.stdin.flush()
    deadline = monotonic() + 20
    output = b""
    while b'"policy_available":true' not in output and monotonic() < deadline:
        if select.select([devops.stdout], [], [], 1)[0]:
            output += os.read(devops.stdout.fileno(), 4096)
        if devops.poll() is not None:
            break
    assert b'"policy_available":true' in output, output
    assert receipt.is_file() and not hold.exists()

    if EXISTING:
        executable = Path("/opt/dss/bin/lshell")
        hidden = executable.with_suffix(".saved")
        executable.rename(hidden)
        try:
            with Path("/var/lib/dss-install/install.lock").open("rb") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                assert "disable incomplete" in run(disable, status=1).stderr
        finally:
            hidden.rename(executable)
        assert devops.wait(timeout=15) != 0
    else:
        interrupted = r'''
import os
import sys
sys.path.insert(0, "/opt/dss/share/dss/deploy")
import lifecycle
original = lifecycle._hold_platform
def checkpoint(directory):
    original(directory)
    os._exit(77)
lifecycle._hold_platform = checkpoint
lifecycle.disable()
'''
        run("/opt/dss/bin/python", "-I", "-B", "-c", interrupted, status=77)
    assert hold.is_file() and receipt.is_file() and config.read_bytes() == ssh_original
    paused_status()
    denied = run(*ssh_args("devops", "/opt/dss/bin/dssctl status"), status=1)
    assert "DSS policy unavailable" in denied.stderr, denied.stderr

    if EXISTING:
        drifted = site_config + b"# Administrator change during the emergency\n"
        site.write_bytes(drifted)
        template = Path("/opt/dss/share/dss/dbus/dss-devops-login.conf")
        original = template.read_bytes()
        template.unlink()
        result = run(disable, status=1)
        assert "Include files differ" in result.stderr, result.stderr
        assert site.read_bytes() == drifted and config.read_bytes() == ssh_original
        disabled_account()
        site.write_bytes(site_config)
        template.write_bytes(original)
    run(disable)
    disabled_account()
    assert devops.wait(timeout=15) != 0
    assert not receipt.exists() and ledger.stat().st_ino == ledger_inode
    paused_status()
    ssh_hold()
    hold_inode = hold.stat().st_ino
    run(disable)
    assert hold.stat().st_ino == hold_inode
    assert "platform admission is held" in run(activate, *options, status=1).stderr
    assert "platform admission is held" in run(
        "/src/client/deploy/install-client.sh", "--prepare", "--wheelhouse", "/wheelhouse",
        "--source", "127.0.0.1/32", "--ssh-control-user", "aiops", status=1).stderr
    disabled_account()
    managed.stdin.write(b"manager still connected\n")
    managed.stdin.flush()
    assert select.select([managed.stdout], [], [], 8)[0]
    assert managed.stdout.readline() == b"manager still connected\n"
    assert run(*ssh_args("aiops", "id -un")).stdout.strip() == "aiops"
    assert not EXISTING or site.read_bytes() == site_config
finally:
    for ssh in (devops, managed):
        ssh.terminate()
        ssh.communicate(timeout=10)

reboot.write_text(Path("/proc/sys/kernel/random/boot_id").read_text())
print("DSS_CLIENT_DISABLE_VERIFIED", flush=True)
sys.exit(75)
"""


@pytest.mark.parametrize("existing", [False, True], ids=["fresh", "existing"])
def test_disable_survives_interruption_and_reboot(existing):
    result = subprocess.run(["docker", "run", "--rm", "-i", "--network", "none", IMAGE],
                            input=f"EXISTING = {existing!r}\n" + _GUEST, timeout=600, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr + result.stdout
    assert "DSS_KERNEL_FIXTURE_EXIT=0" in result.stdout, result.stdout
    assert "DSS_CLIENT_DISABLE_VERIFIED" in result.stdout, result.stdout
    assert "DSS_CLIENT_DISABLE_REBOOT_VERIFIED" in result.stdout, result.stdout
