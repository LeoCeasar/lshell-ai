"""Exercise DSS kernel controls with an isolated Ubuntu kernel and audit daemon."""

import os
import subprocess

import pytest


IMAGE = os.environ.get("DSS_T10_KERNEL_IMAGE")
pytestmark = pytest.mark.skipif(not IMAGE, reason="set DSS_T10_KERNEL_IMAGE to the Ubuntu guest fixture")

GUEST_COMMON = r"""
import os
from pathlib import Path
from platform import freedesktop_os_release
import pwd
import stat
import subprocess
import sys
from tempfile import TemporaryFile
from time import monotonic, sleep


def run(*args, status=0):
    with TemporaryFile(mode="w+") as output, TemporaryFile(mode="w+") as errors:
        try:
            result = subprocess.run(args, stdout=output, stderr=errors, timeout=180, check=False)
        except subprocess.TimeoutExpired:
            for stream in (output, errors):
                stream.seek(0)
                print(stream.read(), flush=True)
            for arguments in (("systemctl", "list-jobs"), ("journalctl", "--no-pager", "-n", "35")):
                diagnostics = subprocess.run(arguments, capture_output=True, text=True, timeout=10, check=False)
                print(diagnostics.stdout, flush=True)
            raise
        for stream in (output, errors):
            stream.seek(0)
        result.stdout, result.stderr = output.read(), errors.read()
    assert result.returncode == status, (args, result.returncode, result.stdout, result.stderr)
    return result


print("DSS_KERNEL_RELEASE", os.uname().release, os.uname().machine, flush=True)
assert Path("/sys/module/apparmor/parameters/enabled").read_text().strip() == "Y"
"""

GUEST_PREPARE = r"""
def key_for(name):
    user = pwd.getpwnam(name)
    home_keys = Path(user.pw_dir) / ".ssh"
    home_keys.mkdir(mode=0o700, exist_ok=True)
    os.chown(home_keys, user.pw_uid, user.pw_gid)
    key = home_keys / "authorized_keys"
    key.write_bytes(Path("/run/dss-kernel-fixture-key.pub").read_bytes())
    os.chown(key, user.pw_uid, user.pw_gid)
    key.chmod(0o600)


with open("/etc/hosts", "a", encoding="utf-8") as hosts:
    hosts.write("127.0.0.1 localhost\n127.0.1.1 " + os.uname().nodename + "\n")
run("/usr/sbin/useradd", "--create-home", "--user-group", "--shell", "/bin/sh", "aiops")
Path("/run/sshd").mkdir(mode=0o755, exist_ok=True)
run("/usr/bin/ssh-keygen", "-A")
run("/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-f", "/run/dss-kernel-fixture-key", "-N", "")
for name in ("root", "aiops"):
    key_for(name)
if freedesktop_os_release()["VERSION_ID"] == "22.04":
    run("/usr/bin/systemctl", "stop", "ssh.socket")
    run("/usr/bin/systemctl", "start", "ssh.service")
else:
    run("/usr/bin/systemctl", "stop", "ssh.service")
    run("/usr/bin/systemctl", "start", "ssh.socket")
run("/src/client/deploy/install-client.sh", "--prepare", "--wheelhouse", "/wheelhouse",
    "--source", "127.0.0.1/32", "--ssh-control-user", "aiops")
print("DSS_KERNEL_INSTALL_PREPARED", flush=True)
"""

_GUEST = GUEST_COMMON + r"""
audit = "/opt/dss/bin/dss-kernel-audit"
auditctl = "/usr/sbin/auditctl"
rule_file = Path("/etc/audit/rules.d/40-dss-client.rules")
reboot = Path("/root/dss-kernel-reboot")
if reboot.exists():
    assert reboot.read_text() != Path("/proc/sys/kernel/random/boot_id").read_text()
    run("/usr/bin/systemctl", "start", "dss-client.target")
    run("/usr/bin/systemctl", "is-active", "auditd.service")
    admin = Path("/run/dss/admin.sock")
    deadline = monotonic() + 15
    while not admin.is_socket() and monotonic() < deadline:
        sleep(0.1)
    run(audit, "--check")
    assert "dss_fixture_site" in run(auditctl, "-l", "-k", "dss_fixture_site").stdout
    print("DSS_AUDIT_REBOOT_VERIFIED", flush=True)
    sys.exit()
""" + GUEST_PREPARE + r"""
run("/usr/bin/systemctl", "is-active", "auditd.service")

assert run(audit, "--check", status=1).stderr
assert not rule_file.exists()
site_file = Path("/etc/audit/rules.d/41-dss-fixture.rules")
site_file.write_text("-w /etc/hostname -p wa -k dss_fixture_site\n")
site_file.chmod(0o600)
run(auditctl, "-w", "/etc/hostname", "-p", "wa", "-k", "dss_fixture_site")
site_rule = run(auditctl, "-l", "-k", "dss_fixture_site").stdout
assert "dss_fixture_site" in site_rule
run(audit, "--install")
rule = rule_file.stat()
assert rule.st_uid == 0 and stat.S_IMODE(rule.st_mode) == 0o600
run(audit, "--check")
run(audit, "--install")
assert rule_file.stat().st_ino == rule.st_ino
assert run(auditctl, "-l", "-k", "dss_fixture_site").stdout == site_rule

original = rule_file.read_bytes()
rule_file.write_bytes(original + b"# modified\n")
assert "differs" in run(audit, "--install", status=1).stderr
assert rule_file.read_bytes() == original + b"# modified\n"
rule_file.write_bytes(original)
run(audit, "--check")
run("/opt/dss/bin/python", "-I", "-c", '''
from dss_client.platform.kernel_audit import RULES_FILE, _install_file
from dss_shared.policy import PolicyError
original = RULES_FILE.read_bytes()
try:
    _install_file(b"different bytes")
except PolicyError:
    assert RULES_FILE.read_bytes() == original
else:
    raise AssertionError("an occupied target accepted incompatible content")
''')
print("DSS_AUDIT_DENIAL_VERIFIED", flush=True)
reboot.write_text(Path("/proc/sys/kernel/random/boot_id").read_text())
sys.exit(75)
"""


def test_devops_admin_socket_denial_reaches_the_kernel_audit_log():
    result = subprocess.run(
        ["docker", "run", "--rm", "-i", "--network", "none", IMAGE],
        input=_GUEST, timeout=420, capture_output=True, text=True, check=False,
    )
    assert result.returncode == 0, result.stderr + result.stdout
    assert "DSS_KERNEL_FIXTURE_EXIT=0" in result.stdout, result.stdout
    assert "DSS_AUDIT_DENIAL_VERIFIED" in result.stdout, result.stdout
    assert "DSS_AUDIT_REBOOT_VERIFIED" in result.stdout, result.stdout
