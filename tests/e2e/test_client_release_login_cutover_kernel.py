"""Recover real SSH, PAM and D-Bus release changes after a boot interruption."""

import os
import subprocess

import pytest

from test_client_disable_kernel import GUEST_ACTIVATE, GUEST_SESSION
from test_client_kernel import GUEST_PREPARE


IMAGE = os.environ.get("DSS_T10_LOGIN_CUTOVER_RELEASE_KERNEL_IMAGE")
pytestmark = pytest.mark.skipif(not IMAGE, reason="set DSS_T10_LOGIN_CUTOVER_RELEASE_KERNEL_IMAGE for the login release VM")

_GUEST = GUEST_SESSION.replace("timeout=180, check=False", "timeout=560, check=False") + r'''
mark = Path("/root/dss-login-cutover-release.json")
boot_id = Path("/proc/sys/kernel/random/boot_id").read_text()
upgrade = "/src/client/deploy/upgrade-client.sh"
rollback = "/src/client/deploy/rollback-client.sh"
wheelhouse = "/login-cutover-candidate"
pam = Path("/etc/pam.d/dss-sshd-environment")
bus = Path("/etc/dbus-1/system.d/dss-devops-login.conf")


def list_sessions(name):
    account = pwd.getpwnam(name)
    return subprocess.run(
        ("/usr/bin/dbus-send", "--system", "--print-reply", "--dest=org.freedesktop.login1",
         "/org/freedesktop/login1", "org.freedesktop.login1.Manager.ListSessions"),
        user=account.pw_uid, group=account.pw_gid, extra_groups=[], capture_output=True, text=True, timeout=20,
    )


def check_controls(*, private_sessions):
    expected = list_sessions("devops")
    if private_sessions:
        assert expected.returncode and "Rejected send message" in expected.stderr, expected.stderr
    else:
        assert expected.returncode == 0 and "array" in expected.stdout
    assert list_sessions("aiops").returncode == 0
    assert run(*ssh_args("aiops", "id -un")).stdout.strip() == "aiops"


def check_profile(interval):
    for user, source, expected in (("devops", "127.0.0.1", interval), ("devops", "127.0.0.2", interval),
                                    ("aiops", "127.0.0.1", 120)):
        select_profile = f"user={user},host={source},addr={source},laddr=127.0.0.1,lport=22"
        effective = run("/usr/sbin/sshd", "-T", "-f", config, "-C", select_profile).stdout.splitlines()
        assert f"clientaliveinterval {expected}" in effective
        if user == "devops":
            assert {"authenticationmethods publickey", "passwordauthentication no", "disableforwarding yes"}.issubset(effective)
            assert ("denyusers devops" in effective) == (source == "127.0.0.2")


def check_status():
    assert json.loads(run(*ssh_args("devops", "/opt/dss/bin/dssctl status")).stdout)["code"] == "OK"
    assert receipt.exists()


if mark.exists():
    proof = json.loads(mark.read_bytes())
    assert proof["boot"] != boot_id and proof["ledger"] == ledger.stat().st_ino
    assert proof["site"] == site.read_text() and proof["site_inode"] == site.stat().st_ino
    assert b"user_readenv=0 readenv=1" in pam.read_bytes()
    assert "ListSessions" in bus.read_text()
    check_controls(private_sessions=True)
    check_profile(240)
    denied = subprocess.run(ssh_args("devops", "/opt/dss/bin/dssctl status"), capture_output=True, text=True, timeout=25)
    assert denied.returncode and not denied.stdout and not receipt.exists(), (denied.stdout, denied.stderr)
    assert "DSS policy unavailable" in denied.stderr or "Permission denied" in denied.stderr, denied.stderr
    run(upgrade, "--wheelhouse", wheelhouse)
    check_status()
    check_controls(private_sessions=True)
    check_profile(240)
    run(rollback)
    check_status()
    check_controls(private_sessions=False)
    check_profile(300)
    assert proof["pam"] == pam.stat().st_ino and proof["bus"] == bus.stat().st_ino
    assert proof["config"] == base64.b64encode(config.read_bytes()).decode()
    assert proof["ledger"] == ledger.stat().st_ino
    print("DSS_LOGIN_CUTOVER_BOOT_AND_ROLLBACK_VERIFIED", flush=True)
    sys.exit(0)

site.write_text("Match User aiops\n    ClientAliveInterval 120\nMatch all\n")
''' + GUEST_PREPARE.replace('"/wheelhouse"', '"/source-release"') + GUEST_ACTIVATE + r'''
check_status()
check_controls(private_sessions=False)
check_profile(300)
proof = {"boot": boot_id, "ledger": ledger.stat().st_ino, "pam": pam.stat().st_ino, "bus": bus.stat().st_ino,
         "config": base64.b64encode(config.read_bytes()).decode(), "site": site.read_text(),
         "site_inode": site.stat().st_ino}
controller = r"""
import subprocess, sys
sys.path.insert(0, '/src/client/deploy')
import release_command

maintain = release_command._maintain
worker = chr(10).join((
    'import os, sys',
    'sys.path.insert(0, "/src/client/deploy")',
    'import release_maintenance',
    'release_maintenance.activate.reload_verified_ssh = lambda *_: os._exit(76)',
    'raise SystemExit(release_maintenance.main(sys.argv[1:]))',
))
def intercept(action, data, descriptor, **options):
    if action != 'resume-release':
        return maintain(action, data, descriptor, **options)
    result = subprocess.run(('/opt/dss/bin/python', '-I', '-B', '-c', worker, action, data['token'],
                             '--install-lock-fd', str(descriptor), '--exchange-dir', str(options['exchange'].directory),
                             '--destination', 'published'), pass_fds=(descriptor,), check=False)
    raise ValueError('OpenSSH fixture exit before reload ' + str(result.returncode))

release_command._maintain = intercept
raise SystemExit(release_command.main(['upgrade', '--wheelhouse', '/login-cutover-candidate']))
"""
interrupted = run("/usr/bin/python3", "-I", "-B", "-c", controller, status=1)
assert "OpenSSH fixture exit before reload 76" in interrupted.stderr, interrupted.stderr
assert not receipt.exists() and b"user_readenv=0 readenv=1" in pam.read_bytes()
check_profile(240)
check_controls(private_sessions=True)
denied = run(*ssh_args("devops", "/opt/dss/bin/dssctl status"), status=255)
assert not denied.stdout and "Permission denied" in denied.stderr
mark.write_text(json.dumps(proof))
print("DSS_LOGIN_CUTOVER_WRITTEN_BEFORE_RELOAD", flush=True)
sys.exit(75)
'''


def test_login_cutover_recovers_after_ssh_config_write_and_guest_reboot():
    result = subprocess.run(["docker", "run", "--rm", "-i", "--network", "none", IMAGE], input=_GUEST,
                            timeout=1550, capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "DSS_LOGIN_CUTOVER_WRITTEN_BEFORE_RELOAD" in result.stdout, result.stdout
    assert "DSS_LOGIN_CUTOVER_BOOT_AND_ROLLBACK_VERIFIED" in result.stdout, result.stdout
    assert "DSS_KERNEL_FIXTURE_EXIT=0" in result.stdout, result.stdout
