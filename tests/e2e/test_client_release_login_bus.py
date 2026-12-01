"""Verify scoped D-Bus policy replacement and recovery through real systemd."""

import pytest

from test_client_install import _RUN
from test_client_release_preview import IMAGE, run_release_guest


pytestmark = pytest.mark.skipif(not IMAGE, reason="set DSS_T10_RELEASE_PREVIEW_IMAGE to the release fixture")

_GUEST = _RUN.split("session = old = None", 1)[0] + r'''
from hashlib import sha256

run("systemctl", "start", "ssh.socket", "dbus.service", "systemd-logind.service")
run(entry, *(value if value != "/wheelhouse" else "/source-release" for value in args))
upgrade = "/src/client/deploy/upgrade-client.sh"
rollback = "/src/client/deploy/rollback-client.sh"
wheelhouse = "/login-bus-candidate"
bus = Path("/etc/dbus-1/system.d/dss-devops-login.conf")
local_rule = Path("/etc/dbus-1/system.d/99-dss-fixture-aiops.conf")
state = Path("/var/lib/dss-install")
record = state / "user-manager-cutover.json"
ssh_hold = config.read_bytes()
ledger = Path("/var/lib/dss/authorization/local.sqlite3")
ledger_inode = ledger.stat().st_ino
body, inode = bus.read_bytes(), bus.stat().st_ino
digest = sha256(body).hexdigest()
assert (state / "login-bus-policy.json").exists()

local_rule.write_text('<busconfig><policy user="aiops">\n'
                     '<allow send_destination="org.freedesktop.login1" send_member="ListSessions"/>\n'
                     '</policy></busconfig>\n')
site = local_rule.stat().st_ino, local_rule.read_bytes()
run("systemctl", "reload", "dbus.service")


def list_sessions(name, *, denied=False):
    user = pwd.getpwnam(name)
    result = subprocess.run(
        ("/usr/bin/dbus-send", "--system", "--print-reply", "--dest=org.freedesktop.login1",
         "/org/freedesktop/login1", "org.freedesktop.login1.Manager.ListSessions"),
        user=user.pw_uid, group=user.pw_gid, extra_groups=[], capture_output=True, text=True, timeout=10,
    )
    if denied:
        assert result.returncode and "Rejected send message" in result.stderr, result.stderr
    else:
        assert result.returncode == 0 and "array" in result.stdout, (result.stdout, result.stderr)


def check_controls():
    assert_held_by_listener()
    compare_controls()
    list_sessions("aiops")
    assert config.read_bytes() == ssh_hold and ledger.stat().st_ino == ledger_inode
    assert (local_rule.stat().st_ino, local_rule.read_bytes()) == site


list_sessions("devops")
held = bus.with_name(".fixture-original")
bus.rename(held)
bus.write_bytes(body)
site_inode = bus.stat().st_ino
conflict = run(upgrade, "--wheelhouse", wheelhouse, check=False)
assert conflict.returncode == 1 and "rule file ownership" in conflict.stderr, conflict.stderr
assert bus.stat().st_ino == site_inode and bus.read_bytes() == body
assert not (state / "release-command.json").exists()
check_controls()
held.replace(bus)

controller = r"""
import subprocess, sys
sys.path.insert(0, '/src/client/deploy')
import release_command

maintain = release_command._maintain
worker = chr(10).join((
    'import sys',
    'sys.path.insert(0, "/src/client/deploy")',
    'import release_maintenance, user_manager',
    'control = user_manager.systemctl',
    'def fail(*args):',
    '    if args == ("reload", "dbus.service"):',
    '        raise ValueError("fixture D-Bus reload failed")',
    '    return control(*args)',
    'user_manager.systemctl = fail',
    'raise SystemExit(release_maintenance.main(sys.argv[1:]))',
))

def intercept(action, data, descriptor, **options):
    if action != 'resume-release':
        return maintain(action, data, descriptor, **options)
    child = subprocess.run(('/opt/dss/bin/python', '-I', '-B', '-c', worker, action, data['token'],
                            '--install-lock-fd', str(descriptor), '--exchange-dir', str(options['exchange'].directory),
                            '--destination', 'published'), pass_fds=(descriptor,), check=False,
                           capture_output=True, text=True)
    raise ValueError(child.stderr)

release_command._maintain = intercept
raise SystemExit(release_command.main(['upgrade', '--wheelhouse', '/login-bus-candidate']))
"""
interrupted = run("/usr/bin/python3", "-I", "-B", "-c", controller, check=False)
assert interrupted.returncode == 1 and "fixture D-Bus reload failed" in interrupted.stderr, interrupted.stderr
assert b"ListSessions" in bus.read_bytes()
assert json.loads(record.read_bytes())["policy"] == digest
check_controls()
run(upgrade, "--wheelhouse", wheelhouse)
check_controls()
list_sessions("devops", denied=True)
assert json.loads(record.read_bytes())["policy"] == sha256(bus.read_bytes()).hexdigest()
run(rollback)
check_controls()
list_sessions("devops")
assert bus.stat().st_ino == inode and bus.read_bytes() == body
assert json.loads(record.read_bytes())["policy"] == digest
print("DSS_LOGIN_BUS_RELEASE_VERIFIED")
'''


def test_login_bus_release_replays_failed_reload_without_displacing_site_policy():
    run_release_guest(_GUEST, "DSS_LOGIN_BUS_RELEASE_VERIFIED")
