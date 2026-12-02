"""Verify an actual Client tmpfiles release against systemd and a live log."""

import os

import pytest

from test_client_install import _RUN
from test_client_release_preview import run_release_guest


pytestmark = pytest.mark.skipif(
    not os.environ.get("DSS_T10_RELEASE_PREVIEW_IMAGE"), reason="set DSS_T10_RELEASE_PREVIEW_IMAGE to the release fixture",
)

_SETUP = _RUN.split("session = old = None", 1)[0] + r'''
run("/usr/bin/systemctl", "start", "ssh.socket")
args = tuple(value if value != "/wheelhouse" else "/source-release" for value in args)
log = Path("/var/log/dss/shell/devops.log")
tmpfiles = Path("/etc/tmpfiles.d/dss.conf")
owner = Path("/var/lib/dss-install/tmpfiles-shell-log-owner")
'''

_GUEST = _SETUP + r'''
import stat

run(entry, *args)
upgrade = "/src/client/deploy/upgrade-client.sh"
rollback = "/src/client/deploy/rollback-client.sh"
wheelhouse = "/tmpfiles-candidate"
site = Path("/etc/tmpfiles.d/99-dss-site.conf")
site.write_text("d /var/lib/dss-fixture-site 0700 root root -\n")
site_inode = site.stat().st_ino
site_data = site.read_bytes()
ssh_hold = config.read_bytes()
ledger = Path("/var/lib/dss/authorization/local.sqlite3")
ledger_inode = ledger.stat().st_ino
log.write_bytes(b"fixture content that must survive both releases\n")
log_inode, log_body = log.stat().st_ino, log.read_bytes()
tmpfiles_inode, tmpfiles_body = tmpfiles.stat().st_ino, tmpfiles.read_bytes()
assert log.stat().st_uid == pwd.getpwnam("devops").pw_uid
assert os.getxattr(log, "trusted.dss-shell-log") == owner.read_bytes().strip()


def apply_policy():
    run("/usr/bin/systemd-tmpfiles", "--create", tmpfiles, site)


def assert_hold():
    assert_held_by_listener()
    compare_controls()
    assert config.read_bytes() == ssh_hold and ledger.stat().st_ino == ledger_inode


saved = log.with_name("fixture-original")
log.rename(saved)
log.write_bytes(b"site file with matching path\n")
os.chown(log, saved.stat().st_uid, saved.stat().st_gid)
log.chmod(0o644)
apply_policy()
assert stat.S_IMODE(log.stat().st_mode) == 0o644
rejection = run(upgrade, "--wheelhouse", wheelhouse, check=False)
assert rejection.returncode == 1 and "recorded ownership or mode" in rejection.stderr, rejection.stderr
assert not Path("/var/lib/dss-install/release-command.json").exists()
assert log.read_bytes() == b"site file with matching path\n"
assert_hold()
saved.replace(log)
'''
_RELEASE_INTERRUPTION = r'''
controller = r"""
import subprocess, sys
sys.path.insert(0, '/src/client/deploy')
import release_command

maintain = release_command._maintain
worker = chr(10).join((
    'import os, sys',
    'sys.path.insert(0, "/src/client/deploy")',
    'from dss_client.platform import tmpfiles',
    'import release_maintenance',
    'tmpfiles.apply_release = lambda *_a, **_kw: os._exit(76)',
    'raise SystemExit(release_maintenance.main(sys.argv[1:]))',
))

def intercept(action, data, descriptor, **options):
    if action != 'resume-release':
        return maintain(action, data, descriptor, **options)
    result = subprocess.run(('/opt/dss/bin/python', '-I', '-B', '-c', worker, action, data['token'],
                             '--install-lock-fd', str(descriptor), '--exchange-dir', str(options['exchange'].directory),
                             '--destination', 'published'), pass_fds=(descriptor,), check=False)
    raise ValueError('tmpfiles fixture stopped before live mode selection ' + str(result.returncode))

release_command._maintain = intercept
raise SystemExit(release_command.main(['upgrade', '--wheelhouse', '/tmpfiles-candidate']))
"""
'''
_GUEST += _RELEASE_INTERRUPTION + r'''
interrupted = run("/usr/bin/python3", "-I", "-B", "-c", controller, check=False)
assert interrupted.returncode == 1 and "live mode selection 76" in interrupted.stderr, interrupted.stderr
assert_hold()
assert b"# DSS shell log mode 0600" in tmpfiles.read_bytes()
apply_policy()
assert stat.S_IMODE(log.stat().st_mode) == 0o640

run(upgrade, "--wheelhouse", wheelhouse)
assert_hold()
assert stat.S_IMODE(log.stat().st_mode) == 0o600
assert log.stat().st_ino == log_inode and log.read_bytes() == log_body
run(rollback)
assert_hold()
assert stat.S_IMODE(log.stat().st_mode) == 0o640
assert log.stat().st_ino == log_inode and log.read_bytes() == log_body
assert tmpfiles.stat().st_ino == tmpfiles_inode and tmpfiles.read_bytes() == tmpfiles_body
assert site.stat().st_ino == site_inode and site.read_bytes() == site_data
assert Path("/var/lib/dss-fixture-site").is_dir()
print("DSS_TMPFILES_RELEASE_VERIFIED")
'''


def test_tmpfiles_release_preserves_owned_log_and_site_files_during_recovery():
    run_release_guest(_GUEST, "DSS_TMPFILES_RELEASE_VERIFIED")


_INSTALL_INTERRUPTED = _SETUP + r'''
controller = r"""
import sys
sys.path.insert(0, '/src/client/deploy')
import install

start = install._command
def stopped(program, *args, **options):
    if args[:3] == ('-I', '-B', '-c') and 'prepare_shell_log' in args[3]:
        injection = (
            'import os\nfrom dss_client.platform import tmpfiles\n'
            'tmpfiles.rename_without_replace = lambda *_: os._exit(76)\n'
        )
        return start(program, *args[:3], injection + args[3], *args[4:], **options)
    return start(program, *args, **options)

install._command = stopped
raise SystemExit(install.main(sys.argv[1:]))
"""
stopped = run("/usr/bin/python3", "-I", "-B", "-c", controller, *args, check=False)
assert stopped.returncode == 1, stopped.stderr
assert owner.is_file() and not tmpfiles.exists() and not log.exists()
reservation = owner.read_bytes()
run("/usr/bin/systemd-tmpfiles", "--create", "--boot", "--prefix=" + str(log))
assert not log.exists()
assert_held_by_listener()
compare_controls()
run(entry, *args)
assert owner.read_bytes() == reservation
assert os.getxattr(log, "trusted.dss-shell-log") == reservation.strip()
assert tmpfiles.exists()
assert_held_by_listener()
compare_controls()
print("DSS_TMPFILES_INITIAL_OWNERSHIP_RECOVERED")
'''


def test_interrupted_log_reservation_replays_before_publishing_boot_policy():
    run_release_guest(_INSTALL_INTERRUPTED, "DSS_TMPFILES_INITIAL_OWNERSHIP_RECOVERED")


_INSTALL_SITE_CONFLICT = _SETUP + r'''
import stat

log.parent.mkdir(parents=True, mode=0o711)
site_conf = b"d /var/lib/dss-fixture-site 0700 root root -\n"
tmpfiles.write_bytes(site_conf)
site_inode = tmpfiles.stat().st_ino
rejected = run(entry, *args, check=False)
assert rejected.returncode == 1 and "existing Client asset differs from the pending release" in rejected.stderr
assert stat.S_IMODE(log.parent.stat().st_mode) == 0o711
assert not log.exists() and not owner.exists()
assert tmpfiles.stat().st_ino == site_inode and tmpfiles.read_bytes() == site_conf
assert_held_by_listener()
compare_controls()
print("DSS_TMPFILES_SITE_CONFLICT_PRESERVED")
'''


def test_initial_tmpfiles_conflict_leaves_site_path_and_permissions_intact():
    run_release_guest(_INSTALL_SITE_CONFLICT, "DSS_TMPFILES_SITE_CONFLICT_PRESERVED")
