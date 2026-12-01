"""Verify both OpenSSH release profiles through the Ubuntu parser."""

import pytest

from test_client_install import _RUN
from test_client_release_preview import IMAGE, run_release_guest


pytestmark = pytest.mark.skipif(not IMAGE, reason="set DSS_T10_RELEASE_PREVIEW_IMAGE to the release fixture")

_GUEST = _RUN.split("session = old = None", 1)[0] + r'''
run("systemctl", "start", "ssh.socket")
site = Path("/etc/ssh/sshd_config.d/75-dss-fixture-release.conf")
site.write_bytes(b"Match User aiops\n    ClientAliveInterval 120\nMatch all\n")
run(entry, *(value if value != "/wheelhouse" else "/source-release" for value in args))
upgrade = "/src/client/deploy/upgrade-client.sh"
rollback = "/src/client/deploy/rollback-client.sh"
wheelhouse = "/ssh-candidate"
python = "/opt/dss/bin/python"
hold = config.read_bytes()
site_identity = site.stat().st_ino, site.read_bytes()
ledger = Path("/var/lib/dss/authorization/local.sqlite3")
ledger_inode = ledger.stat().st_ino
pam = Path("/etc/pam.d/dss-sshd-environment")
pam_sshd = Path("/etc/pam.d/sshd")
original_pam = pam.stat().st_ino, pam.read_bytes()
main_pam_identity = pam_sshd.stat().st_ino, pam_sshd.read_bytes()

render = """
from pathlib import Path
import sys
sys.path.insert(0, '/opt/dss/share/dss/deploy')
import activate
Path(sys.argv[1]).write_bytes(activate._candidate(activate._record()))
"""


def profile(user, address, candidate):
    spec = f"user={user},host={address},addr={address},laddr=127.0.0.1,lport=22"
    return run("/usr/sbin/sshd", "-T", "-f", candidate, "-C", spec).stdout.splitlines()


def check_paths(interval):
    from tempfile import TemporaryDirectory
    with TemporaryDirectory() as directory:
        candidate = Path(directory) / "sshd_config"
        run(python, "-I", "-B", "-c", render, candidate)
        allowed = profile("devops", "127.0.0.1", candidate)
        denied = profile("devops", "127.0.0.2", candidate)
        for fields in (allowed, denied):
            assert {f"clientaliveinterval {interval}", "authenticationmethods publickey", "passwordauthentication no",
                    "permituserrc no", "disableforwarding yes"}.issubset(fields)
        assert "denyusers devops" not in allowed and "denyusers devops" in denied
        assert "clientaliveinterval 120" in profile("aiops", "127.0.0.1", candidate)
    assert config.read_bytes() == hold and (site.stat().st_ino, site.read_bytes()) == site_identity
    assert ledger.stat().st_ino == ledger_inode
    assert (pam_sshd.stat().st_ino, pam_sshd.read_bytes()) == main_pam_identity
    assert b"user_readenv=0" in pam.read_bytes()
    assert_held_by_listener()
    compare_controls()


check_paths(300)
controller = r"""
import subprocess, sys
sys.path.insert(0, '/src/client/deploy')
import release_command
maintain = release_command._maintain
worker = chr(10).join((
    'import os, sys',
    'sys.path.insert(0, "/src/client/deploy")',
    'from dss_client.platform.owned_rule_file import OwnedRuleFile',
    'import release_maintenance',
    'select = OwnedRuleFile.select',
    'def stop_after_pam(self, *args, **kwargs):',
    '    select(self, *args, **kwargs)',
    '    if self.receipt == "pam-environment-policy.json":',
    '        os._exit(76)',
    'OwnedRuleFile.select = stop_after_pam',
    'raise SystemExit(release_maintenance.main(sys.argv[1:]))',
))
def intercept(action, data, descriptor, **options):
    if action != 'resume-release':
        return maintain(action, data, descriptor, **options)
    child = subprocess.run(('/opt/dss/bin/python', '-I', '-B', '-c', worker, action, data['token'],
                            '--install-lock-fd', str(descriptor), '--exchange-dir', str(options['exchange'].directory),
                            '--destination', 'published'), pass_fds=(descriptor,), check=False)
    raise ValueError('PAM fixture exit ' + str(child.returncode))

release_command._maintain = intercept
raise SystemExit(release_command.main(['upgrade', '--wheelhouse', '/ssh-candidate']))
"""
interrupted = run("/usr/bin/python3", "-I", "-B", "-c", controller, check=False)
assert interrupted.returncode == 1 and "PAM fixture exit 76" in interrupted.stderr, interrupted.stderr
assert config.read_bytes() == hold and b"user_readenv=0 readenv=1" in pam.read_bytes()
assert_held_by_listener()
compare_controls()
run(upgrade, "--wheelhouse", wheelhouse)
check_paths(240)
assert b"user_readenv=0 readenv=1" in pam.read_bytes()
run(rollback)
check_paths(300)
assert (pam.stat().st_ino, pam.read_bytes()) == original_pam
print("DSS_SSH_RELEASE_PROFILES_VERIFIED")
'''


def test_ssh_release_checks_both_profiles_and_preserves_site_includes():
    run_release_guest(_GUEST, "DSS_SSH_RELEASE_PROFILES_VERIFIED")
