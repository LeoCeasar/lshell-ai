"""Exercise an interrupted tmpfiles asset exchange across a real Ubuntu reboot."""

import os
import subprocess

import pytest

from test_client_disable_kernel import GUEST_ACTIVATE, GUEST_SESSION
from test_client_kernel import GUEST_PREPARE
from test_client_release_tmpfiles import _RELEASE_INTERRUPTION


IMAGE = os.environ.get("DSS_T10_TMPFILES_RELEASE_KERNEL_IMAGE")
pytestmark = pytest.mark.skipif(not IMAGE, reason="set DSS_T10_TMPFILES_RELEASE_KERNEL_IMAGE for the tmpfiles release VM")

_GUEST = GUEST_SESSION.replace("timeout=180, check=False", "timeout=480, check=False") + r'''
import stat

mark = Path("/root/dss-tmpfiles-release-reboot.json")
tmpfiles = Path("/etc/tmpfiles.d/dss.conf")
site_file = Path("/etc/tmpfiles.d/05-dss-site-fixture.conf")
site_directory = Path("/var/lib/dss-site-tmpfiles")
owner = Path("/var/lib/dss-install/tmpfiles-shell-log-owner")
log = Path("/var/log/dss/shell/devops.log")
upgrade = "/src/client/deploy/upgrade-client.sh"
rollback = "/src/client/deploy/rollback-client.sh"
wheelhouse = "/tmpfiles-candidate"
boot_id = Path("/proc/sys/kernel/random/boot_id").read_text()
note = b"tmpfiles fixture log contents preserved across boot\n"


def check_gate(*, held):
    assert run(*ssh_args("aiops", "id -un")).stdout.strip() == "aiops"
    if held:
        ssh_hold()
        assert not receipt.exists() and not list(Path("/run/dss").glob("*.sock"))
    else:
        assert json.loads(run(*ssh_args("devops", "/opt/dss/bin/dssctl status")).stdout)["code"] == "OK"
        assert receipt.exists()


def check_log(proof, *, mode):
    assert stat.S_IMODE(log.stat().st_mode) == mode
    assert log.stat().st_ino == proof["log_inode"] and note in log.read_bytes()
    assert os.getxattr(log, "trusted.dss-shell-log").decode() == proof["owner"]
    assert ledger.stat().st_ino == proof["ledger"]
    assert site_file.stat().st_ino == proof["site_inode"] and site_file.read_text() == proof["site"]
    assert stat.S_IMODE(site_directory.stat().st_mode) == 0o700


if mark.exists():
    proof = json.loads(mark.read_bytes())
    assert proof["boot"] != boot_id
    check_gate(held=True)
    assert b"# DSS shell log mode 0600" in tmpfiles.read_bytes()
    check_log(proof, mode=0o640)
    run(upgrade, "--wheelhouse", wheelhouse)
    check_gate(held=False)
    check_log(proof, mode=0o600)
    run(rollback)
    check_gate(held=False)
    check_log(proof, mode=0o640)
    assert base64.b64encode(config.read_bytes()).decode() == proof["ssh"]
    assert tmpfiles.stat().st_ino == proof["tmpfiles_inode"]
    print("DSS_TMPFILES_RELEASE_BOOT_AND_ROLLBACK_VERIFIED", flush=True)
    sys.exit(0)
''' + GUEST_PREPARE.replace('"/wheelhouse"', '"/source-release"') + GUEST_ACTIVATE + r'''
site_file.write_text("d /var/lib/dss-site-tmpfiles 0700 root root -\n")
run("/usr/bin/systemd-tmpfiles", "--create", site_file)
check_gate(held=False)
with log.open("ab") as stream:
    stream.write(note)
    stream.flush()
    os.fsync(stream.fileno())
proof = {"boot": boot_id, "log_inode": log.stat().st_ino, "owner": owner.read_text().strip(),
         "tmpfiles_inode": tmpfiles.stat().st_ino, "ledger": ledger.stat().st_ino,
         "ssh": base64.b64encode(config.read_bytes()).decode(),
         "site_inode": site_file.stat().st_ino, "site": site_file.read_text()}
''' + _RELEASE_INTERRUPTION + r'''
interrupted = run("/usr/bin/python3", "-I", "-B", "-c", controller, status=1)
assert "live mode selection 76" in interrupted.stderr, interrupted.stderr
assert b"# DSS shell log mode 0600" in tmpfiles.read_bytes()
check_gate(held=True)
check_log(proof, mode=0o640)
mark.write_text(json.dumps(proof))
print("DSS_TMPFILES_RELEASE_CONFIG_SELECTED_HELD", flush=True)
sys.exit(75)
'''


def test_tmpfiles_release_keeps_ownership_and_log_across_boot():
    result = subprocess.run(["docker", "run", "--rm", "-i", "--network", "none", IMAGE], input=_GUEST,
                            timeout=1350, capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "DSS_TMPFILES_RELEASE_CONFIG_SELECTED_HELD" in result.stdout, result.stdout
    assert "DSS_TMPFILES_RELEASE_BOOT_AND_ROLLBACK_VERIFIED" in result.stdout, result.stdout
    assert "DSS_KERNEL_FIXTURE_EXIT=0" in result.stdout, result.stdout
