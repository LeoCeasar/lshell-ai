"""Verify a recorded release shutdown and reopening on an isolated Ubuntu kernel."""

import base64
import os
from pathlib import Path
import subprocess

import pytest

from test_client_disable_kernel import GUEST_ACTIVATE, GUEST_SESSION
from test_client_kernel import GUEST_PREPARE


IMAGE = os.environ.get("DSS_T10_RELEASE_KERNEL_IMAGE")
pytestmark = pytest.mark.skipif(not IMAGE, reason="set DSS_T10_RELEASE_KERNEL_IMAGE to the Ubuntu guest fixture")

_GUEST = GUEST_SESSION + r"""
from hashlib import sha256

package = Path("/src/client/deploy")
tool = package / "release_maintenance.py"
python = "/opt/dss/bin/python"
token = sha256(b"client-release-maintenance-fixture").hexdigest()
maintenance = Path("/var/lib/dss/control/platform-release-hold")
record = Path("/var/lib/dss-install/release-maintenance.json")
checkpoint = Path("/root/release-maintenance-boot")

def check_restored():
    assert not maintenance.exists()
    assert receipt.is_file()
    assert pwd.getpwnam("devops").pw_shell == "/opt/dss/bin/dss-shell"
    assert run(*ssh_args("aiops", "id -un")).stdout.strip() == "aiops"
    if EXISTING:
        assert site.read_bytes() == site_config
        paused_status()
        denied = run(*ssh_args("devops", "/opt/dss/bin/dssctl status"), status=1)
        assert "DSS policy unavailable" in denied.stderr
    else:
        assert json.loads(run(*ssh_args("devops", "/opt/dss/bin/dssctl status")).stdout)["code"] == "OK"

if checkpoint.exists():
    assert checkpoint.read_text() != Path("/proc/sys/kernel/random/boot_id").read_text()
    deadline = monotonic() + 125
    while not receipt.is_file() and monotonic() < deadline:
        sleep(0.1)
    check_restored()
    print("DSS_RELEASE_MAINTENANCE_REBOOT_VERIFIED", flush=True)
    sys.exit()

if EXISTING:
    run("/usr/sbin/useradd", "--create-home", "--user-group", "--shell", "/bin/sh", "devops")
    site.write_bytes(site_config)

for name, contents in MAINTENANCE_FILES.items():
    (package / name).write_bytes(base64.b64decode(contents))
""" + GUEST_PREPARE + GUEST_ACTIVATE + r"""
live_config = config.read_bytes()
live_ledger = ledger.stat().st_ino
manager = subprocess.Popen(ssh_args("aiops", "printf 'ready\\n'; exec cat"), stdin=subprocess.PIPE,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
try:
    assert select.select([manager.stdout], [], [], 10)[0]
    assert manager.stdout.readline() == b"ready\n"
    assert json.loads(run(*ssh_args("devops", "/opt/dss/bin/dssctl status")).stdout)["code"] == "OK"
    early = r'''
import os, sys
sys.path.insert(0, '/src/client/deploy')
import release_maintenance
release_maintenance.clear_boot_receipt = lambda: os._exit(76)
raise SystemExit(release_maintenance.main(['quiesce', sys.argv[1]]))
'''
    run(python, "-I", "-B", "-c", early, token, status=76)
    assert config.read_bytes() == live_config and receipt.is_file()
    paused_status()
    failed_boot = run(platform, "--boot", status=1)
    assert "formal activation belongs to a different installation" in failed_boot.stderr, failed_boot.stderr
    assert not receipt.exists()
    run(python, "-I", "-B", tool, "quiesce", token)
    assert maintenance.is_file() and record.is_file() and not receipt.exists()
    assert not list(Path("/run/dss").glob("*.sock"))
    ssh_hold()
    if EXISTING:
        run("/opt/dss/bin/dss-admin", "pause")

    interrupt = r'''
import os, sys
sys.path.insert(0, '/src/client/deploy')
import release_maintenance
verify = release_maintenance.activate.verify_host
def exit_after_ssh(*args, **kwargs):
    verify(*args, **kwargs)
    os._exit(77)
release_maintenance.activate.verify_host = exit_after_ssh
raise SystemExit(release_maintenance.main(['resume-source', sys.argv[1]]))
'''
    run(python, "-I", "-B", "-c", interrupt, token, status=77)
    assert maintenance.is_file() and not receipt.exists()
    assert config.read_bytes() == live_config
    paused_status()

    after_commit = r'''
import os, sys
sys.path.insert(0, '/src/client/deploy')
import release_maintenance
release_maintenance._archive_restoration = lambda *args: os._exit(78)
raise SystemExit(release_maintenance.main(['resume-source', sys.argv[1]]))
'''
    run(python, "-I", "-B", "-c", after_commit, token, status=78)
    assert json.loads(record.read_bytes())["ready"]
    check_restored()

    retry = r'''
import sys
sys.path.insert(0, '/src/client/deploy')
import release_maintenance
def unexpected_fence(*args):
    raise AssertionError('committed source was fenced a second time')
release_maintenance._fence_activation = unexpected_fence
raise SystemExit(release_maintenance.main(['resume-source', sys.argv[1]]))
'''
    run(python, "-I", "-B", "-c", retry, token)
    assert not record.exists()
    run(python, "-I", "-B", tool, "resume-source", token)
    check_restored()
    assert config.read_bytes() == live_config and ledger.stat().st_ino == live_ledger
    manager.stdin.write(b"independent connection still active\n")
    manager.stdin.flush()
    assert select.select([manager.stdout], [], [], 10)[0]
    assert manager.stdout.readline() == b"independent connection still active\n"
finally:
    manager.terminate()
    manager.communicate(timeout=10)

checkpoint.write_text(Path("/proc/sys/kernel/random/boot_id").read_text())
print("DSS_RELEASE_MAINTENANCE_VERIFIED", flush=True)
sys.exit(75)
"""


@pytest.mark.parametrize("existing", [False, True], ids=["fresh", "existing-manual-pause"])
def test_release_maintenance_recovers_source_from_a_shutdown_and_survives_reboot(existing):
    deploy = Path(__file__).resolve().parents[2] / "client/deploy"
    names = ("release_maintenance.py", "release_switch.py", "ssh_cutover.py")
    files = {name: base64.b64encode((deploy / name).read_bytes()).decode("ascii") for name in names}
    result = subprocess.run(
        ["docker", "run", "--rm", "-i", "--network", "none", IMAGE],
        input=f"EXISTING = {existing!r}\nMAINTENANCE_FILES = {files!r}\n" + _GUEST,
        timeout=600, capture_output=True, text=True, check=False,
    )
    assert result.returncode == 0, result.stderr + result.stdout
    assert "DSS_KERNEL_FIXTURE_EXIT=0" in result.stdout, result.stdout
    assert "DSS_RELEASE_MAINTENANCE_VERIFIED" in result.stdout, result.stdout
    assert "DSS_RELEASE_MAINTENANCE_REBOOT_VERIFIED" in result.stdout, result.stdout
