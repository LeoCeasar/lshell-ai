"""Verify an offline F15 release exchange with a live, site-configured SSH listener."""

import os
import subprocess

import pytest

from test_client_kernel import GUEST_COMMON
from test_client_install import _RUN
from test_client_release_preview import run_release_guest


_GUEST = _RUN.split("session = old = None", 1)[0] + r'''
from hashlib import sha256

site = Path("/etc/ssh/sshd_config.d/75-dss-f15-release-site.conf")
site.write_text("Match User aiops\n    ClientAliveInterval 120\nMatch all\n")
site_identity = site.stat().st_ino, site.read_bytes()
run("/usr/bin/systemctl", "start", "ssh.socket")
compare_controls()
manager = subprocess.Popen(ssh_args("aiops", "printf 'ready\\n'; exec cat"), stdin=subprocess.PIPE,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)

def admin_roundtrip(label):
    payload = (label + "\n").encode()
    manager.stdin.write(payload)
    manager.stdin.flush()
    assert select.select([manager.stdout], [], [], 10)[0]
    assert manager.stdout.readline() == payload
    compare_controls()
    assert (site.stat().st_ino, site.read_bytes()) == site_identity
    settings = run("/usr/sbin/sshd", "-T", "-C", "user=aiops,host=localhost,addr=127.0.0.1").stdout
    assert "clientaliveinterval 120\n" in settings

def manifest(directory):
    path = Path(directory) / "SHA256SUMS"
    result = subprocess.run(["/usr/bin/sha256sum", "--strict", "--check", "SHA256SUMS"],
                            cwd=path.parent, capture_output=True, text=True, timeout=20)
    assert result.returncode == 0, result.stderr
    return sha256(path.read_bytes()).hexdigest()

try:
    assert select.select([manager.stdout], [], [], 10)[0] and manager.stdout.readline() == b"ready\n"
    installed = Path("/opt/dss/.dss-release")
    previous = manifest("/f15-previous")
    candidate = manifest("/source-release")
    assert previous != candidate
    stock = "61ddccb9a9a92a2e31b833072515ae8d5fafbe2321269fd9e1a6e0a46f703eb3"
    for directory in ("/source-release", "/f15-previous"):
        wheel, = Path(directory).glob("limited_shell-*.whl")
        assert sha256(wheel.read_bytes()).hexdigest() == stock

    run(entry, *(value if value != "/wheelhouse" else "/f15-previous" for value in args))
    assert installed.read_text().strip() == previous
    admin_roundtrip("after preparation")
    assert_held_by_listener()
    held = config.read_bytes()
    ledger = Path("/var/lib/dss/authorization/local.sqlite3")
    policy = Path("/var/lib/dss/approved-manifest.sha256")
    ledger_identity, policy_pin = ledger.stat().st_ino, policy.read_bytes()
    python = "/opt/dss/bin/python"
    version_script = "from importlib.metadata import version; print(version('dss_client'))"
    assert run(python, "-IB", "-c", version_script).stdout.strip() == "0.0.9"
    run(python, "-IB", "-c", """
from dss_client.audit.execution_log import ExecutionEvent, ExecutionLog
from dss_client.audit.native import NATIVE_EXECUTION_LOG
ExecutionLog(NATIVE_EXECUTION_LOG).append(ExecutionEvent(
    1001, None, 1, 'native', 'system.disk_usage', {}, ('/usr/bin/df', '-h'), 0,
    'retention acceptance record', '', request_id='f15-release-control',
))
""")
    native_logs = Path("/var/log/dss/native")
    partition, = native_logs.glob("*.jsonl")
    log_identity = partition.stat().st_ino, partition.read_bytes()
    print("DSS_F15_RELEASE_PREDECESSOR_READY", flush=True)

    def verify_release(expected, version):
        assert installed.read_text().strip() == expected
        assert run(python, "-IB", "-c", version_script).stdout.strip() == version
        assert config.read_bytes() == held
        assert ledger.stat().st_ino == ledger_identity and policy.read_bytes() == policy_pin
        assert (partition.stat().st_ino, partition.read_bytes()) == log_identity
        assert_held_by_listener()
        admin_roundtrip("release " + version)

    run("/src/client/deploy/upgrade-client.sh", "--wheelhouse", "/source-release")
    verify_release(candidate, "0.1.0")
    print("DSS_F15_RELEASE_UPGRADE_VERIFIED", flush=True)
    run("/src/client/deploy/rollback-client.sh")
    verify_release(previous, "0.0.9")
finally:
    manager.terminate()
    manager.communicate(timeout=10)
print("DSS_F15_RELEASE_SITE_SSH_VERIFIED")
'''


def test_f15_offline_upgrade_rollback_preserves_site_and_admin_ssh():
    from test_client_release_preview import IMAGE

    if not IMAGE:
        pytest.skip("set DSS_T10_RELEASE_PREVIEW_IMAGE to the F15 release acceptance image")
    run_release_guest(_GUEST, "DSS_F15_RELEASE_SITE_SSH_VERIFIED")


def test_f15_kernel_upgrade_rollback_preserves_site_and_admin_ssh():
    image = os.environ.get("DSS_F15_RELEASE_KERNEL_IMAGE")
    if not image:
        pytest.skip("set DSS_F15_RELEASE_KERNEL_IMAGE to the F15 Ubuntu VM image")
    guest = GUEST_COMMON + "\nsys.argv.append('fresh')\n" + _GUEST.replace("timeout=110)", "timeout=360)")
    result = subprocess.run(["docker", "run", "--rm", "-i", "--network", "none", image], input=guest,
                            timeout=850, capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "DSS_F15_RELEASE_UPGRADE_VERIFIED" in result.stdout, result.stdout
    assert "DSS_F15_RELEASE_SITE_SSH_VERIFIED" in result.stdout, result.stdout
    assert "DSS_KERNEL_FIXTURE_EXIT=0" in result.stdout, result.stdout
