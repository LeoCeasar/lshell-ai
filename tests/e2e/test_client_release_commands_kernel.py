"""Exercise formal Client upgrades and rollback using real Ubuntu SSH and kernel controls."""

import os
import subprocess

import pytest

from test_client_disable_kernel import GUEST_ACTIVATE, GUEST_SESSION
from test_client_kernel import GUEST_PREPARE


IMAGE = os.environ.get("DSS_T10_RELEASE_COMMAND_KERNEL_IMAGE")
pytestmark = pytest.mark.skipif(not IMAGE, reason="set DSS_T10_RELEASE_COMMAND_KERNEL_IMAGE to the Ubuntu guest fixture")

_GUEST = GUEST_SESSION.replace("timeout=180, check=False", "timeout=480, check=False") + r"""
import sqlite3

release_tools = Path("/src/client/deploy")
upgrade = release_tools / "upgrade-client.sh"
rollback = release_tools / "rollback-client.sh"
python = "/opt/dss/bin/python"
reboot = Path("/root/dss-release-command-reboot.json")
pin = Path("/var/lib/dss/approved-manifest.sha256")


def version():
    script = "from importlib.metadata import version; print(version('dss_client'))"
    return run(python, "-I", "-B", "-c", script).stdout.strip()


def add_revoked(container):
    script = '''
import pwd, sys
from dss_client.authorization.store import LocalStore, local_machine_id
store = LocalStore(machine_id=local_machine_id())
store.configure("local", actor=0)
request = store.create(pwd.getpwnam("devops").pw_uid, "docker.restart", {"container": sys.argv[1]},
                       generation=store.policy_generation(), resource_id=sys.argv[1])
store.terminate(request.request_id, "REVOKED", actor=0)
print(request.request_id)
'''
    return run(python, "-I", "-B", "-c", script, container).stdout.strip()


def assert_revoked(*requests):
    with sqlite3.connect(ledger.as_uri() + "?mode=ro", uri=True) as database:
        for identifier in requests:
            assert database.execute("SELECT state FROM requests WHERE id=?", (identifier,)).fetchone() == ("REVOKED",)


def devops_status(paused=False):
    reply = run(*ssh_args("devops", "/opt/dss/bin/dssctl status"), status=1 if paused else 0)
    if paused:
        assert "DSS policy unavailable" in reply.stderr, reply.stderr
    else:
        assert json.loads(reply.stdout)["code"] == "OK"


if reboot.exists():
    proof = json.loads(reboot.read_bytes())
    assert proof["boot"] != Path("/proc/sys/kernel/random/boot_id").read_text()
    deadline = monotonic() + 125
    while not receipt.is_file() and monotonic() < deadline:
        sleep(0.1)
    assert receipt.is_file(), run("journalctl", "-b", "-u", "dss-platform-admission.service", "-n", "20").stdout
    assert version() == "0.1.0"
    assert ledger.stat().st_ino == proof["ledger"] and pin.read_text() == proof["pin"]
    assert_revoked(*proof["requests"])
    assert run(*ssh_args("aiops", "id -un")).stdout.strip() == "aiops"
    devops_status(paused=EXISTING)
    print("DSS_RELEASE_COMMAND_REBOOT_VERIFIED", flush=True)
    sys.exit()

if EXISTING:
    run("/usr/sbin/useradd", "--create-home", "--user-group", "--shell", "/bin/sh", "devops")
    site.write_bytes(site_config)
""" + GUEST_PREPARE.replace('"/wheelhouse"', '"/source-release"') + GUEST_ACTIVATE + r"""

manager = subprocess.Popen(ssh_args("aiops", "printf 'ready\\n'; exec cat"), stdin=subprocess.PIPE,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
try:
    assert select.select([manager.stdout], [], [], 10)[0] and manager.stdout.readline() == b"ready\n"
    before = add_revoked("before")
    root = ledger.stat().st_ino
    approved = pin.read_text()
    initial_ssh = config.read_bytes()
    assert version() == "0.1.0"
    print("DSS_RELEASE_COMMAND_SOURCE_VERIFIED", flush=True)
    run(upgrade, "--wheelhouse", "/candidate")
    assert version() == "0.1.1"
    devops_status()
    assert config.read_bytes() == initial_ssh
    assert not EXISTING or site.read_bytes() == site_config
    after = add_revoked("after")
    print("DSS_RELEASE_COMMAND_UPGRADE_VERIFIED", flush=True)
    if EXISTING:
        run("/opt/dss/bin/dss-admin", "pause")
    run(rollback)
    assert version() == "0.1.0"
    devops_status(paused=EXISTING)
    assert config.read_bytes() == initial_ssh
    assert not EXISTING or site.read_bytes() == site_config
    assert ledger.stat().st_ino == root and pin.read_text() == approved
    assert_revoked(before, after)
    manager.stdin.write(b"administrator retained\n")
    manager.stdin.flush()
    assert select.select([manager.stdout], [], [], 10)[0] and manager.stdout.readline() == b"administrator retained\n"
finally:
    manager.terminate()
    manager.communicate(timeout=10)
reboot.write_text(json.dumps({"boot": Path("/proc/sys/kernel/random/boot_id").read_text(),
                             "ledger": root, "pin": approved, "requests": [before, after]}))
print("DSS_RELEASE_COMMAND_ROLLBACK_VERIFIED", flush=True)
sys.exit(75)
"""


@pytest.mark.parametrize("existing", [False, True], ids=["fresh", "existing-manual-pause"])
def test_formal_client_upgrade_and_rollback_survive_reboot(existing):
    result = subprocess.run(
        ["docker", "run", "--rm", "-i", "--network", "none", IMAGE],
        input=f"EXISTING = {existing!r}\n" + _GUEST, timeout=1180, capture_output=True, text=True, check=False,
    )
    assert result.returncode == 0, result.stderr + result.stdout
    for evidence in ("SOURCE_VERIFIED", "UPGRADE_VERIFIED", "ROLLBACK_VERIFIED", "REBOOT_VERIFIED"):
        assert f"DSS_RELEASE_COMMAND_{evidence}" in result.stdout, result.stdout
    assert "DSS_KERNEL_FIXTURE_EXIT=0" in result.stdout, result.stdout
