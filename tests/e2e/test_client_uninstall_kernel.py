"""Verify Client retirement on Ubuntu with real SSH, service recovery and reboot."""

import os
import subprocess

import pytest

from test_client_disable_kernel import GUEST_ACTIVATE, GUEST_SESSION
from test_client_kernel import GUEST_PREPARE


IMAGE = os.environ.get("DSS_T10_UNINSTALL_IMAGE")
pytestmark = pytest.mark.skipif(not IMAGE, reason="set DSS_T10_UNINSTALL_IMAGE to the Ubuntu guest fixture")

_GUEST = GUEST_SESSION + r"""
import sqlite3
from zipfile import ZipFile

uninstall = "/src/client/deploy/uninstall-client.sh"
reboot = Path("/root/dss-retirement-reboot")
journal = Path("/var/lib/dss-install/retirement")
units = Path("/etc/systemd/system")
site_unit = units / "dss-http.service"
site_boot = units / "multi-user.target.wants/dss-client.target"
managed_boot = site_boot.with_name("dss-platform-admission.service")
saved_evidence = Path("/root/dss-retirement-evidence.json")
execution_log = Path("/var/log/dss/broker/uninstall-fixture.txt")
cron_spool = Path("/var/spool/cron/crontabs/devops")
release = Path("/opt/dss")
app_units = ("dss-platform-admission.service", "dss-client.target", "dss-broker.service", "dss-runtime.service",
             "dss-guard.service", "dss-guard.socket", "dss-http.service", "dss-http.socket", "dss-network.service",
             "dss-audit-rotate@root.timer", "dss-audit-rotate@dss-guard.timer", "dss-audit-rotate@root.service",
             "dss-audit-rotate@dss-guard.service")


def stopped():
    for unit in app_units:
        reply = subprocess.run(("/usr/bin/systemctl", "is-active", unit), capture_output=True, text=True, timeout=10)
        assert reply.stdout.strip() in ("inactive", "failed", "unknown"), (unit, reply.stdout)
    assert not any(Path("/run/dss").glob("*.sock"))


def retained():
    expected = json.loads(saved_evidence.read_bytes())
    with sqlite3.connect(ledger.as_uri() + "?mode=ro", uri=True) as db:
        assert db.execute("SELECT state FROM requests WHERE id=?", (expected["request"],)).fetchone() == ("REVOKED",)
    assert execution_log.read_bytes() == b"protected execution evidence\n"
    assert (Path("/var/lib/dss/control/platform-hold")).is_file()
    assert not receipt.exists()
    if EXISTING:
        saved = Path(expected["at_spool"])
        assert cron_spool.read_bytes().hex() == expected["cron"]
        assert saved.read_bytes().hex() == expected["at"]
        assert not Path("/home/devops/dss-retired-cron-executed").exists()
        assert not Path("/home/devops/dss-retired-at-executed").exists()
        assert site.read_bytes() == site_config
        assert site_unit.stat().st_ino == expected["site_inode"]
        assert site_boot.is_symlink() and os.readlink(site_boot) == "../dss-client.target"


def retired():
    assert not release.exists()
    assert not os.path.lexists(managed_boot)
    assert not Path("/etc/tmpfiles.d/dss.conf").exists()
    assert not (units / "dss-broker.service").exists()
    archive = Path("/opt/dss-retired") / journal.read_text().strip()
    assert archive.is_dir() and (archive / "bin/dssctl").is_file()
    assert archive.parent.stat().st_mode & 0o777 == 0o700
    assert (archive / ".dss-release").read_bytes() == journal.read_bytes()
    stopped()
    disabled_account()
    retained()
    assert run(*ssh_args("aiops", "id -un")).stdout.strip() == "aiops"
    ssh_hold()


if reboot.exists():
    assert reboot.read_text() != Path("/proc/sys/kernel/random/boot_id").read_text()
    run("/usr/bin/systemctl", "start", "cron.service", "atd.service")
    retired()
    run(uninstall)
    retired()
    print("DSS_CLIENT_UNINSTALL_REBOOT_VERIFIED", flush=True)
    sys.exit()

if EXISTING:
    run("/usr/sbin/useradd", "--create-home", "--user-group", "--shell", "/bin/sh", "devops")
    site.write_bytes(site_config)
    wheel = next(Path("/wheelhouse").glob("dss_client-*.whl"))
    with ZipFile(wheel) as archive:
        entry, = [name for name in archive.namelist() if name.endswith("/systemd/dss-http.service")]
        site_unit.write_bytes(archive.read(entry))
    site_boot.symlink_to("../dss-client.target")
    account = pwd.getpwnam("devops")
    result = subprocess.run(("/usr/bin/crontab", "-"), input="@reboot /usr/bin/touch /home/devops/dss-retired-cron-executed\n",
                            user=account.pw_uid, group=account.pw_gid, extra_groups=[], text=True, capture_output=True)
    assert result.returncode == 0, result.stderr
    Path("/etc/at.allow").write_text("devops\naiops\n")
    result = subprocess.run(("/usr/bin/at", "now", "+", "1", "day"),
                            input="/usr/bin/touch /home/devops/dss-retired-at-executed\n",
                            user=account.pw_uid, group=account.pw_gid, extra_groups=[], text=True, capture_output=True)
    assert result.returncode == 0, result.stderr
    at_spool, = [path for path in Path("/var/spool/cron/atjobs").iterdir() if path.stat().st_uid == account.pw_uid]
    original_spool = {"site_inode": site_unit.stat().st_ino, "cron": cron_spool.read_bytes().hex(),
                      "at_spool": str(at_spool), "at": at_spool.read_bytes().hex()}
else:
    original_spool = {}
""" + GUEST_PREPARE + GUEST_ACTIVATE + r"""
request = run("/opt/dss/bin/python", "-I", "-c", '''
import pwd
from dss_client.authorization.store import LocalStore, local_machine_id
store = LocalStore(machine_id=local_machine_id())
store.configure("local", actor=0)
request = store.create(pwd.getpwnam("devops").pw_uid, "docker.restart", {"container": "fixture"},
                       generation=store.policy_generation(), resource_id="fixture")
store.terminate(request.request_id, "REVOKED", actor=0)
print(request.request_id)
''').stdout.strip()
saved_evidence.write_text(json.dumps({"request": request, **original_spool}))
execution_log.write_bytes(b"protected execution evidence\n")

managed = subprocess.Popen(ssh_args("aiops", "printf 'ready\n'; exec cat"), stdin=subprocess.PIPE,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
try:
    assert select.select([managed.stdout], [], [], 10)[0] and managed.stdout.readline() == b"ready\n"
    assert json.loads(run(*ssh_args("devops", "/opt/dss/bin/dssctl status")).stdout)["code"] == "OK"

    if EXISTING:
        external = units / "site-keep-client.target"
        external.write_text("[Unit]\nUpholds=dss-broker.service\n")
        run("/usr/bin/systemctl", "daemon-reload")
        run("/usr/bin/systemctl", "start", external.name)
        failure = run(uninstall, status=1)
        assert "systemd unit or site dependencies" in failure.stderr, failure.stderr
        assert external.exists() and not journal.exists() and release.exists()
        disabled_account()
        run("/usr/bin/systemctl", "stop", external.name)
        external.unlink()
        run("/usr/bin/systemctl", "daemon-reload")

    interrupt = r'''
import os
import sys
from pathlib import Path
sys.path.insert(0, "/src/client/deploy")
import uninstall, service_assets
from dss_client.platform import persistent_file
if sys.argv[1] == "existing":
    remove = service_assets.remove_service_asset
    def stop_after_journal(path, state):
        if (state / uninstall.RETIREMENT).exists():
            os._exit(78)
        return remove(path, state)
    service_assets.remove_service_asset = stop_after_journal
else:
    move = persistent_file.rename_without_replace
    def stop_before_moving_product(source, destination):
        if source == uninstall.PRODUCT:
            os._exit(78)
        return move(source, destination)
    persistent_file.rename_without_replace = stop_before_moving_product
raise SystemExit(uninstall.main([]))
'''
    run("/opt/dss/bin/python", "-I", "-B", "-c", interrupt, "existing" if EXISTING else "fresh", status=78)
    assert journal.is_file() and release.is_dir()
    stopped()
    disabled_account()
    if EXISTING:
        run("/usr/bin/systemctl", "start", "dss-client.target")
    run(uninstall)
    retired()
    run(uninstall)
    retired()
    managed.stdin.write(b"manager still connected\n")
    managed.stdin.flush()
    assert select.select([managed.stdout], [], [], 10)[0]
    assert managed.stdout.readline() == b"manager still connected\n"
finally:
    managed.terminate()
    managed.communicate(timeout=10)

reboot.write_text(Path("/proc/sys/kernel/random/boot_id").read_text())
print("DSS_CLIENT_UNINSTALL_VERIFIED", flush=True)
sys.exit(75)
"""


@pytest.mark.parametrize("existing", [False, True], ids=["fresh", "existing"])
def test_uninstall_resumes_without_reopening_the_client(existing):
    result = subprocess.run(["docker", "run", "--rm", "-i", "--network", "none", IMAGE],
                            input=f"EXISTING = {existing!r}\n" + _GUEST, timeout=600, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr + result.stdout
    assert "DSS_KERNEL_FIXTURE_EXIT=0" in result.stdout, result.stdout
    assert "DSS_CLIENT_UNINSTALL_VERIFIED" in result.stdout, result.stdout
    assert "DSS_CLIENT_UNINSTALL_REBOOT_VERIFIED" in result.stdout, result.stdout
