"""Exercise site-safe addition and removal of versioned Client systemd units."""

import pytest

from test_client_install import _RUN
from test_client_release_preview import IMAGE, run_release_guest


pytestmark = pytest.mark.skipif(not IMAGE, reason="set DSS_T10_RELEASE_PREVIEW_IMAGE to the release fixture")
_GUEST = _RUN.split("session = old = None", 1)[0] + r'''
from zipfile import ZipFile

run("systemctl", "start", "ssh.socket")
run(entry, *(value if value != "/wheelhouse" else "/source-release" for value in args))
upgrade = "/src/client/deploy/upgrade-client.sh"
rollback = "/src/client/deploy/rollback-client.sh"
state = Path("/var/lib/dss-install")
wheelhouse = "/extra-unit-candidate"
unit = "dss-extra-verify.service"
path = Path("/etc/systemd/system") / unit
hold = config.read_bytes()
ledger = Path("/var/lib/dss/authorization/local.sqlite3")
inode = ledger.stat().st_ino


def check_controls():
    assert_held_by_listener()
    compare_controls()
    assert config.read_bytes() == hold and ledger.stat().st_ino == inode
    assert not (state / "release-unit-masks").exists()


def property_value(name):
    return run("systemctl", "show", unit, "-p", name, "--value", check=False).stdout.strip()


with ZipFile(next(Path(wheelhouse).glob("dss_client-*.whl"))) as candidate:
    asset = next(name for name in candidate.namelist() if name.endswith("/systemd/" + unit))
    data = candidate.read(asset)
path.write_bytes(data)
site_inode = path.stat().st_ino
run("systemctl", "daemon-reload")
conflict = run(upgrade, "--wheelhouse", wheelhouse, check=False)
assert conflict.returncode == 1 and "over a site unit" in conflict.stderr, conflict.stderr
assert path.stat().st_ino == site_inode and path.read_bytes() == data
assert not (state / "release-command.json").exists()
check_controls()
path.unlink()
run("systemctl", "daemon-reload")

controller = r"""
import subprocess, sys
sys.path.insert(0, '/src/client/deploy')
import release_command
maintain = release_command._maintain
worker = chr(10).join((
    'import os, sys',
    'sys.path.insert(0, "/src/client/deploy")',
    'import release_maintenance, release_assets',
    'restore = release_assets.restore_service_asset',
    'def interrupt(*args):',
    '    restore(*args)',
    '    os._exit(76)',
    'release_assets.restore_service_asset = interrupt',
    'raise SystemExit(release_maintenance.main(sys.argv[1:]))',
))
def intercept(action, data, descriptor, **options):
    if action != 'resume-release':
        return maintain(action, data, descriptor, **options)
    result = subprocess.run(('/opt/dss/bin/python', '-I', '-B', '-c', worker, action, data['token'],
                             '--install-lock-fd', str(descriptor), '--exchange-dir', str(options['exchange'].directory),
                             '--destination', 'published'), pass_fds=(descriptor,), check=False)
    raise ValueError('optional unit fixture exit ' + str(result.returncode))

release_command._maintain = intercept
raise SystemExit(release_command.main(['upgrade', '--wheelhouse', '/extra-unit-candidate']))
"""
interrupted = run("/usr/bin/python3", "-I", "-B", "-c", controller, check=False)
assert interrupted.returncode == 1 and "fixture exit 76" in interrupted.stderr, interrupted.stderr
assert path.read_bytes() == data and property_value("LoadState") == "masked"
assert_held_by_listener()
compare_controls()
lower = Path("/run/systemd/system") / unit
lower.parent.mkdir(parents=True, exist_ok=True)
lower.write_bytes(data)
lower_inode = lower.stat().st_ino
replay = run(upgrade, "--wheelhouse", wheelhouse, check=False)
assert replay.returncode == 1 and "over a site unit" in replay.stderr, replay.stderr
assert lower.stat().st_ino == lower_inode and lower.read_bytes() == data
assert_held_by_listener()
lower.unlink()
run(upgrade, "--wheelhouse", wheelhouse)
selected = path.stat().st_ino
assert path.read_bytes() == data and property_value("UnitFileState") == "static"
assert property_value("ActiveState") == "inactive"
run("systemctl", "start", unit)
assert property_value("ExecMainStatus") == "0"
check_controls()

revised = data.replace(b"release command", b"release diagnostic")
revision = "/extra-unit-revision"
switch_controller = controller.replace("/extra-unit-candidate", revision).replace(
    "restore = release_assets.restore_service_asset", "restore = release_assets._exchange",
).replace("release_assets.restore_service_asset = interrupt", "release_assets._exchange = interrupt")
interrupted = run("/usr/bin/python3", "-I", "-B", "-c", switch_controller, check=False)
assert interrupted.returncode == 1 and "fixture exit 76" in interrupted.stderr, interrupted.stderr
assert path.read_bytes() == revised and property_value("LoadState") == "masked"
assert_held_by_listener()
compare_controls()
run(upgrade, "--wheelhouse", revision)
assert path.read_bytes() == revised and property_value("UnitFileState") == "static"
check_controls()
run(rollback)
assert path.stat().st_ino == selected and path.read_bytes() == data
check_controls()

run(upgrade, "--wheelhouse", "/candidate")
assert not path.exists() and property_value("LoadState") == "not-found"
check_controls()
run(rollback)
assert path.stat().st_ino == selected and path.read_bytes() == data
assert property_value("UnitFileState") == "static"
check_controls()
print("DSS_EXTRA_UNIT_RELEASE_VERIFIED")
'''


def test_release_commands_add_remove_and_restore_optional_unit_with_site_controls():
    run_release_guest(_GUEST, "DSS_EXTRA_UNIT_RELEASE_VERIFIED")


_SITE_INSTALL = _RUN.split("session = old = None", 1)[0] + r'''
from zipfile import ZipFile

run("systemctl", "start", "ssh.socket")
wheelhouse = "/extra-unit-candidate"
unit = "dss-extra-verify.service"
path = Path("/etc/systemd/system") / unit
with ZipFile(next(Path(wheelhouse).glob("dss_client-*.whl"))) as candidate:
    asset = next(name for name in candidate.namelist() if name.endswith("/systemd/" + unit))
    data = candidate.read(asset)
path.write_bytes(data)
site_inode = path.stat().st_ino
run("systemctl", "daemon-reload")
result = run(entry, *(value if value != "/wheelhouse" else wheelhouse for value in args), check=False)
assert result.returncode == 1 and "over a site unit" in result.stderr, result.stderr
assert path.stat().st_ino == site_inode and path.read_bytes() == data
assert_held_by_listener()
compare_controls()
print("DSS_EXTRA_UNIT_INITIAL_SITE_OWNERSHIP_PRESERVED")
'''


def test_initial_install_leaves_same_byte_optional_site_unit_unowned():
    run_release_guest(_SITE_INSTALL, "DSS_EXTRA_UNIT_INITIAL_SITE_OWNERSHIP_PRESERVED")
