"""Run Client upgrade and rollback with real systemd and independent wheelhouses."""

import os
from pathlib import Path

import pytest

from test_client_install import _RUN
from test_client_release_preview import run_release_guest


pytestmark = pytest.mark.skipif(
    not os.environ.get("DSS_T10_RELEASE_PREVIEW_IMAGE"), reason="set DSS_T10_RELEASE_PREVIEW_IMAGE to the offline release fixture",
)

_GUEST = _RUN.split("session = old = None", 1)[0] + r'''
from hashlib import sha256

run("/usr/bin/systemctl", "start", "ssh.socket")
run(entry, *(value if value != "/wheelhouse" else "/source-release" for value in args))
python = "/opt/dss/bin/python"
upgrade = "/src/client/deploy/upgrade-client.sh"
rollback = "/src/client/deploy/rollback-client.sh"
ledger = Path("/var/lib/dss/authorization/local.sqlite3")
approval_pin = Path("/var/lib/dss/approved-manifest.sha256")
receipt = Path("/var/lib/dss-install/wheel-installed")
source = receipt.read_text().strip()
target = sha256(Path("/candidate/SHA256SUMS").read_bytes()).hexdigest()
ssh_hold_config = config.read_bytes()
original = approval_pin.read_bytes()
inode = ledger.stat().st_ino

def version():
    return run(python, "-I", "-B", "-c", "from importlib.metadata import version; print(version('dss_client'))").stdout.strip()

def add_revoked(label):
    return run(python, "-I", "-B", "-c", """
import pwd, sys
from dss_client.authorization.store import LocalStore, local_machine_id
store = LocalStore(machine_id=local_machine_id())
store.configure("local", actor=0)
request = store.create(pwd.getpwnam("devops").pw_uid, "docker.restart", {"container": sys.argv[1]},
                       generation=store.policy_generation(), resource_id=sys.argv[1])
store.terminate(request.request_id, "REVOKED", actor=0)
print(request.request_id)
""", label).stdout.strip()

def assert_revoked(*requests):
    with sqlite3.connect(ledger.as_uri() + "?mode=ro", uri=True) as db:
        for request in requests:
            assert db.execute("SELECT state FROM requests WHERE id=?", (request,)).fetchone() == ("REVOKED",)

def seed_consumed(label):
    return run(python, "-I", "-B", "-c", """
import pwd, sys
from dss_client.authorization.store import LocalStore, local_machine_id
store = LocalStore(machine_id=local_machine_id())
request = store.create(pwd.getpwnam("devops").pw_uid, "docker.restart", {"container": sys.argv[1]},
                       generation=store.policy_generation(), resource_id=sys.argv[1])
store.approve(request.request_id, actor=0)
store.consume(request, cooldown=0)
print(request.request_id)
""", label).stdout.strip()

def assert_unusable(*identifiers):
    run(python, "-I", "-B", "-c", """
import sys
from dss_client.authorization.store import ApprovalError, LocalStore, local_machine_id
store = LocalStore(machine_id=local_machine_id())
for identifier in sys.argv[1:]:
    try:
        store.approve(identifier, actor=0)
    except ApprovalError as error:
        assert str(error) == "INVALID_STATE"
    else:
        raise AssertionError("terminal approval returned to the dispatch queue")
assert not store.ready()
""", *identifiers)
    with sqlite3.connect(ledger.as_uri() + "?mode=ro", uri=True) as db:
        assert db.execute("SELECT COUNT(*) FROM submitted_resources").fetchone() == (0,)

def assert_installed(release, expected_version):
    assert (Path("/opt/dss/.dss-release")).read_text().strip() == release
    assert receipt.read_text().strip() == release
    assert version() == expected_version
    assert config.read_bytes() == ssh_hold_config
    assert not Path("/run/dss/platform-admission").exists()
    assert approval_pin.read_bytes() == original and ledger.stat().st_ino == inode
    assert run("systemctl", "is-active", "dss-broker.service").stdout.strip() == "active"
    compare_controls()

before = add_revoked("before")
consumed = seed_consumed("consumed-before")
assert_installed(source, "0.1.0")
bad = run(upgrade, "--wheelhouse", "/incompatible", check=False)
assert bad.returncode == 1 and "changed the authorization database" in bad.stderr, bad.stderr
assert_installed(source, "0.1.0")

failed_start = r"""
import subprocess, sys
sys.path.insert(0, '/src/client/deploy')
import release_command
maintain = release_command._maintain
def fail_after_candidate_start(action, data, descriptor, **options):
    if action == "resume-release":
        script = "\n".join((
            'import sys',
            'sys.path.insert(0, "/src/client/deploy")',
            'import release_maintenance',
            'def fail():',
            '    raise ValueError("fixture candidate startup verification failed")',
            'release_maintenance.verify_socket_modes = fail',
            'raise SystemExit(release_maintenance.main(sys.argv[1:]))',
        ))
        child = subprocess.run(("/opt/dss/bin/python", "-I", "-B", "-c", script, action, data["token"],
                                "--install-lock-fd", str(descriptor), "--exchange-dir",
                                str(options["exchange"].directory), "--destination", "published"),
                               pass_fds=(descriptor,), text=True, capture_output=True, check=False)
        raise ValueError(child.stderr)
    return maintain(action, data, descriptor, **options)
release_command._maintain = fail_after_candidate_start
raise SystemExit(release_command.main(['upgrade', '--wheelhouse', '/candidate']))
"""
failure = run("/usr/bin/python3", "-I", "-B", "-c", failed_start, check=False)
assert failure.returncode == 1 and "fixture candidate startup verification failed" in failure.stderr, failure.stderr
assert version() == "0.1.1" and receipt.read_text().strip() == target
assert_held_by_listener()
assert run("systemctl", "is-active", "dss-broker.service").stdout.strip() == "active"
during_failed_release = add_revoked("failed-candidate")
run(rollback)
assert_installed(source, "0.1.0")
assert_revoked(before, during_failed_release)

interrupt = r"""
import subprocess, sys
sys.path.insert(0, '/src/client/deploy')
import release_command
maintain = release_command._maintain
def stop_after_rename(action, data, descriptor, **options):
    if action == "select-release":
        script = "\n".join((
            'import os, sys',
            'sys.path.insert(0, "/src/client/deploy")',
            'import release_maintenance, release_switch',
            'swap = release_switch._exchange',
            'def moved(source, target):',
            '    swap(source, target)',
            '    os._exit(76)',
            'release_switch._exchange = moved',
            'raise SystemExit(release_maintenance.main(sys.argv[1:]))',
        ))
        child = subprocess.run(("/opt/dss/bin/python", "-I", "-B", "-c", script, action, data["token"],
                                "--install-lock-fd", str(descriptor), "--exchange-dir",
                                str(options["exchange"].directory), "--destination", "published"),
                               pass_fds=(descriptor,), check=False)
        raise ValueError("fixture stop after rename, exit " + str(child.returncode))
    return maintain(action, data, descriptor, **options)
release_command._maintain = stop_after_rename
raise SystemExit(release_command.main(['upgrade', '--wheelhouse', '/candidate']))
"""
interrupted = run("/usr/bin/python3", "-I", "-B", "-c", interrupt, check=False)
assert interrupted.returncode == 1 and "fixture stop after rename, exit 76" in interrupted.stderr, interrupted.stderr
assert version() == "0.1.1" and receipt.read_text().strip() == source
assert_held_by_listener()
assert run("systemctl", "is-active", "dss-broker.service", check=False).stdout.strip() == "inactive"
mask = Path("/etc/systemd/system.control/dss-broker.service")
assert mask.is_symlink() and str(mask.readlink()) == "/dev/null"
blocked = run("systemctl", "start", "dss-broker.service", check=False)
assert blocked.returncode != 0 and "masked" in blocked.stderr, blocked.stderr

interrupted_unmask = interrupt.replace('action == "select-release"', 'action == "resume-release"').replace(
    "release_maintenance, release_switch", "release_maintenance, release_masks",
).replace(
    "release_switch._exchange", "release_masks._move_without_replace",
).replace("fixture stop after rename", "fixture stop during unmask")
unmask = run("/usr/bin/python3", "-I", "-B", "-c", interrupted_unmask, check=False)
assert unmask.returncode == 1 and "fixture stop during unmask, exit 76" in unmask.stderr, unmask.stderr
assert_held_by_listener()
assert run("systemctl", "is-active", "dss-broker.service", check=False).stdout.strip() == "inactive"
assert list(mask.parent.glob(".dss-release-*/*.unmask"))

run(upgrade, "--wheelhouse", "/candidate")
assert_installed(target, "0.1.1")
assert not mask.exists() and not mask.is_symlink()
assert not list(mask.parent.glob(".dss-release-*/*.unmask"))
run(upgrade, "--wheelhouse", "/candidate")
assert_installed(target, "0.1.1")
after = add_revoked("after")
assert_revoked(before, during_failed_release, after)

failed_rollback = r"""
import sys
sys.path.insert(0, '/src/client/deploy')
import release_command
maintain = release_command._maintain
def fail_final_check(action, data, descriptor, **options):
    if action == "select-release":
        raise ValueError("fixture rollback state no longer compatible")
    return maintain(action, data, descriptor, **options)
release_command._maintain = fail_final_check
raise SystemExit(release_command.main(['rollback']))
"""
incompatible = run("/usr/bin/python3", "-I", "-B", "-c", failed_rollback, check=False)
assert incompatible.returncode == 1 and "rollback state no longer compatible" in incompatible.stderr, incompatible.stderr
assert not Path("/var/lib/dss-install/release-command.json").exists()
assert_installed(target, "0.1.1")

run(rollback)
assert_installed(source, "0.1.0")
assert_revoked(before, after)
assert_unusable(before, during_failed_release, after, consumed)
run(rollback)
assert_installed(source, "0.1.0")
assert_revoked(before, after)
print("DSS_RELEASE_COMMANDS_VERIFIED")
'''


def test_upgrade_commands_resume_after_exchange_and_rollback_preserves_live_ledger():
    run_release_guest(_GUEST, "DSS_RELEASE_COMMANDS_VERIFIED")


_ASSET_GUEST = r'''
import hashlib
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, "/src/client/deploy")
import release_assets
import release_masks
from release_preview import _CONTROL_ASSETS
from release_switch import _move_without_replace
from service_assets import publish_service_asset, verify_service_asset

assert release_assets._unit_scope(b"[Unit]\nDescription=Client\n[Service]\nType=oneshot\n") == [
    (b"[Unit]", b"Description=Client"),
]
try:
    release_assets._unit_scope(b"[Unit]\nDescription=Client" + bytes([92, 10]) + b"[Service]\nRequires=site.service\n")
except ValueError as error:
    assert "line continuations" in str(error)
else:
    raise AssertionError("a continued unit section marker was accepted")

with TemporaryDirectory(prefix="dss-owned-asset-", dir="/var/lib") as base:
    root = Path(base)
    previous, offered = root / "previous", root / "offered"
    for release in (previous, offered):
        for category in _CONTROL_ASSETS:
            (release / "share/dss" / category).mkdir(parents=True)

    def wheel_asset(release, name, data):
        destination = release / "share/dss" / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(data)
        return destination

    unit_name = "systemd/dss-broker.service"
    wheel_asset(previous, unit_name, b"[Unit]\nDescription=Client\n[Service]\nType=oneshot\n")
    new_unit = wheel_asset(offered, unit_name, b"[Unit]\nConflicts=ssh.service\n[Service]\nType=oneshot\n")
    try:
        release_assets.verify_service_syntax(previous, offered)
    except ValueError as error:
        assert "dependencies or boot scope changed" in str(error)
    else:
        raise AssertionError("a changed systemd dependency was accepted")
    new_unit.unlink()
    try:
        release_assets.verify_service_syntax(previous, offered)
    except ValueError as error:
        assert "coordinated deployment" in str(error) and unit_name in str(error)
    else:
        raise AssertionError("an automatically removed product unit was accepted")
    wheel_asset(offered, unit_name, (previous / "share/dss" / unit_name).read_bytes())
    name = "tmpfiles/dss.conf"
    wheel_asset(previous, name, b"d /run/dss 0750 root root -\n")
    wheel_asset(offered, name, b"d /run/dss 0750 root root -\nd /run/dss/new 0700 root root -\n")
    unit_changes, platform_changes = release_assets._changes(previous, offered)
    assert unit_changes == () and set(platform_changes) == {name}

    old = root / "old.service"
    new = root / "new.service"
    path = root / "loaded.service"
    state = root / "state"
    state.mkdir(mode=0o700)
    original = b"[Unit]\nDescription=Old Client unit\n"
    candidate = b"[Unit]\nDescription=New Client unit\n"
    old.write_bytes(original)
    new.write_bytes(candidate)
    publish_service_asset(old, path, state)
    old_inode = path.stat().st_ino
    swap = release_assets._exchange

    def interrupt(first, second):
        swap(first, second)
        raise OSError("fixture interruption after rename")

    release_assets._exchange = interrupt
    try:
        release_assets.select_service_asset(path, state, "a" * 64, old, new, forward=True)
    except OSError as error:
        assert "fixture interruption after rename" in str(error)
    else:
        raise AssertionError("no asset rename took place")
    finally:
        release_assets._exchange = swap

    release_assets.select_service_asset(path, state, "a" * 64, old, new, forward=True)
    assert path.read_bytes() == candidate
    assert verify_service_asset(path, state)["digest"] == hashlib.sha256(candidate).hexdigest()
    release_assets.select_service_asset(path, state, "a" * 64, old, new, forward=False)
    assert path.read_bytes() == original and path.stat().st_ino == old_inode
    assert verify_service_asset(path, state)["digest"] == hashlib.sha256(original).hexdigest()

    site = root / "site.service"
    site.write_bytes(original)
    publish_service_asset(old, site, state)
    site_inode = site.stat().st_ino
    try:
        release_assets.select_service_asset(site, state, "b" * 64, old, new, forward=True)
    except ValueError as error:
        assert "site-owned" in str(error)
    else:
        raise AssertionError("the deployment replaced a site-owned service asset")
    assert site.read_bytes() == original and site.stat().st_ino == site_inode

    changed = root / "raced.service"
    publish_service_asset(old, changed, state)
    site_override = root / "operator-new.service"
    site_override.write_bytes(b"[Unit]\nDescription=Administrator changed this unit\n")
    override_inode = site_override.stat().st_ino

    def interrupt_with_site_replacement(first, second):
        if first == changed:
            site_override.rename(changed)
        swap(first, second)
        raise OSError("fixture interruption after displacing administrator file")

    release_assets._exchange = interrupt_with_site_replacement
    try:
        release_assets.select_service_asset(changed, state, "c" * 64, old, new, forward=True)
    except OSError as error:
        assert "fixture interruption" in str(error)
    finally:
        release_assets._exchange = swap
    try:
        release_assets.select_service_asset(changed, state, "c" * 64, old, new, forward=False)
    except ValueError:
        pass
    else:
        raise AssertionError("the concurrent site change unexpectedly allowed the upgrade")
    assert changed.stat().st_ino == override_inode
    assert b"Administrator changed this unit" in changed.read_bytes()

    changed = root / "race-during-recovery.service"
    publish_service_asset(old, changed, state)
    site_override.write_bytes(b"Earlier site update")
    release_assets._exchange = interrupt_with_site_replacement
    try:
        release_assets.select_service_asset(changed, state, "e" * 64, old, new, forward=True)
    except OSError as error:
        assert "fixture interruption" in str(error)
    finally:
        release_assets._exchange = swap

    newest = root / "latest-site-update"
    newest.write_bytes(b"Latest site update")
    latest_inode = newest.stat().st_ino

    def replace_again(operation, first, second):
        if first == changed and newest.exists():
            newest.rename(changed)
        operation(first, second)

    release_assets._exchange = lambda first, second: replace_again(swap, first, second)
    release_assets._move_without_replace = lambda first, second: replace_again(_move_without_replace, first, second)
    try:
        release_assets.select_service_asset(changed, state, "e" * 64, old, new, forward=False)
    except ValueError:
        pass
    else:
        raise AssertionError("the deployment accepted a second concurrent site change")
    finally:
        release_assets._exchange = swap
        release_assets._move_without_replace = _move_without_replace
    assert changed.stat().st_ino == latest_inode and changed.read_bytes() == b"Latest site update"
    assert any(item.read_bytes() == b"Earlier site update" for item in root.rglob("*.installed"))

    changed = root / "interrupted-site-recovery.service"
    publish_service_asset(old, changed, state)
    site_override.write_bytes(b"Displaced site update")
    displaced_inode = site_override.stat().st_ino
    release_assets._exchange = interrupt_with_site_replacement
    try:
        release_assets.select_service_asset(changed, state, "f" * 64, old, new, forward=True)
    except OSError as error:
        assert "fixture interruption" in str(error)
    finally:
        release_assets._exchange = swap

    def interrupt_restoration(first, second):
        _move_without_replace(first, second)
        raise OSError("fixture interruption before returning the site file")

    release_assets._move_without_replace = interrupt_restoration
    try:
        release_assets.select_service_asset(changed, state, "f" * 64, old, new, forward=False)
    except OSError as error:
        assert "fixture interruption" in str(error)
    finally:
        release_assets._move_without_replace = _move_without_replace
    assert not changed.exists()
    try:
        release_assets.select_service_asset(changed, state, "f" * 64, old, new, forward=False)
    except ValueError as error:
        assert "was restored" in str(error)
    else:
        raise AssertionError("the recovered site file was treated as an owned asset")
    assert changed.stat().st_ino == displaced_inode and changed.read_bytes() == b"Displaced site update"

    control = root / "system.control"
    unit = "fixture.service"
    release_masks.CONTROL = control
    release_masks.UNITS = (unit,)
    release_masks.systemctl = lambda *_: None
    release_masks._verify_units = lambda **_: None
    release_masks._unit_fields = lambda *_: {"LoadState": "masked"}
    release_masks.mask_units(state, "d" * 64)
    mask = control / unit
    site_override = root / "operator-control.service"
    site_override.write_bytes(b"Site replacement")
    override_inode = site_override.stat().st_ino
    move = release_masks._move_without_replace

    def interrupt_unmask(first, second):
        site_override.rename(first)
        move(first, second)
        raise OSError("fixture interruption after the site mask moved")

    release_masks._move_without_replace = interrupt_unmask
    try:
        release_masks.unmask_units(state, "d" * 64)
    except OSError as error:
        assert "fixture interruption" in str(error)
    finally:
        release_masks._move_without_replace = move
    try:
        release_masks.mask_units(state, "d" * 64)
    except ValueError:
        pass
    else:
        raise AssertionError("the deployment accepted a concurrent site override")
    assert mask.stat().st_ino == override_inode and mask.read_bytes() == b"Site replacement"
print("DSS_SERVICE_ASSET_EXCHANGE_VERIFIED")
'''


def test_owned_service_asset_exchange_replays_and_preserves_site_files():
    deploy = Path(__file__).resolve().parents[2] / "client/deploy"
    files = tuple(deploy / name for name in ("release_assets.py", "release_masks.py", "release_switch.py"))
    run_release_guest(_ASSET_GUEST, "DSS_SERVICE_ASSET_EXCHANGE_VERIFIED", sources=files)


_VERSIONED_UNIT = _GUEST.split('before = add_revoked("before")', 1)[0] + r'''
before = add_revoked("before-versioned-unit")
service = Path("/etc/systemd/system/dss-guard.service")
old_content, old_inode = service.read_bytes(), service.stat().st_ino
target = sha256(Path("/service-candidate/SHA256SUMS").read_bytes()).hexdigest()
run(upgrade, "--wheelhouse", "/service-candidate")
assert_installed(target, "0.1.3")
assert "DSS_RELEASE_FIXTURE_UNIT=loaded" in run("systemctl", "show", "dss-guard.service", "-p", "Environment").stdout
assert service.stat().st_ino != old_inode
run(rollback)
assert_installed(source, "0.1.0")
assert service.stat().st_ino == old_inode and service.read_bytes() == old_content
assert "DSS_RELEASE_FIXTURE_UNIT" not in run("systemctl", "show", "dss-guard.service", "-p", "Environment").stdout
assert_revoked(before)
print("DSS_VERSIONED_SERVICE_COMMANDS_VERIFIED")
'''


def test_release_commands_switch_and_restore_an_install_owned_systemd_unit():
    run_release_guest(_VERSIONED_UNIT, "DSS_VERSIONED_SERVICE_COMMANDS_VERIFIED")


_MANAGED = _GUEST.split('before = add_revoked("before")', 1)[0] + r'''
before = add_revoked("before-binding")
old_grant = run(python, "-I", "-B", "-c", """
import pwd
from dss_client.authorization.store import LocalStore, local_machine_id
store = LocalStore(machine_id=local_machine_id())
request = store.create(pwd.getpwnam("devops").pw_uid, "docker.restart", {"container": "old-grant"},
                       generation=store.policy_generation(), resource_id="old-grant")
store.issue(request.request_id, actor=0)
print(request.request_id)
""").stdout.strip()
overrides = Path("/etc/dss/local-overrides.yaml")
overrides.write_text("version: 2\ndefault_action: deny\npermissions:\n  system.uptime:\n    decision: deny\n")
run(python, "-I", "-B", "/fixture/seed-managed.py")
original = approval_pin.read_bytes()
ssh_hold_config = config.read_bytes()
approved_override = overrides.stat().st_ino, overrides.read_bytes()

def bound_state():
    status = json.loads(run("/opt/dss/bin/dss-admin", "server", "status").stdout)
    assert status["mode"] == status["phase"] == "managed"
    assert status["machine_id"] == "release-preview-fixture" and status["binding_generation"] == 1
    with sqlite3.connect(ledger.as_uri() + "?mode=ro", uri=True) as db:
        binding = db.execute("SELECT serial, local_generation, lease, credential FROM managed_binding").fetchone()
        applied = db.execute("SELECT stamp FROM binding_active_stamp").fetchone()
        assert binding and applied and binding[1] == status["policy_generation"]
    return status, binding, applied

baseline = bound_state()
run(upgrade, "--wheelhouse", "/candidate")
assert_installed(target, "0.1.1")
assert bound_state() == baseline
assert (overrides.stat().st_ino, overrides.read_bytes()) == approved_override
run(rollback)
assert_installed(source, "0.1.0")
assert bound_state() == baseline
assert (overrides.stat().st_ino, overrides.read_bytes()) == approved_override
assert_revoked(before, old_grant)
run(python, "-I", "-B", "-c", """
import json, sqlite3, sys
from dss_client.authorization.store import ApprovalError, LocalStore, local_machine_id
from dss_shared.authorization import OperationBinding
with sqlite3.connect("file:/var/lib/dss/authorization/local.sqlite3?mode=ro", uri=True) as db:
    row = db.execute("SELECT binding FROM requests WHERE id=?", (sys.argv[1],)).fetchone()
    assert db.execute("SELECT COUNT(*) FROM submitted_resources").fetchone() == (0,)
store = LocalStore(machine_id=local_machine_id())
try:
    store.consume(OperationBinding(**json.loads(row[0])), cooldown=0)
except ApprovalError as error:
    assert str(error) == "BINDING_CHANGED"
else:
    raise AssertionError("a previous generation grant could be consumed")
assert not store.ready()
""", old_grant)
print("DSS_MANAGED_RELEASE_COMMANDS_VERIFIED")
'''


def test_release_commands_preserve_managed_binding_and_local_overrides():
    run_release_guest(_MANAGED, "DSS_MANAGED_RELEASE_COMMANDS_VERIFIED")
