"""Reboot after a partial Client unit exchange and recover through the release command."""

import os
import subprocess

import pytest

from test_client_disable_kernel import GUEST_ACTIVATE, GUEST_SESSION
from test_client_kernel import GUEST_PREPARE


IMAGE = os.environ.get("DSS_T10_RELEASE_COMMAND_KERNEL_IMAGE")
pytestmark = pytest.mark.skipif(not IMAGE, reason="set DSS_T10_RELEASE_COMMAND_KERNEL_IMAGE to the Ubuntu guest fixture")

_GUEST = GUEST_SESSION.replace("timeout=180, check=False", "timeout=480, check=False") + r"""
import hashlib

mark = Path("/root/dss-release-mask-reboot.json")
deploy_tools = Path("/src/client/deploy")
upgrade = deploy_tools / "upgrade-client.sh"
rollback = deploy_tools / "rollback-client.sh"
wheelhouse = "/service-candidate"
python = "/opt/dss/bin/python"
units = ("dss-broker.service", "dss-guard.service")
marker = "DSS_RELEASE_FIXTURE_UNIT=loaded"


def product_version():
    return run(python, "-I", "-B", "-c", "from importlib.metadata import version; print(version('dss_client'))").stdout.strip()


def changed_units():
    return [unit for unit in units if marker in (Path("/etc/systemd/system") / unit).read_text()]


if mark.exists():
    previous = json.loads(mark.read_bytes())
    assert previous["boot"] != Path("/proc/sys/kernel/random/boot_id").read_text()
    assert product_version() == "0.1.3" and changed_units() == previous["changed"]
    assert hashlib.sha256(ledger.read_bytes()).hexdigest() == previous["ledger"]
    assert not EXISTING or (site.read_bytes() == site_config and site.stat().st_ino == previous["site_inode"])
    assert not list(Path("/run/dss").glob("*.sock")) and not receipt.exists()
    for unit in units:
        mask = Path("/etc/systemd/system.control") / unit
        assert mask.is_symlink() and str(mask.readlink()) == "/dev/null"
        assert run("systemctl", "show", unit, "-p", "LoadState", "--value").stdout.strip() == "masked"
        assert run("systemctl", "show", unit, "-p", "MainPID", "--value").stdout.strip() == "0"
        assert "masked" in run("systemctl", "start", unit, status=1).stderr
    assert run(*ssh_args("aiops", "id -un")).stdout.strip() == "aiops"
    ssh_hold()
    print("DSS_RELEASE_PARTIAL_BOOT_MASKS_VERIFIED", flush=True)
    run(upgrade, "--wheelhouse", wheelhouse)
    assert changed_units() == list(units)
    for unit in units:
        assert not os.path.lexists(Path("/etc/systemd/system.control") / unit)
        assert marker in run("systemctl", "show", unit, "-p", "Environment", "--value").stdout
    assert base64.b64encode(config.read_bytes()).decode() == previous["ssh"]
    assert json.loads(run(*ssh_args("devops", "/opt/dss/bin/dssctl status")).stdout)["code"] == "OK"
    run(rollback)
    assert product_version() == "0.1.0" and not changed_units()
    assert not EXISTING or (site.read_bytes() == site_config and site.stat().st_ino == previous["site_inode"])
    assert json.loads(run(*ssh_args("devops", "/opt/dss/bin/dssctl status")).stdout)["code"] == "OK"
    assert run(*ssh_args("aiops", "id -un")).stdout.strip() == "aiops"
    print("DSS_RELEASE_PARTIAL_BOOT_RECOVERY_VERIFIED", flush=True)
    sys.exit()

if EXISTING:
    run("/usr/sbin/useradd", "--create-home", "--user-group", "--shell", "/bin/sh", "devops")
    site.write_bytes(site_config)
""" + GUEST_PREPARE.replace('"/wheelhouse"', '"/source-release"') + GUEST_ACTIVATE + r"""
assert product_version() == "0.1.0" and not changed_units()
ssh = base64.b64encode(config.read_bytes()).decode()
interrupted = '''
import subprocess
import sys
sys.path.insert(0, "/src/client/deploy")
import release_command

maintain = release_command._maintain


def intercept(action, data, descriptor, **options):
    if action != "resume-release":
        return maintain(action, data, descriptor, **options)
    recovery = "\\n".join((
        'import os, sys',
        'sys.path.insert(0, "/src/client/deploy")',
        'import release_assets, release_maintenance',
        'select = release_assets.select_service_asset',
        'def select_then_exit(*args, **kwargs):',
        '    select(*args, **kwargs)',
        '    os._exit(76)',
        'release_assets.select_service_asset = select_then_exit',
        'raise SystemExit(release_maintenance.main(sys.argv[1:]))',
    ))
    result = subprocess.run(("/opt/dss/bin/python", "-I", "-B", "-c", recovery, action, data["token"],
                             "--install-lock-fd", str(descriptor), "--exchange-dir", str(options["exchange"].directory),
                             "--destination", "published"), pass_fds=(descriptor,), check=False)
    raise ValueError("stopped after one unit exchange: " + str(result.returncode))

release_command._maintain = intercept
raise SystemExit(release_command.main(["upgrade", "--wheelhouse", sys.argv[1]]))
'''
result = run("/usr/bin/python3", "-I", "-B", "-c", interrupted, wheelhouse, status=1)
assert "stopped after one unit exchange: 76" in result.stderr, result.stderr
assert product_version() == "0.1.3" and len(changed_units()) == 1 and not receipt.exists()
assert not list(Path("/run/dss").glob("*.sock"))
ssh_hold()
assert run(*ssh_args("aiops", "id -un")).stdout.strip() == "aiops"
mark.write_text(json.dumps({"boot": Path("/proc/sys/kernel/random/boot_id").read_text(), "changed": changed_units(),
                            "ledger": hashlib.sha256(ledger.read_bytes()).hexdigest(), "ssh": ssh,
                            "site_inode": site.stat().st_ino if EXISTING else None}))
print("DSS_RELEASE_PARTIAL_EXCHANGE_READY", flush=True)
sys.exit(75)
"""


@pytest.mark.parametrize("existing", [False, True], ids=["fresh", "existing-site"])
def test_reboot_after_partial_unit_exchange_keeps_services_stopped_until_recovery(existing):
    result = subprocess.run(
        ["docker", "run", "--rm", "-i", "--network", "none", IMAGE],
        input=f"EXISTING = {existing!r}\n" + _GUEST, timeout=1500, capture_output=True, text=True, check=False,
    )
    assert result.returncode == 0, result.stderr + result.stdout
    for event in ("PARTIAL_EXCHANGE_READY", "PARTIAL_BOOT_MASKS_VERIFIED", "PARTIAL_BOOT_RECOVERY_VERIFIED"):
        assert f"DSS_RELEASE_{event}" in result.stdout, result.stdout
    assert "DSS_KERNEL_FIXTURE_EXIT=0" in result.stdout, result.stdout
