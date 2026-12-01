"""Switch a real enforcing AppArmor profile with SSH fenced at both crash points."""

import os
import subprocess

import pytest

from test_client_disable_kernel import GUEST_ACTIVATE, GUEST_SESSION
from test_client_kernel import GUEST_PREPARE


IMAGE = os.environ.get("DSS_T10_APPARMOR_RELEASE_KERNEL_IMAGE")
pytestmark = pytest.mark.skipif(not IMAGE, reason="set DSS_T10_APPARMOR_RELEASE_KERNEL_IMAGE for the AppArmor release VM")

_GUEST = GUEST_SESSION.replace("timeout=180, check=False", "timeout=480, check=False") + r'''
import hashlib
from zipfile import ZipFile

mark = Path("/root/dss-apparmor-release-reboot.json")
profile = Path("/etc/apparmor.d/opt.dss.bin.dss-shell")
ownership = Path("/var/lib/dss-install/apparmor-profile.json")
python = "/opt/dss/bin/python"
apparmor = "/opt/dss/bin/dss-apparmor"
release_tools = Path("/src/client/deploy")
wheelhouse = "/apparmor-candidate"
upgrade = release_tools / "upgrade-client.sh"
rollback = release_tools / "rollback-client.sh"
boot_id = Path("/proc/sys/kernel/random/boot_id").read_text()


def version():
    script = "from importlib.metadata import version; print(version('dss_client'))"
    return run(python, "-I", "-B", "-c", script).stdout.strip()


def live_digest():
    script = "from dss_client.platform.kernel_apparmor import live_profile; print(*live_profile())"
    mode, digest = run(python, "-I", "-B", "-c", script).stdout.split()
    assert mode == "enforce" and len(digest) == 64
    return digest


def compiled_digest(template):
    result = subprocess.run(("/usr/sbin/apparmor_parser", "--config-file", "/dev/null", "-K", "-Q", "-S"),
                            input=template, capture_output=True, timeout=15, check=True)
    assert result.stdout
    return hashlib.sha256(result.stdout).hexdigest()


def verify_file():
    record = json.loads(ownership.read_bytes())
    info = profile.stat()
    assert info.st_nlink == 1 and ownership.stat().st_mode & 0o777 == 0o600
    assert record["identity"][:2] == [info.st_dev, info.st_ino]
    assert record["digest"] == hashlib.sha256(profile.read_bytes()).hexdigest()


def verify_admission(*, held):
    assert run(*ssh_args("aiops", "id -un")).stdout.strip() == "aiops"
    if held:
        ssh_hold()
        assert not receipt.exists() and not list(Path("/run/dss").glob("*.sock"))
        reply = run("systemctl", "start", "dss-broker.service", status=1)
        assert "masked" in reply.stderr
    else:
        outcome = run(*ssh_args("devops", "/opt/dss/bin/dssctl status"))
        assert json.loads(outcome.stdout)["code"] == "OK"
        run(apparmor, "--check")
        assert receipt.is_file()


def interrupt_release(action, checkpoint):
    controller = """
import subprocess
import sys
sys.path.insert(0, '/src/client/deploy')
import release_command

requested, checkpoint = sys.argv[1:]
maintain = release_command._maintain


def intercept(action, data, descriptor, **options):
    if action != 'resume-release':
        return maintain(action, data, descriptor, **options)
    recovery = chr(10).join((
        'import os, sys',
        'sys.path.insert(0, "/src/client/deploy")',
        'from dss_client.platform import kernel_apparmor',
        'import release_maintenance',
        'parse = kernel_apparmor._parse',
        'def checkpoint(*args, content):',
        '    if args != ("-r", "-B"):',
        '        return parse(*args, content=content)',
        '    if ' + repr(checkpoint) + ' == "after-reload":',
        '        parse(*args, content=content)',
        '    os._exit(76)',
        'kernel_apparmor._parse = checkpoint',
        'raise SystemExit(release_maintenance.main(sys.argv[1:]))',
    ))
    destination = 'published' if requested == 'upgrade' else 'staged'
    result = subprocess.run(('/opt/dss/bin/python', '-I', '-B', '-c', recovery, action, data['token'],
                             '--install-lock-fd', str(descriptor), '--exchange-dir', str(options['exchange'].directory),
                             '--destination', destination), pass_fds=(descriptor,), check=False)
    raise ValueError('AppArmor fixture release worker exit ' + str(result.returncode))

release_command._maintain = intercept
arguments = [requested, '--wheelhouse', '/apparmor-candidate'] if requested == 'upgrade' else [requested]
raise SystemExit(release_command.main(arguments))
"""
    result = run("/usr/bin/python3", "-I", "-B", "-c", controller, action, checkpoint, status=1)
    assert "AppArmor fixture release worker exit 76" in result.stderr, result.stderr


if mark.exists():
    proof = json.loads(mark.read_bytes())
    assert proof["boot"] != boot_id and ledger.stat().st_ino == proof["ledger"]
    verify_file()
    verify_admission(held=True)
    run(apparmor, "--check")
    if proof["phase"] == "new-file":
        assert version() == "0.1.4" and live_digest() != proof["digest"]
        assert b"audit /run/dss-apparmor-release-probe" in profile.read_bytes()
        run(upgrade, "--wheelhouse", wheelhouse)
        verify_admission(held=False)
        lookup = "from dss_client.platform.kernel_apparmor import _boot_cache_mtime; print(_boot_cache_mtime())"
        cached_mtime = int(run(python, "-I", "-B", "-c", lookup).stdout)
        assert cached_mtime > 0
        interrupt_release("rollback", "after-reload")
        assert version() == "0.1.0" and live_digest() == proof["digest"]
        assert profile.stat().st_ino == proof["profile"]
        assert profile.stat().st_mtime_ns > cached_mtime
        verify_file()
        verify_admission(held=True)
        mark.write_text(json.dumps({**proof, "boot": boot_id, "phase": "old-loaded"}))
        print("DSS_RELEASE_APPARMOR_KERNEL_RELOADED_HELD", flush=True)
        sys.exit(75)
    assert proof["phase"] == "old-loaded" and version() == "0.1.0"
    assert live_digest() == proof["digest"] and profile.stat().st_ino == proof["profile"]
    run(rollback)
    verify_admission(held=False)
    verify_file()
    assert base64.b64encode(config.read_bytes()).decode() == proof["ssh"]
    assert ledger.stat().st_ino == proof["ledger"] and profile.stat().st_ino == proof["profile"]
    assert live_digest() == proof["digest"]
    print("DSS_RELEASE_APPARMOR_RECOVERY_VERIFIED", flush=True)
    sys.exit()
''' + GUEST_PREPARE.replace('"/wheelhouse"', '"/source-release"') + GUEST_ACTIVATE + r'''
verify_file()
verify_admission(held=False)
source = {"boot": boot_id, "phase": "new-file", "digest": live_digest(), "profile": profile.stat().st_ino,
          "ledger": ledger.stat().st_ino, "ssh": base64.b64encode(config.read_bytes()).decode()}
assert version() == "0.1.0"
with ZipFile(next(Path(wheelhouse).glob("dss_client-*.whl"))) as wheel:
    name = next(name for name in wheel.namelist() if name.endswith("/apparmor/dss-login"))
    assert compiled_digest(wheel.read(name)) != source["digest"], "fixture profile has no effective rule change"
interrupt_release("upgrade", "before-reload")
assert version() == "0.1.4" and live_digest() == source["digest"]
assert b"audit /run/dss-apparmor-release-probe" in profile.read_bytes()
verify_file()
verify_admission(held=True)
mark.write_text(json.dumps(source))
print("DSS_RELEASE_APPARMOR_DISK_EXCHANGED_HELD", flush=True)
sys.exit(75)
'''


def test_release_apparmor_recovers_after_file_exchange_and_live_reload_at_reboot():
    result = subprocess.run(["docker", "run", "--rm", "-i", "--network", "none", IMAGE], input=_GUEST,
                            timeout=1350, capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stdout + result.stderr
    for marker in ("DISK_EXCHANGED_HELD", "KERNEL_RELOADED_HELD", "RECOVERY_VERIFIED"):
        assert f"DSS_RELEASE_APPARMOR_{marker}" in result.stdout, result.stdout
    assert "DSS_KERNEL_FIXTURE_EXIT=0" in result.stdout, result.stdout
