"""Reboot during an auditd release transaction while retaining a site audit rule."""

import os
import subprocess

import pytest

from test_client_disable_kernel import GUEST_ACTIVATE, GUEST_SESSION
from test_client_kernel import GUEST_PREPARE


IMAGE = os.environ.get("DSS_T10_AUDIT_RELEASE_KERNEL_IMAGE")
pytestmark = pytest.mark.skipif(not IMAGE, reason="set DSS_T10_AUDIT_RELEASE_KERNEL_IMAGE for the auditd release VM")

_GUEST = GUEST_SESSION.replace("timeout=180, check=False", "timeout=480, check=False") + r'''
from hashlib import sha256

mark = Path("/root/dss-audit-release-reboot.json")
rule = Path("/etc/audit/rules.d/40-dss-client.rules")
site_rule = Path("/etc/audit/rules.d/30-dss-release-test-site.rules")
site_text = b"-w /etc/hostname -p wa -k dss_fixture_site\n"
owned = Path("/var/lib/dss-install/auditd-rules.json")
python = "/opt/dss/bin/python"
audit = "/opt/dss/bin/dss-kernel-audit"
auditctl = "/usr/sbin/auditctl"
template = Path("/opt/dss/share/dss/auditd/denied-connect.rules")
candidate_template = Path("/root/dss-release-candidate-audit.rules")
scripts = Path("/src/client/deploy")
wheelhouse = "/audit-candidate"
upgrade = scripts / "upgrade-client.sh"
rollback = scripts / "rollback-client.sh"
boot_id = Path("/proc/sys/kernel/random/boot_id").read_text()


def version():
    script = "from importlib.metadata import version; print(version('dss_client'))"
    return run(python, "-I", "-B", "-c", script).stdout.strip()


def live_rules():
    return sorted(run(auditctl, "-l", "-k", "dss_ipc_denied").stdout.splitlines())


def verify_file():
    info = rule.stat()
    proof = json.loads(owned.read_bytes())
    assert info.st_nlink == 1 and info.st_mode & 0o777 == 0o600
    assert proof["identity"][:2] == [info.st_dev, info.st_ino]
    assert proof["digest"] == sha256(rule.read_bytes()).hexdigest()


def verify_site(proof):
    assert site_rule.read_bytes() == site_text and site_rule.stat().st_ino == proof["site_inode"]
    assert run(auditctl, "-l", "-k", "dss_fixture_site").stdout == proof["site_live"]


def verify_admission(*, held):
    assert run(*ssh_args("aiops", "id -un")).stdout.strip() == "aiops"
    if held:
        ssh_hold()
        assert not receipt.exists() and not list(Path("/run/dss").glob("*.sock"))
        assert "masked" in run("systemctl", "start", "dss-broker.service", status=1).stderr
    else:
        assert json.loads(run(*ssh_args("devops", "/opt/dss/bin/dssctl status")).stdout)["code"] == "OK"
        run(audit, "--check")
        assert receipt.exists()


def interrupt_release(requested):
    controller = """
import subprocess
import sys
sys.path.insert(0, '/src/client/deploy')
import release_command

requested = sys.argv[1]
maintain = release_command._maintain
worker = chr(10).join((
    'import os, sys',
    'sys.path.insert(0, "/src/client/deploy")',
    'from dss_client.platform import kernel_audit',
    'import release_maintenance',
    'run, verb = kernel_audit._run, sys.argv.pop(1)',
    'def interrupt(program, *args, **kwargs):',
    '    result = run(program, *args, **kwargs)',
    '    if program == kernel_audit.AUDITCTL and args[0] == verb and not result.returncode:',
    '        os._exit(76)',
    '    return result',
    'kernel_audit._run = interrupt',
    'raise SystemExit(release_maintenance.main(sys.argv[1:]))',
))

def intercept(action, data, descriptor, **options):
    if action != 'resume-release':
        return maintain(action, data, descriptor, **options)
    destination, verb = ('published', '-a') if requested == 'upgrade' else ('staged', '-d')
    result = subprocess.run(('/opt/dss/bin/python', '-I', '-B', '-c', worker, verb, action, data['token'],
                             '--install-lock-fd', str(descriptor), '--exchange-dir', str(options['exchange'].directory),
                             '--destination', destination), pass_fds=(descriptor,), check=False)
    raise ValueError('audit fixture release worker exit ' + str(result.returncode))

release_command._maintain = intercept
arguments = [requested, '--wheelhouse', '/audit-candidate'] if requested == 'upgrade' else [requested]
raise SystemExit(release_command.main(arguments))
"""
    result = run("/usr/bin/python3", "-I", "-B", "-c", controller, requested, status=1)
    assert "audit fixture release worker exit 76" in result.stderr, result.stderr


if mark.exists():
    proof = json.loads(mark.read_bytes())
    assert proof["boot"] != boot_id and ledger.stat().st_ino == proof["ledger"]
    verify_file()
    verify_site(proof)
    verify_admission(held=True)
    if proof["phase"] == "added":
        assert version() == "0.1.5"
        assert len(live_rules()) == len(proof["live"]) and any("success=0" in row for row in live_rules())
        run(upgrade, "--wheelhouse", wheelhouse)
        verify_admission(held=False)
        candidate_template.write_bytes(template.read_bytes())
        interrupt_release("rollback")
        assert version() == "0.1.0" and live_rules() == proof["live"]
        assert rule.stat().st_ino == proof["file_inode"]
        verify_file()
        verify_site(proof)
        verify_admission(held=True)
        mark.write_text(json.dumps({**proof, "phase": "removed", "boot": boot_id}))
        print("DSS_AUDIT_RELEASE_RULE_REMOVED_HELD", flush=True)
        sys.exit(75)
    assert proof["phase"] == "removed" and version() == "0.1.0"
    assert live_rules() == proof["live"] and rule.stat().st_ino == proof["file_inode"]
    run(rollback)
    verify_admission(held=False)
    assert base64.b64encode(config.read_bytes()).decode() == proof["ssh"]
    assert ledger.stat().st_ino == proof["ledger"] and sha256(rule.read_bytes()).hexdigest() == proof["digest"]
    verify_site(proof)
    print("DSS_AUDIT_RELEASE_RECOVERY_VERIFIED", flush=True)
    check = """
import sys
from pathlib import Path
from dss_client.platform.kernel_audit import check_audit_release
check_audit_release(*map(Path, sys.argv[1:]))
"""
    precheck = (python, "-I", "-B", "-c", check, str(template), str(candidate_template), str(owned.parent))
    conflicting_file = rule.parent / "80-dss-release-test-conflict.rules"
    conflicting_file.write_bytes(rule.read_bytes())
    conflicting_file.chmod(0o600)
    assert "reserved DSS audit key" in run(*precheck, status=1).stderr
    assert conflicting_file.read_bytes() == rule.read_bytes() and live_rules() == proof["live"]
    overlapping = ("always,exit", "-F", "arch=b64", "-S", "connect", "-F", f"uid={pwd.getpwnam('devops').pw_uid}",
                   "-k", "dss_fixture_overlap")
    conflicting_file.write_text("-a " + " ".join(overlapping) + "\n", encoding="ascii")
    assert "overlapping site audit rule" in run(*precheck, status=1).stderr
    conflicting_file.unlink()
    run(auditctl, "-a", *overlapping)
    assert "overlapping site audit rule" in run(*precheck, status=1).stderr
    assert "dss_fixture_overlap" in run(auditctl, "-l", "-k", "dss_fixture_overlap").stdout
    assert live_rules() == proof["live"]
    run(auditctl, "-d", *overlapping)
    print("DSS_AUDIT_RELEASE_SITE_CONFLICTS_REFUSED", flush=True)
    run(auditctl, "-e", "2")
    refused = run(upgrade, "--wheelhouse", wheelhouse, status=1)
    assert "kernel audit rules are locked" in refused.stderr, refused.stderr
    assert version() == "0.1.0" and live_rules() == proof["live"]
    assert rule.stat().st_ino == proof["file_inode"] and not (owned.parent / "release-command.json").exists()
    verify_file()
    verify_site(proof)
    verify_admission(held=False)
    print("DSS_AUDIT_RELEASE_IMMUTABLE_REFUSED", flush=True)
    sys.exit()
''' + GUEST_PREPARE.replace('"/wheelhouse"', '"/source-release"') + GUEST_ACTIVATE + r'''
site_rule.write_bytes(site_text)
site_rule.chmod(0o600)
run(auditctl, "-w", "/etc/hostname", "-p", "wa", "-k", "dss_fixture_site")
verify_file()
verify_admission(held=False)
proof = {"phase": "added", "boot": boot_id, "file_inode": rule.stat().st_ino,
         "digest": sha256(rule.read_bytes()).hexdigest(), "live": live_rules(), "ledger": ledger.stat().st_ino,
         "site_inode": site_rule.stat().st_ino, "site_live": run(auditctl, "-l", "-k", "dss_fixture_site").stdout,
         "ssh": base64.b64encode(config.read_bytes()).decode()}
assert version() == "0.1.0" and all("success=0" not in row for row in proof["live"])
interrupt_release("upgrade")
assert version() == "0.1.5" and b"success=0" in rule.read_bytes()
current = live_rules()
assert set(proof["live"]) < set(current) and len(current) == len(proof["live"]) + 1
verify_file()
verify_site(proof)
verify_admission(held=True)
mark.write_text(json.dumps(proof))
print("DSS_AUDIT_RELEASE_NEW_RULE_ADDED_HELD", flush=True)
sys.exit(75)
'''


def test_auditd_release_recovers_with_sites_rules_intact_and_ssh_held_at_reboot():
    result = subprocess.run(["docker", "run", "--rm", "-i", "--network", "none", IMAGE], input=_GUEST,
                            timeout=1350, capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stdout + result.stderr
    for marker in ("NEW_RULE_ADDED_HELD", "RULE_REMOVED_HELD", "RECOVERY_VERIFIED",
                   "SITE_CONFLICTS_REFUSED", "IMMUTABLE_REFUSED"):
        assert f"DSS_AUDIT_RELEASE_{marker}" in result.stdout, result.stdout
    assert "DSS_KERNEL_FIXTURE_EXIT=0" in result.stdout, result.stdout
