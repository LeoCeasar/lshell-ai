"""Keep actual DSS SSH sessions network-restricted through a host firewall reload."""

import os
import secrets
from time import monotonic, sleep

import pytest

from test_client_install import docker


IMAGE = os.environ.get("DSS_T10_NETWORK_IMAGE")
LOGIND_IMAGE = os.environ.get("DSS_T10_LOGIND_IMAGE")
pytestmark = pytest.mark.skipif(os.environ.get("DSS_P0_FIXTURE") == "1", reason="requires an installed Client fixture")

_RUN = r'''
import os
from pathlib import Path
import pwd
import select
import socket
import subprocess
import sys
from time import monotonic, sleep


def run(*args, check=True):
    result = subprocess.run(args, capture_output=True, text=True, timeout=25)
    if check and result.returncode:
        raise AssertionError((args, result.returncode, result.stdout, result.stderr))
    return result


def key_for(user):
    account = pwd.getpwnam(user)
    directory = Path(account.pw_dir) / ".ssh"
    directory.mkdir(mode=0o700, exist_ok=True)
    os.chown(directory, account.pw_uid, account.pw_gid)
    key = directory / "authorized_keys"
    key.write_bytes(Path("/run/fixture-key.pub").read_bytes())
    key.chmod(0o600)
    os.chown(key, account.pw_uid, account.pw_gid)


def user_environment(user, marker):
    account = pwd.getpwnam(user)
    location = Path(account.pw_dir) / ".pam_environment"
    location.write_text(f"DSS_FIXTURE_PAM_USER DEFAULT={marker}\n")
    location.chmod(0o600)
    os.chown(location, account.pw_uid, account.pw_gid)


def ssh(user, command):
    return ("/usr/bin/ssh", "-o", "BatchMode=yes", "-o", "UserKnownHostsFile=/run/fixture-known-hosts",
            "-o", "ConnectTimeout=3", "-i", "/run/fixture-key", f"{user}@127.0.0.1", command)


def await_active(unit):
    deadline = monotonic() + 8
    while monotonic() < deadline:
        if run("/usr/bin/systemctl", "is-active", unit, check=False).stdout.strip() == "active":
            return
        sleep(.1)
    raise AssertionError(run("/usr/bin/systemctl", "status", unit, check=False).stdout)


def manager_state(unit):
    return run("/usr/bin/systemctl", "show", unit, "-p", "LoadState", "-p", "MainPID", "-p", "ActiveState").stdout


def request_linger(user, uid):
    return run("/usr/sbin/runuser", "-u", user, "--", "/usr/bin/dbus-send", "--system", "--print-reply",
               "--dest=org.freedesktop.login1", "/org/freedesktop/login1", "org.freedesktop.login1.Manager.SetUserLinger",
               f"uint32:{uid}", "boolean:true", "boolean:false", check=False)


def check_devops_manager():
    state = manager_state(devops_manager)
    assert {"LoadState=masked", "MainPID=0", "ActiveState=inactive"}.issubset(state.splitlines()), state
    assert not Path("/var/lib/systemd/linger/devops").exists()
    assert run("/usr/bin/systemctl", "start", devops_manager, check=False).returncode != 0


with open("/etc/hosts", "a") as hosts:
    hosts.write("127.0.1.1 " + os.uname().nodename + "\n")
Path("/run/sshd").mkdir(mode=0o755, exist_ok=True)
run("/usr/sbin/useradd", "--create-home", "--user-group", "--shell", "/bin/sh", "aiops")
logind = sys.argv[1] == "logind"
if logind:
    required = Path("/etc/pam.d/common-session").read_text()
    assert "pam_systemd.so" in required
    run("/usr/sbin/useradd", "--create-home", "--user-group", "--shell", "/bin/sh", "devops")
    devops_uid = pwd.getpwnam("devops").pw_uid
    devops_manager = f"user@{devops_uid}.service"
    aiops_manager = f"user@{pwd.getpwnam('aiops').pw_uid}.service"
    run("/usr/bin/systemctl", "start", "dbus.service", "systemd-logind.service", "polkit.service")
    for name in ("devops", "aiops"):
        run("/usr/bin/loginctl", "enable-linger", name)
    await_active(devops_manager)
    await_active(aiops_manager)
    aiops_state = manager_state(aiops_manager)
    devops_state = manager_state(devops_manager)
Path("/etc/default/locale").write_text("DSS_FIXTURE_PAM_SYSTEM=site-locale\n")
user_environment("aiops", "aiops-locale")
run("/usr/bin/ssh-keygen", "-A")
run("/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", "/run/fixture-key")
public_key = Path("/etc/ssh/ssh_host_ed25519_key.pub").read_text().split()
Path("/run/fixture-known-hosts").write_text("127.0.0.1 " + " ".join(public_key[:2]) + "\n")
run("/usr/bin/systemctl", "start", "systemd-user-sessions.service", "ssh.socket")
arguments = ("--prepare", "--wheelhouse", "/wheelhouse", "--source", "127.0.0.1/32", "--ssh-control-user", "aiops")
if logind:
    dropin = Path("/etc/systemd/system") / (devops_manager + ".d") / "dss-site-fixture.conf"
    dropin.parent.mkdir()
    dropin.write_text("[Service]\nExecStopPost=/usr/bin/true\n")
    dropin_bytes = dropin.read_bytes()
    run("/usr/bin/systemctl", "daemon-reload")
    refused = run("/src/client/deploy/install-client.sh", *arguments, check=False)
    assert refused.returncode != 0 and "unsupported stop behavior or local overrides" in refused.stderr, refused.stderr
    assert dropin.read_bytes() == dropin_bytes and manager_state(devops_manager) == devops_state
    assert manager_state(aiops_manager) == aiops_state
    assert pwd.getpwnam("devops").pw_shell == "/bin/sh"
    dropin.unlink()
    dependent = Path("/etc/systemd/system/dss-site-dependent.service")
    dependent.write_text(f"[Unit]\nRequires={devops_manager}\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/usr/bin/true\n")
    run("/usr/bin/systemctl", "daemon-reload")
    run("/usr/bin/systemctl", "start", dependent.name)
    refused = run("/src/client/deploy/install-client.sh", *arguments, check=False)
    assert refused.returncode != 0 and "unsupported stop behavior or local overrides" in refused.stderr, refused.stderr
    assert run("/usr/bin/systemctl", "is-active", dependent.name).stdout.strip() == "active"
    assert manager_state(devops_manager) == devops_state
    run("/usr/bin/systemctl", "stop", dependent.name)
    dependent.unlink()
    run("/usr/bin/systemctl", "daemon-reload")
    interrupted = run("/usr/bin/python3", "-I", "-B", "-c", """
import os, sys
sys.path.insert(0, '/src/client/deploy')
import install, user_manager
control = user_manager.systemctl
def stop_after_mask(*args):
    if args[0] == 'stop':
        os._exit(79)
    return control(*args)
user_manager.systemctl = stop_after_mask
raise SystemExit(install.main())
""", *arguments, check=False)
    assert interrupted.returncode == 79, (interrupted.stdout, interrupted.stderr)
    partial = manager_state(devops_manager)
    assert "LoadState=masked" in partial and "ActiveState=active" in partial, partial
    assert next(line for line in partial.splitlines() if line.startswith("MainPID=")) in devops_state
    assert manager_state(aiops_manager) == aiops_state
run("/src/client/deploy/install-client.sh", *arguments)
if logind:
    check_devops_manager()
    assert manager_state(aiops_manager) == aiops_state
    assert Path("/var/lib/systemd/linger/aiops").is_file()
    denied = request_linger("devops", devops_uid)
    assert denied.returncode != 0 and "Rejected send message" in denied.stderr, denied.stderr
    assert not Path("/var/lib/systemd/linger/devops").exists()
    allowed = request_linger("aiops", pwd.getpwnam("aiops").pw_uid)
    assert allowed.returncode == 0, allowed.stderr
    override = Path("/etc/dbus-1/system.d/dss-site-fixture.conf")
    override.write_text("""<busconfig><policy context="mandatory">
    <allow send_destination="org.freedesktop.login1" send_path="/org/freedesktop/login1" send_member="SetUserLinger"/>
    </policy></busconfig>\n""")
    original_override = override.read_bytes()
    rejected = run("/src/client/deploy/install-client.sh", *arguments, check=False)
    assert rejected.returncode != 0 and "live system bus did not reject" in rejected.stderr, rejected.stderr
    assert override.read_bytes() == original_override
    assert b"DenyUsers devops" in Path("/etc/ssh/sshd_config").read_bytes()
    override.unlink()
    run("/src/client/deploy/install-client.sh", *arguments)
for user in ("root", "aiops", "devops"):
    key_for(user)
user_environment("devops", "devops-locale")
launcher = Path("/opt/dss/bin/dss-shell")
# This network/PAM fixture runs on a kernel without AppArmor. The kernel
# fixture separately exercises the installed launcher and its mandatory label.
shim = launcher.with_name("dss-shell-under-test")
shim.write_text("""#!/opt/dss/bin/python -IB
from dss_client.shell import sessions
sessions.require_session_profile = lambda: None
# This fixture needs a synthetic native probe with a live stdin handshake.
sessions.native_commands = lambda _: set()
raise SystemExit(sessions.main())
""")
shim.chmod(0o755)
launcher.write_text("""#!/bin/sh
if [ "${DSS_FIXTURE_PAM_USER+x}" = x ]; then
    echo 'unexpected user PAM environment before the DSS interpreter' >&2
    exit 90
fi
if [ "$DSS_FIXTURE_PAM_SYSTEM" != site-locale ]; then
    echo 'site PAM environment not preserved' >&2
    exit 91
fi
exec /opt/dss/bin/dss-shell-under-test "$@"
""")
launcher.chmod(0o755)
program = Path("/opt/dss/bin/dss-fixture-probe")
program.write_text("""#!/opt/dss/bin/python
import errno, socket, sys
from dss_client.broker.transport import request_once
from dss_shared.protocol import Request
if sys.argv[1] == 'wait':
    print('fixture-ready', flush=True)
    assert input().strip() == 'go'
for family in (socket.AF_INET, socket.AF_INET6):
    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        try:
            stream = socket.socket(family, kind)
        except PermissionError as error:
            assert error.errno == errno.EPERM
        else:
            stream.close()
            raise SystemExit('IP socket creation succeeded')
reply = request_once('/run/dss/broker.sock', Request('client.status', {}))
assert reply.code == 'OK', reply
with open('/proc/self/status') as status:
    assert 'NoNewPrivs:\\t1' in status.read()
print('four IP socket types blocked; broker status OK', flush=True)
""")
program.chmod(0o755)
run("/opt/dss/bin/python", "-I", "-c", """
from dss_client.policy.activation import PolicyActivation, replace_protected_file
from dss_client.policy.platform_admission import ACTIVATED, BOOT_RECEIPT, expected_receipt, requirement
from dss_client.policy.compiler import compile_policy
from dss_client.policy.merge import build_effective_policy
from dss_client.policy.registry import Registry
from dss_shared.policy import Boundary, PolicyTable
names = ('fixture.fast', 'fixture.wait')
routes = (["/opt/dss/bin/dss-fixture-probe", "fast"], ["/opt/dss/bin/dss-fixture-probe", "wait"])
registry = Registry.from_data({'version': 2, 'available': {
    name: {'routes': [{'backend': 'native', 'argv': args}]} for name, args in zip(names, routes)}})
boundary = Boundary.from_data({'version': 2, 'allowed_capabilities': list(names)})
selection = PolicyTable.from_data({'version': 2, 'default_action': 'deny', 'permissions': {
    name: {'decision': 'allow'} for name in names}})
compiled = compile_policy(build_effective_policy(registry, boundary, selection, native_enabled=True), generation=2)
activation = PolicyActivation()
activation.publish(compiled)
# The networking fixture isolates this boundary on a kernel without AppArmor.
installation = requirement(activation.gate.directory)
replace_protected_file(activation.gate.directory / ACTIVATED, installation)
replace_protected_file(BOOT_RECEIPT, expected_receipt(installation))
""")
# Apply the staged SSH configuration only in this disposable test. Production admission stays held.
run("/usr/bin/python3", "-I", "-c", """
import base64, json, sys
from pathlib import Path
sys.path.insert(0, '/src/client/deploy')
import preflight
saved = json.loads(Path('/var/lib/dss-install/ssh-cutover.json').read_bytes())
candidate = preflight.candidate_sshd(base64.b64decode(saved['original']), preflight.SSH_TEMPLATE.read_text(), ('127.0.0.1/32',))
Path('/etc/ssh/sshd_config').write_bytes(candidate)
""")
run("/usr/bin/systemctl", "reload", "ssh.service")
run("/usr/bin/systemctl", "start", "nftables.service", "dss-network.service")
identity = run(*ssh("root", "id -u"))
assert identity.stdout.strip() == "0"
assert run(*ssh("aiops", "printf '%s %s' \"$DSS_FIXTURE_PAM_USER\" \"$DSS_FIXTURE_PAM_SYSTEM\"")).stdout == (
    "aiops-locale site-locale")
first = run(*ssh("devops", str(program) + " fast"))
expected = b"four IP socket types blocked; broker status OK"
assert first.stdout.strip().encode() == expected
unavailable = run("/usr/sbin/runuser", "-u", "devops", "--", "/opt/dss/bin/python", "-I", "-c", """
from dss_client.platform import session_network
from dss_client.shell import sessions
import sys
def unavailable():
    raise OSError('fixture libseccomp unavailable')
session_network._libseccomp = unavailable
sessions.require_session_profile = lambda: None
sessions.native_commands = lambda _: set()
sys.argv = ['dss-shell', '-c', '/opt/dss/bin/dss-fixture-probe fast']
raise SystemExit(sessions.main())
""", check=False)
assert unavailable.returncode == 1 and unavailable.stdout == ""
assert unavailable.stderr.strip() == "DSS policy unavailable"
descriptor_code = """
import os, sys
from dss_client.platform.session_network import restrict_session_network
restrict_session_network()
expected = os.fstat(int(sys.argv[1])).st_ino
os.execv(sys.executable, (sys.executable, '-I', '-c',
    'import os, sys; fd = sys.argv[1]; path = "/proc/self/fd/" + fd; '
    'assert not os.path.exists(path) or os.stat(path).st_ino != int(sys.argv[2])', sys.argv[1], str(expected)))
"""
account = pwd.getpwnam("devops")
identity = {"user": account.pw_uid, "group": account.pw_gid, "extra_groups": []}
python = ("/opt/dss/bin/python", "-I", "-c", descriptor_code)
with socket.socket(socket.AF_INET) as inherited:
    probe = subprocess.run((*python, str(inherited.fileno())), stdin=subprocess.DEVNULL, capture_output=True,
                           pass_fds=(inherited.fileno(),), timeout=5, **identity)
    assert probe.returncode == 0, probe.stderr
    probe = subprocess.run((*python, str(inherited.fileno())), stdin=inherited, capture_output=True,
                           pass_fds=(inherited.fileno(),), timeout=5, **identity)
    assert probe.returncode != 0 and b"unexpected socket on a standard descriptor" in probe.stderr
admin = subprocess.Popen(ssh("aiops", "printf 'admin-ready\\n'; exec cat"), stdin=subprocess.PIPE, stdout=subprocess.PIPE)
session = subprocess.Popen(ssh("devops", str(program) + " wait"), stdin=subprocess.PIPE,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
try:
    for process, ready in ((admin, b"admin-ready\n"), (session, b"fixture-ready\n")):
        assert select.select([process.stdout], [], [], 5)[0]
        assert process.stdout.readline() == ready
    if logind:
        check_devops_manager()
        assert manager_state(aiops_manager) == aiops_state
    run("/usr/bin/systemctl", "reload", "nftables.service")
    assert run("/opt/dss/bin/dss-network", "--check", check=False).returncode != 0
    payload, errors = session.communicate(b"go\n", timeout=5)
    assert session.returncode == 0 and payload.strip() == expected, (payload, errors)
    assert run(*ssh("devops", str(program) + " fast")).stdout.strip().encode() == expected
    assert run(*ssh("root", "id -u")).stdout.strip() == "0"
    assert run(*ssh("aiops", "id -un")).stdout.strip() == "aiops"
    admin.stdin.write(b"admin-still-connected\n")
    admin.stdin.flush()
    assert select.select([admin.stdout], [], [], 5)[0]
    assert admin.stdout.readline() == b"admin-still-connected\n"
finally:
    for process in (admin, session):
        if process.poll() is None:
            process.terminate()
        process.wait(timeout=5)
'''


_BOOT_CHECK = r'''
import pwd
import subprocess
import sys
from pathlib import Path
from time import monotonic, sleep

subprocess.run(['/usr/bin/systemctl', 'start', 'dbus.service'], check=True, timeout=15)
subprocess.run(['/usr/bin/systemctl', 'stop', 'systemd-logind.service'], check=True, timeout=15)
assert subprocess.run(['/usr/bin/systemctl', 'is-active', 'systemd-logind.service'], capture_output=True).returncode != 0
sys.path.insert(0, '/src/client/deploy')
from user_manager import verify_user_manager
verify_user_manager(pwd.getpwnam('devops'), Path('/var/lib/dss-install'), Path('/opt/dss/share/dss/dbus/dss-devops-login.conf'))
subprocess.run(['/usr/bin/systemctl', 'start', 'systemd-logind.service'], check=True, timeout=15)
devops = f"user@{pwd.getpwnam('devops').pw_uid}.service"
aiops = f"user@{pwd.getpwnam('aiops').pw_uid}.service"
control = ['/usr/bin/systemctl', 'is-active', aiops]
deadline = monotonic() + 10
while subprocess.run(control, capture_output=True, timeout=5).returncode:
    assert monotonic() < deadline
    sleep(.1)
mask = subprocess.check_output(['/usr/bin/systemctl', 'show', devops, '-p', 'LoadState', '-p', 'MainPID'], text=True)
assert {'MainPID=0', 'LoadState=masked'}.issubset(mask.splitlines()), mask
assert Path('/var/lib/systemd/linger/aiops').is_file()
assert not Path('/var/lib/systemd/linger/devops').exists()
verify_user_manager(pwd.getpwnam('devops'), Path('/var/lib/dss-install'), Path('/opt/dss/share/dss/dbus/dss-devops-login.conf'))
'''


def wait_for_systemd(name):
    deadline = monotonic() + 20
    while monotonic() < deadline:
        ready = docker("exec", name, "systemctl", "show", "-p", "Version", "--value")
        if ready.returncode == 0 and ready.stdout.strip():
            return
        sleep(.25)
    pytest.fail(ready.stderr)


@pytest.mark.parametrize(("scenario", "image"), [("network", IMAGE), ("logind", LOGIND_IMAGE)], ids=("network", "logind"))
def test_deployed_ssh_shell_keeps_ip_sockets_blocked_across_firewall_reload(scenario, image):
    if not image:
        pytest.skip(f"set the fixture image for the {scenario} scenario")
    name = "dss-shell-network-" + secrets.token_hex(6)
    label = "org.dss.fixture=" + name
    created = docker("run", "-d", "--name", name, "--label", label, "--network", "none", "--privileged",
                     "--cgroupns", "private", "--tmpfs", "/run", "--tmpfs", "/run/lock", image)
    assert created.returncode == 0, created.stderr
    try:
        wait_for_systemd(name)
        result = docker("exec", "-i", name, "/usr/bin/python3", "-I", "-", scenario, input=_RUN)
        if result.returncode:
            logs = docker("exec", name, "journalctl", "--no-pager", "-n", "30", "-u", "ssh.service",
                          "-u", "nftables.service", "-u", "dss-network.service", "-u", "systemd-logind.service", "-u", "user@*")
            pytest.fail(result.stdout + result.stderr + logs.stdout + logs.stderr)
        if scenario == "logind":
            restarted = docker("restart", "--time", "4", name)
            assert restarted.returncode == 0, restarted.stderr
            wait_for_systemd(name)
            result = docker("exec", "-i", name, "/usr/bin/python3", "-I", "-", input=_BOOT_CHECK)
            assert result.returncode == 0, result.stdout + result.stderr
    finally:
        owner = docker("inspect", "--format", '{{index .Config.Labels "org.dss.fixture"}}', name)
        if owner.returncode == 0 and owner.stdout.strip() == name:
            docker("rm", "-f", name)
