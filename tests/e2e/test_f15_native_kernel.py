"""Qualify the stock lshell native path on an enforcing Ubuntu kernel."""

from hashlib import sha256
import os
from pathlib import Path
import subprocess

import pytest

from test_client_kernel import GUEST_COMMON


_WHEEL = "limited_shell-0.12.0rc1-py3-none-any.whl"
_DIGEST = "61ddccb9a9a92a2e31b833072515ae8d5fafbe2321269fd9e1a6e0a46f703eb3"
_ROOT = Path(__file__).resolve().parents[2]

_AFTER_REBOOT = r'''
import hashlib
import json

signoff_state = Path("/root/dss-f15-signoff.json")
if signoff_state.exists():
    proof = json.loads(signoff_state.read_bytes())
    assert proof["boot"] != Path("/proc/sys/kernel/random/boot_id").read_text()
    assert hashlib.sha256(Path("/wheelhouse/SHA256SUMS").read_bytes()).hexdigest() == proof["release"]
    site = Path("/etc/ssh/sshd_config.d/75-dss-f15-site.conf")
    assert (site.stat().st_ino, site.read_text()) == (proof["site_inode"], proof["site"])
    sshd = Path("/etc/ssh/dss-f15-sshd")
    assert sshd.read_text() == proof["sshd"]
    deadline = monotonic() + 100
    units = ("apparmor.service", "dss-native-audit.service", "dss-f15-sshd.service")
    while monotonic() < deadline:
        ready = subprocess.run(["/usr/bin/systemctl", "is-active", *units], capture_output=True, text=True)
        if ready.returncode == 0 and Path("/run/dss/native-audit.sock").is_socket():
            break
        sleep(0.2)
    else:
        raise AssertionError(run("/usr/bin/journalctl", "-b", "-u", "dss-native-audit.service",
                                 "-u", "dss-f15-sshd.service", "--no-pager").stdout)
    run("/opt/dss/bin/python", "-IB", "-c", """
from dss_client.platform.native_apparmor import verified_profiles
from dss_client.platform.kernel_apparmor import live_profile
assert live_profile()[0] == 'enforce'
assert set(verified_profiles()) == {'dss-native-command', 'dss-native-request'}
""")
    log_dir = Path("/var/log/dss/native")
    def read_after_reboot():
        return [json.loads(line) for path in sorted(log_dir.glob("*.jsonl")) for line in path.read_text().splitlines()]
    before = read_after_reboot()
    assert [row["event_id"] for row in before] == proof["events"]
    def boot_ssh(user, command):
        return ("/usr/bin/ssh", "-T", "-p", "2222", "-i", "/root/dss-f15-key", "-o", "BatchMode=yes",
                "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=/root/dss-f15-known-hosts",
                user + "@127.0.0.1", command)
    assert run(*boot_ssh("aiops", "id -un")).stdout.strip() == "aiops"
    assert not Path("/run/dss/broker.sock").exists()
    query = run(*boot_ssh("devops", "/usr/bin/df -h"))
    assert "Filesystem" in query.stdout
    all_events = read_after_reboot()
    assert all_events[:len(before)] == before
    start, result = all_events[len(before):]
    assert start["phase"] == "start" and start["request_id"] == result["request_id"]
    assert result["phase"] == "result" and result["exit_code"] == 0 and result["stdout"] == query.stdout
    print("DSS_F15_SYSTEM_REBOOT_VERIFIED", flush=True)
    sys.exit()
'''

_GUEST = GUEST_COMMON + r'''
import hashlib
import shutil
import socket
from zipfile import ZipFile

wheel = Path("/root/f15-stock.whl")
assert hashlib.sha256(wheel.read_bytes()).hexdigest() == "61ddccb9a9a92a2e31b833072515ae8d5fafbe2321269fd9e1a6e0a46f703eb3"
run("/usr/sbin/useradd", "-m", "-s", "/usr/sbin/nologin", "devops")
account = pwd.getpwnam("devops")
package = Path("/opt/dss/lib/python3.12/site-packages")
package.mkdir(parents=True)
with ZipFile(wheel) as archive:
    for member in archive.namelist():
        if member.startswith("lshell/") and not member.endswith("/"):
            archive.extract(member, package)
bin_dir = Path("/opt/dss/bin")
bin_dir.mkdir()
(bin_dir / "python").symlink_to(sys.executable)
launcher = bin_dir / "lshell"
launcher.write_text("""#!/usr/bin/python3.12 -IB
import sys
sys.path.insert(0, '/opt/dss/lib/python3.12/site-packages')
from lshell.cli import main
raise SystemExit(main())
""")
launcher.chmod(0o755)
shim = Path("/opt/dss/libexec/dss-native/bash")
shim.parent.mkdir(parents=True)
shutil.copyfile("/root/f15-native-bash", shim)
shim.chmod(0o755)
config = Path("/etc/dss/lshell-devops.conf")
config.parent.mkdir()
config.write_text("""[global]
logpath : /var/log/dss/shell/
loglevel : 4

[default]
allowed : []
path : ['/usr/bin', '/home/devops']
command_timeout : 5

[devops]
allowed : ['/usr/bin/df -h', '/usr/bin/df -h /usr/bin/dss-f15-missing']
overssh : ['/usr/bin/df -h', '/usr/bin/df -h /usr/bin/dss-f15-missing']
forbidden : [';', '&', '|', '`', '>', '<', '$(', '${']
aliases : {}
strict : 1
warning_counter : 2
scp : 0
sftp : 0
""")
log = Path("/var/log/dss/shell/devops.log")
log.parent.mkdir(parents=True)
log.touch(mode=0o600)
os.chown(log, account.pw_uid, account.pw_gid)
temporary = Path("/run/dss/native-tmp")
temporary.mkdir(mode=0o700, parents=True)
os.chown(temporary, account.pw_uid, account.pw_gid)

loader = "/usr/sbin/apparmor_parser"
run(loader, "-K", "-r", "/root/dss-native-command")
assert "dss-native-command (enforce)" in Path("/sys/kernel/security/apparmor/profiles").read_text()

def restricted(*arguments, command="/usr/bin/df -h"):
    return ("/usr/sbin/runuser", "-u", "devops", "--", "/usr/bin/env", "-i",
            "PATH=/opt/dss/libexec/dss-native:/usr/bin:/bin", "DSS_NATIVE_COMMAND=" + command,
            "HOME=/home/devops", "USER=devops", "LOGNAME=devops", "LC_ALL=C.UTF-8", "TMPDIR=/run/dss/native-tmp",
            "SSH_CLIENT=127.0.0.1 43123 22", "/usr/bin/setpriv", "--no-new-privs",
            "/usr/bin/aa-exec", "-p", "dss-native-command", "--", *arguments)

os.chdir("/home/devops")
try:
    def query(command, status):
        return run(*restricted(launcher, "-c", command, "--config", config, command=command), status=status)

    good = query("/usr/bin/df -h", 0)
    assert "Filesystem" in good.stdout and good.stderr == "", good
    failed = query("/usr/bin/df -h /usr/bin/dss-f15-missing", 1)
    assert failed.stdout == "" and "dss-f15-missing" in failed.stderr, failed
    blocked = query("/usr/bin/id -u", 1)
    assert "forbidden" in blocked.stdout + blocked.stderr, blocked
    assert 'Over SSH: "/usr/bin/df -h"' in log.read_text()
    assert run(*restricted(shim, "-c", "/usr/bin/df -a"), status=126).stdout == ""

    # Give the execution label a DAC-accessible socket as a negative control.
    socket_path = Path("/run/dss/native-audit.sock")
    socket_path.parent.mkdir(mode=0o755, exist_ok=True)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(str(socket_path))
        socket_path.chmod(0o666)
        listener.listen(1)
        launcher.write_text("""#!/usr/bin/python3.12 -IB
import errno, socket, subprocess, sys
def denied(operation):
    try:
        operation()
    except OSError as exc:
        assert exc.errno in (errno.EACCES, errno.EPERM), exc
    else:
        raise SystemExit('native execution profile allowed a restricted action')
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as peer:
    denied(lambda: peer.connect(sys.argv[1]))
denied(lambda: subprocess.run(['/usr/bin/id', '-u'], check=True))
denied(lambda: subprocess.run(['/usr/bin/bash', '-c', 'true'], check=True))
print('DSS_NATIVE_AUDIT_ACCESS_DENIED')
""")
        denied = run(*restricted(launcher, socket_path))
        assert "DSS_NATIVE_AUDIT_ACCESS_DENIED" in denied.stdout, denied
except BaseException:
    diagnostics = Path("/var/log/audit/audit.log")
    if diagnostics.exists():
        for line in diagnostics.read_text().splitlines()[-500:]:
            if 'apparmor="DENIED"' in line and 'dss-native-command' in line:
                print(line, flush=True)
    raise
print("DSS_F15_NATIVE_EXECUTION_PROFILE_VERIFIED", flush=True)
'''

_WRITER_PATH = r'''
import json

assets = Path("/opt/dss/share/dss")
if use_wheelhouse:
    run("/usr/bin/python3.12", "-m", "venv", "/opt/dss")
    house = Path("/wheelhouse")
    manifest = dict(line.split(maxsplit=1)[::-1] for line in (house / "SHA256SUMS").read_text().splitlines())
    wheels = sorted(house.glob("*.whl"))
    assert {item.name for item in wheels} == set(manifest)
    assert all(hashlib.sha256(item.read_bytes()).hexdigest() == manifest[item.name] for item in wheels)
    original = next(item for item in wheels if item.name.startswith("limited_shell-"))
    assert original.read_bytes() == wheel.read_bytes()
    run(bin_dir / "python", "-I", "-m", "pip", "--isolated", "install", "--no-index", "--no-deps",
        "--disable-pip-version-check", *wheels)
    with ZipFile(wheel) as original:
        for name in original.namelist():
            if name.startswith("lshell/") and not name.endswith("/"):
                assert (package / name).read_bytes() == original.read(name)
    for folder in ("apparmor", "login", "systemd"):
        for source in (assets / folder).iterdir():
            assert source.read_bytes() == (Path("/root/f15-assets") / folder / source.name).read_bytes()
else:
    run("/usr/bin/python3.12", "-m", "venv", "--system-site-packages", "--without-pip", "/opt/dss")
    for name in ("dss_client", "dss_shared"):
        shutil.copytree(Path("/root/f15-code") / name, package / name, ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copytree("/root/f15-assets/apparmor", assets / "apparmor")
    launcher.write_text("""#!/opt/dss/bin/python -IB
from lshell.cli import main
raise SystemExit(main())
""")
    writer = bin_dir / "dss-native-audit"
    writer.write_text("""#!/opt/dss/bin/python -IB
from dss_client.audit.native_writer import main
raise SystemExit(main())
""")
    writer.chmod(0o755)
    cli = bin_dir / "dssctl"
    cli.write_text("""#!/opt/dss/bin/python -IB
from dss_client.cli.main import main
raise SystemExit(main())
""")
    cli.chmod(0o755)
source_assets = assets if use_wheelhouse else Path("/root/f15-assets")
for name in ("dss-shell", "dss-native-request"):
    target = bin_dir / name
    shutil.copyfile(source_assets / "login" / name, target)
    target.chmod(0o755)
session_adapter = Path("/opt/dss/libexec/dss-session/bash")
session_adapter.parent.mkdir(parents=True)
shutil.copyfile(source_assets / "login/dss-session-bash", session_adapter)
session_adapter.chmod(0o755)
run("/usr/sbin/usermod", "-s", bin_dir / "dss-shell", "devops")
run("/usr/sbin/groupadd", "-r", "dss-runtime")
account = pwd.getpwnam("devops")
sessions = Path("/run/dss/sessions/devops")
sessions.mkdir(mode=0o700, parents=True)
os.chown(sessions, account.pw_uid, account.pw_gid)
Path("/var/log/dss/native").mkdir(mode=0o700)
Path("/var/lib/dss/active").mkdir(mode=0o755, parents=True)

run(bin_dir / "python", "-IB", "-c", """
from hashlib import sha256
from pathlib import Path
from dss_client.policy.compiler import compile_policy
from dss_client.policy.gate import PublicationGate
from dss_client.policy.merge import build_effective_policy
from dss_client.policy.publisher import CandidateStore
from dss_client.policy.registry import Registry
from dss_client.shell.sessions import SESSION_CONFIG_NAME, session_policy, shell_configuration
from dss_shared.policy import Boundary, PolicyTable

routes = {'system.disk_usage': ['/usr/bin/df', '-h'],
          'fixture.failed_query': ['/usr/bin/df', '-h', '/usr/bin/dss-f15-missing']}
registry = Registry.from_data({'version': 2, 'available': {name: {'routes': [{'backend': 'native', 'argv': argv}]}
                           for name, argv in routes.items()}})
boundary = Boundary.from_data({'version': 2, 'allowed_capabilities': list(routes)})
draft = PolicyTable.from_data({'version': 2, 'default_action': 'deny', 'permissions': {
                                  name: {'decision': 'allow'} for name in routes}})
compiled = compile_policy(build_effective_policy(registry, boundary, draft, native_enabled=True),
                          generation=1, cli_enabled=True)
files, manifest = CandidateStore._manifest(compiled)
state = Path('/var/lib/dss')
for name, contents in files.items():
    (state / 'active' / name).write_bytes(contents)
(state / 'active/manifest.json').write_bytes(manifest)
(state / 'approved-manifest.sha256').write_text(sha256(manifest).hexdigest() + '\\n')
Path('/etc/dss/lshell-devops.conf').write_bytes(shell_configuration(files['lshell.conf']))
Path('/etc/dss', SESSION_CONFIG_NAME).write_bytes(shell_configuration(session_policy(files['lshell.conf'])))
PublicationGate().initialize()
""")

run(loader, "-K", "-r", assets / "apparmor/dss-login")
for suffix in ("service", "socket"):
    unit = "dss-native-audit." + suffix
    shutil.copyfile(source_assets / "systemd" / unit, Path("/etc/systemd/system") / unit)
run("/usr/bin/systemctl", "daemon-reload")
run("/usr/bin/systemctl", "start", "dss-native-audit.service")

host_key = Path("/etc/ssh/dss-f15-host")
identity = "/root/dss-f15-key"
known_hosts = Path("/root/dss-f15-known-hosts")
run("/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", host_key)
run("/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", identity)
known_hosts.write_text("[127.0.0.1]:2222 " + " ".join(host_key.with_suffix(".pub").read_text().split()[:2]) + "\n")
run("/usr/sbin/useradd", "-m", "-s", "/bin/sh", "aiops")
for username in ("devops", "aiops"):
    user = pwd.getpwnam(username)
    authorized = Path(user.pw_dir) / ".ssh"
    authorized.mkdir(mode=0o700)
    os.chown(authorized, user.pw_uid, user.pw_gid)
    key = authorized / "authorized_keys"
    key.write_bytes(Path(identity + ".pub").read_bytes())
    key.chmod(0o600)
    os.chown(key, user.pw_uid, user.pw_gid)
    run("/usr/sbin/usermod", "-p", "NP", username)
Path("/run/sshd").mkdir(mode=0o755, exist_ok=True)
site = Path("/etc/ssh/sshd_config.d/75-dss-f15-site.conf")
site.write_text("Match User aiops\n    ClientAliveInterval 120\nMatch all\n")
site_identity = site.stat().st_ino, site.read_text()
sshd = Path("/etc/ssh/dss-f15-sshd")
sshd.write_text("""Port 2222
ListenAddress 127.0.0.1
HostKey /etc/ssh/dss-f15-host
PidFile /run/dss-f15.pid
UsePAM no
PasswordAuthentication no
KbdInteractiveAuthentication no
AuthenticationMethods publickey
AllowUsers devops aiops
DisableForwarding yes
PermitUserRC no
Include /etc/ssh/sshd_config.d/75-dss-f15-site.conf
Match User devops
    ForceCommand /opt/dss/bin/dss-shell --ssh-session
""")
run("/usr/sbin/sshd", "-t", "-f", sshd)
run("/usr/sbin/sshd", "-f", sshd)

def ssh_args(command, user="devops"):
    return ("/usr/bin/ssh", "-T", "-p", "2222", "-i", identity, "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={known_hosts}", "-o", "LogLevel=ERROR",
            user + "@127.0.0.1", command)

query_help = "/opt/dss/bin/dssctl --help"
arguments = list(ssh_args(query_help))
arguments[1] = "-tt"
ordinary = subprocess.run(arguments[:-1], input=f"{query_help}\n/usr/bin/df -h\n{query_help}\nexit\n",
                          capture_output=True, text=True, timeout=15, check=False)
assert ordinary.returncode == 0 and ordinary.stdout.count("usage: dssctl") == 2, ordinary
assert "Filesystem" not in ordinary.stdout and "forbidden" in ordinary.stdout.lower(), ordinary
assert "usage: dssctl" in run(*ssh_args(query_help)).stdout

def ssh(command, status):
    return run(*ssh_args(command), status=status)

log_dir = Path("/var/log/dss/native")
def records():
    return [json.loads(line) for path in sorted(log_dir.glob("*.jsonl")) for line in path.read_text().splitlines()]

try:
    run("/usr/sbin/runuser", "-u", "devops", "--", "/usr/bin/python3.12", "-IB", "-c", """
import socket
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as peer:
    peer.connect('/run/dss/native-audit.sock')
    assert not peer.recv(1)
""")
    assert not records()
    direct = run("/usr/sbin/runuser", "-u", "devops", "--", bin_dir / "dss-native-request",
                 "/usr/bin/df -h", status=1)
    assert "DSS policy unavailable" in direct.stderr and not records()
    rejected = ssh("/usr/bin/df -a", 1)
    denial = rejected.stderr.lower()
    assert ("lshell: forbidden" in denial or "lshell: unknown syntax" in denial) and not records(), rejected
    assert not rejected.stdout
    assert not Path("/run/dss/broker.sock").exists()
    assert "Filesystem" in ssh("/usr/bin/df -h", 0).stdout
    assert "dss-f15-missing" in ssh("/usr/bin/df -h /usr/bin/dss-f15-missing", 1).stderr
    logged = records()
    assert [row["phase"] for row in logged] == ["start", "result", "start", "result"], logged
    assert [logged[1]["exit_code"], logged[3]["exit_code"]] == [0, 1], logged
    assert logged[0]["request_id"] == logged[1]["request_id"] and logged[2]["request_id"] == logged[3]["request_id"]
    assert all(row["uid"] == account.pw_uid and row["generation"] == 1 for row in logged)
    assert all(path.stat().st_uid == 0 and stat.S_IMODE(path.stat().st_mode) == 0o600 for path in log_dir.glob("*.jsonl"))
    log_dir.chmod(0o755)
    try:
        unavailable = ssh("/usr/bin/df -h", 1)
        assert "DSS policy unavailable" in unavailable.stderr and len(records()) == 4
    finally:
        log_dir.chmod(0o700)

    from datetime import datetime, timedelta, timezone
    previous = log_dir / f"{datetime.now(timezone.utc).date() - timedelta(days=30)}.jsonl"
    previous.touch(mode=0o600)
    Path("/var/log/dss/broker").mkdir(mode=0o700)
    run(bin_dir / "python", "-IB", "-c", "from dss_client.audit.rotate import main; raise SystemExit(main())")
    assert not previous.exists() and len(records()) == 4

    run("/usr/bin/systemctl", "restart", "dss-native-audit.service")
    assert "Filesystem" in ssh("/usr/bin/df -h", 0).stdout
    assert len(records()) == 6

    initial_launcher = launcher.read_bytes()
    marker = temporary / "detached-pid"
    launcher.write_text("""#!/opt/dss/bin/python -IB
import os, time
from pathlib import Path
if os.fork() == 0:
    os.setsid()
    Path('/run/dss/native-tmp/detached-pid').write_text(str(os.getpid()))
    time.sleep(90)
    os._exit(99)
time.sleep(90)
""")

    def until(predicate, *, seconds=8):
        deadline = monotonic() + seconds
        while not predicate():
            assert monotonic() < deadline, records()
            sleep(0.05)

    def launch_wait():
        marker.unlink(missing_ok=True)
        process = subprocess.Popen(ssh_args('/usr/bin/df -h'), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        until(lambda: marker.exists() and marker.stat().st_size)
        pid = int(marker.read_text())
        assert Path(f'/proc/{pid}/cgroup').read_text().strip().endswith('/dss-native-audit.service/execution')
        identities = dict(line.split(':', 1) for line in Path(f'/proc/{pid}/status').read_text().splitlines())
        assert list(map(int, identities['Uid'].split())) == [account.pw_uid] * 4
        assert list(map(int, identities['Gid'].split())) == [account.pw_gid] * 4
        assert not identities['Groups'].strip() and int(identities['CapEff'], 16) == 0
        return process, pid

    def gone(pid):
        try:
            return Path(f'/proc/{pid}/stat').read_text().split(') ', 1)[1].startswith('Z ')
        except FileNotFoundError:
            return True

    disconnected, pid = launch_wait()
    disconnected.terminate()
    disconnected.communicate(timeout=5)
    until(lambda: len(records()) == 8 and gone(pid))
    assert records()[-1]['error_code'] == 'NATIVE_CLIENT_DISCONNECTED', records()[-1]

    timed, pid = launch_wait()
    timed.communicate(timeout=55)
    assert timed.returncode == 124 and gone(pid), (timed.returncode, pid)
    assert records()[-1]['timed_out'] and records()[-1]['error_code'] == 'NATIVE_TIMED_OUT', records()[-1]

    revoked, pid = launch_wait()
    run(bin_dir / "python", "-IB", "-c", """
from dss_client.policy.gate import PublicationGate
from dss_client.shell.sessions import controlled_account, revoke_sessions
gate = PublicationGate()
with gate.writer():
    gate.pause()
    revoke_sessions(controlled_account())
    with gate.drain(timeout=8):
        pass
""")
    revoked.communicate(timeout=5)
    assert gone(pid) and len(records()) == 12
    assert ssh('/usr/bin/df -h', 1).stdout == '' and len(records()) == 12
    launcher.write_bytes(initial_launcher)
except BaseException:
    print(run("/usr/bin/journalctl", "-u", "dss-native-audit.service", "--no-pager", "-n", "50").stdout, flush=True)
    diagnostics = Path("/var/log/audit/audit.log")
    if diagnostics.exists():
        for line in diagnostics.read_text().splitlines()[-300:]:
            if 'apparmor="DENIED"' in line and 'dss-' in line:
                print(line, flush=True)
    raise
print("DSS_F15_NATIVE_WRITER_VERIFIED", flush=True)
'''

_PREPARE_REBOOT = r'''
from select import select

manager = subprocess.Popen(ssh_args("printf 'ready\\n'; exec cat", "aiops"), stdin=subprocess.PIPE,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
try:
    assert select([manager.stdout], [], [], 10)[0] and manager.stdout.readline() == b"ready\n"
    run("/usr/bin/systemctl", "restart", "dss-native-audit.service")
    manager.stdin.write(b"management session retained\n")
    manager.stdin.flush()
    assert select([manager.stdout], [], [], 10)[0]
    assert manager.stdout.readline() == b"management session retained\n"
    assert run(*ssh_args("id -un", "aiops")).stdout.strip() == "aiops"
    assert (site.stat().st_ino, site.read_text()) == site_identity
finally:
    manager.terminate()
    manager.communicate(timeout=10)

run(bin_dir / "python", "-IB", "-c", """
from dss_client.policy.gate import PublicationGate
gate = PublicationGate()
with gate.writer(), gate.drain(timeout=8):
    gate.resume()
""")
run("/usr/sbin/useradd", "--system", "--user-group", "--no-create-home", "dss-guard")
shutil.copyfile(source_assets / "tmpfiles/dss.conf", "/etc/tmpfiles.d/dss-f15.conf")
shutil.copyfile(assets / "apparmor/dss-login", "/etc/apparmor.d/opt.dss.bin.dss-shell")
Path("/etc/systemd/system/dss-f15-sshd.service").write_text("""[Unit]
Description=F15 acceptance OpenSSH server
After=apparmor.service

[Service]
Type=exec
RuntimeDirectory=sshd
ExecStart=/usr/sbin/sshd -D -f /etc/ssh/dss-f15-sshd
""")
run("/usr/bin/systemctl", "add-wants", "multi-user.target", "dss-f15-sshd.service", "dss-native-audit.service")
signoff_state.write_text(json.dumps({
    "boot": Path("/proc/sys/kernel/random/boot_id").read_text(),
    "release": hashlib.sha256(Path("/wheelhouse/SHA256SUMS").read_bytes()).hexdigest(),
    "site_inode": site_identity[0], "site": site_identity[1], "sshd": sshd.read_text(),
    "events": [row["event_id"] for row in records()],
}))
print("DSS_F15_READY_FOR_SYSTEM_REBOOT", flush=True)
sys.exit(75)
'''


@pytest.mark.skipif(not (os.environ.get("DSS_F15_KERNEL_IMAGE") and os.environ.get("F15_WHEELHOUSE")),
                    reason="requires the arm64 kernel fixture and the verified upstream wheel")
@pytest.mark.parametrize("with_writer", [False, True], ids=["profile", "writer"])
def test_stock_lshell_native_execution_profile(with_writer):
    image = os.environ["DSS_F15_KERNEL_IMAGE"]
    wheel = Path(os.environ["F15_WHEELHOUSE"]).resolve() / _WHEEL
    assert sha256(wheel.read_bytes()).hexdigest() == _DIGEST
    assets = _ROOT / "client/security"
    client_source = _ROOT / "client/src/dss_client"
    shared_source = _ROOT / "shared/src/dss_shared"
    use_wheelhouse = os.environ.get("DSS_F15_KERNEL_WHEELS") == "1"
    reboot = with_writer and os.environ.get("DSS_F15_SYSTEM_REBOOT") == "1"
    assert not reboot or use_wheelhouse
    writer = f"\nuse_wheelhouse = {use_wheelhouse!r}\n" + _WRITER_PATH if with_writer else ""
    guest = _GUEST + writer
    if reboot:
        guest = GUEST_COMMON + _AFTER_REBOOT + guest.removeprefix(GUEST_COMMON) + _PREPARE_REBOOT
    result = subprocess.run([
        "docker", "run", "--rm", "-i", "--network", "none", "--entrypoint", "/bin/sh",
        "-v", f"{wheel}:/f15-stock.whl:ro", "-v", f"{assets}:/f15-assets:ro",
        "-v", f"{client_source}:/f15-client:ro", "-v", f"{shared_source}:/f15-shared:ro", image, "-ec",
        "install -m 0600 /f15-stock.whl /guest/root/f15-stock.whl; "
        "install -m 0600 /f15-assets/apparmor/dss-native-command /guest/root/dss-native-command; "
        "install -m 0600 /f15-assets/login/dss-native-bash /guest/root/f15-native-bash; "
        "mkdir /guest/root/f15-code; cp -R /f15-client /guest/root/f15-code/dss_client; "
        "cp -R /f15-shared /guest/root/f15-code/dss_shared; cp -R /f15-assets /guest/root/f15-assets; "
        "exec /bin/sh /run-client-kernel",
    ], input=guest, timeout=630 if reboot else 390, capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stderr + result.stdout
    assert "DSS_KERNEL_FIXTURE_EXIT=0" in result.stdout, result.stdout
    assert "DSS_F15_NATIVE_EXECUTION_PROFILE_VERIFIED" in result.stdout, result.stdout
    if with_writer:
        assert "DSS_F15_NATIVE_WRITER_VERIFIED" in result.stdout, result.stdout
    if reboot:
        assert "DSS_F15_READY_FOR_SYSTEM_REBOOT" in result.stdout, result.stdout
        assert "DSS_F15_SYSTEM_REBOOT_VERIFIED" in result.stdout, result.stdout
