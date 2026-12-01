"""Exercise a real held installation and recovery against Linux OpenSSH and systemd."""

import os
import secrets
import subprocess
from time import monotonic, sleep

import pytest


IMAGE = os.environ.get("DSS_T10_INSTALL_IMAGE")
pytestmark = pytest.mark.skipif(not IMAGE or os.environ.get("DSS_P0_FIXTURE") == "1",
                                reason="set DSS_T10_INSTALL_IMAGE to the isolated Client installation image")

_RUN = r'''
import base64
import json
from pathlib import Path
import os
import pwd
import select
import sqlite3
import subprocess
import sys
from signal import SIGCONT, SIGSTOP


def run(*arguments, check=True):
    result = subprocess.run(arguments, capture_output=True, text=True, timeout=110)
    if check and result.returncode != 0:
        raise AssertionError((arguments[0], result.returncode, result.stdout, result.stderr))
    return result


def key_for(user, private):
    home = Path(pwd.getpwnam(user).pw_dir)
    keys = home / ".ssh"
    keys.mkdir(mode=0o700, exist_ok=True)
    identity = pwd.getpwnam(user)
    os.chown(keys, identity.pw_uid, identity.pw_gid)
    keys_file = keys / "authorized_keys"
    keys_file.write_bytes(Path(private + ".pub").read_bytes())
    os.chown(keys_file, identity.pw_uid, identity.pw_gid)
    keys_file.chmod(0o600)


def ssh_args(user, command):
    return ["/usr/bin/ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=2", "-o", "LogLevel=ERROR",
            "-o", "UserKnownHostsFile=/run/dss-install-known-hosts", "-i", "/run/dss-install-fixture-key",
            user + "@127.0.0.1", command]


def compare_controls():
    assert run(*ssh_args("root", "id -u")).stdout.strip() == "0"
    assert run(*ssh_args("aiops", "id -un")).stdout.strip() == "aiops"


def assert_held_by_listener():
    run("/usr/bin/journalctl", "--sync")
    position = run("/usr/bin/journalctl", "-u", "ssh.service", "-n", "1", "--show-cursor", "--no-pager").stdout
    cursor = position.rsplit("-- cursor: ", 1)[1].strip()
    reply = run(*ssh_args("devops", "id -un"), check=False)
    assert reply.returncode == 255 and reply.stdout == "", (reply.stdout, reply.stderr)
    run("/usr/bin/journalctl", "--sync")
    denial = run("/usr/bin/journalctl", "-u", "ssh.service", "--no-pager", "--after-cursor", cursor, "-g",
                 "User devops from 127.0.0.1 not allowed because listed in DenyUsers")
    assert "listed in DenyUsers" in denial.stdout


with open("/etc/hosts", "a") as hosts:
    hosts.write("127.0.1.1 " + os.uname().nodename + "\n")
exists = sys.argv[1] == "existing"
run("/usr/sbin/useradd", "--create-home", "--user-group", "--shell", "/bin/sh", "aiops")
if exists:
    run("/usr/sbin/useradd", "--create-home", "--user-group", "--shell", "/bin/sh", "devops")
config = Path("/etc/ssh/sshd_config")
original = config.read_bytes() + b"\nMatch User aiops\n    MaxSessions 4\nMatch all\n"
config.write_bytes(original)
pam = Path("/etc/pam.d/sshd")
pam_original = pam.read_bytes()
pam_branch = Path("/etc/pam.d/dss-sshd-environment")
Path("/run/sshd").mkdir(mode=0o755, exist_ok=True)
run("/usr/bin/ssh-keygen", "-A")
run("/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-f", "/run/dss-install-fixture-key", "-N", "")
for user in ("root", "aiops", "devops") if exists else ("root", "aiops"):
    key_for(user, "/run/dss-install-fixture-key")
public = Path("/etc/ssh/ssh_host_ed25519_key.pub").read_text().split()
Path("/run/dss-install-known-hosts").write_text("127.0.0.1 " + " ".join(public[:2]) + "\n")
run("/usr/bin/systemctl", "start", "systemd-user-sessions.service")
args = ("--prepare", "--wheelhouse", "/wheelhouse", "--source", "127.0.0.1/32", "--ssh-control-user", "aiops")
entry = "/src/client/deploy/install-client.sh"
session = old = None
if exists:
    run("/usr/bin/systemctl", "stop", "ssh.socket", "ssh.service")
    defaults = Path("/etc/default/ssh")
    original_defaults = defaults.read_bytes()
    alternate = Path("/etc/ssh/sshd_fixture_alternate")
    alternate.write_bytes(original)
    defaults.write_text(f"SSHD_OPTS='-f {alternate}'\n")
    run("/usr/bin/systemctl", "start", "ssh.service")
    defaults.write_bytes(original_defaults)
    rejected = run(entry, *args, check=False)
    assert rejected.returncode == 1 and "running OpenSSH listener" in rejected.stderr, rejected.stderr
    assert config.read_bytes() == original and not Path("/var/lib/dss-install/ssh-cutover.json").exists()
    assert pwd.getpwnam("devops").pw_shell == "/bin/sh"
    run("/usr/bin/systemctl", "restart", "ssh.service")
    compare_controls()
    session = subprocess.Popen(ssh_args("aiops", "printf 'ready\\n'; exec cat"), stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    old = subprocess.Popen(ssh_args("devops", "printf 'ready\\n'; exec cat"), stdin=subprocess.PIPE,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
else:
    run("/usr/bin/systemctl", "stop", "ssh.service")
    run("/usr/bin/systemctl", "start", "ssh.socket")
    assert run("/usr/bin/systemctl", "is-active", "ssh.service", check=False).stdout.strip() == "inactive"

try:
    for process in (session, old):
        if process is not None:
            assert select.select([process.stdout], [], [], 4)[0]
            assert process.stdout.readline() == b"ready\n"
    policy_pin = Path("/var/lib/dss/approved-manifest.sha256")
    interrupted_pin = None
    if exists:
        listener = int(run("/usr/bin/systemctl", "show", "ssh.service", "-p", "MainPID", "--value").stdout)
        delayed_reload = r"""
import os, sys
from signal import SIGCONT, SIGSTOP
from threading import Timer
sys.path.insert(0, "/src/client/deploy")
import install, ssh_cutover
control = install.systemctl
listener = int(control("show", "ssh.service", "-p", "MainPID", "--value"))
resumed = False

def resume_listener():
    global resumed
    resumed = True
    os.kill(listener, SIGCONT)

def delay(*args):
    if args == ("reload", "ssh.service"):
        os.kill(listener, SIGSTOP)
        Timer(1.5, resume_listener).start()
    return control(*args)

def check(_context, _wheelhouse):
    assert resumed, "account handoff started before the old listener processed HUP"
    os._exit(72)

ssh_cutover.systemctl = delay
install._quarantine = check
raise SystemExit(install.main())
"""
        try:
            delayed = run("/usr/bin/python3", "-I", "-B", "-c", delayed_reload, *args, check=False)
        finally:
            os.kill(listener, SIGCONT)
        assert delayed.returncode == 72, (delayed.stdout, delayed.stderr)
        assert pwd.getpwnam("devops").pw_shell == "/bin/sh"
        assert_held_by_listener()
        interrupted = run("/usr/bin/python3", "-I", "-B", "-c", """
import os, sys
sys.path.insert(0, "/src/client/deploy")
import install, pam_cutover
pam_cutover.replace_file = lambda *args, **options: os._exit(76)
raise SystemExit(install.main())
""", *args, check=False)
        assert interrupted.returncode == 76, interrupted.stderr
        assert pam.read_bytes() == pam_original and pam_branch.is_file()
        branch_inode = pam_branch.stat().st_ino
        assert_held_by_listener()
        compare_controls()
        interrupted = run("/usr/bin/python3", "-I", "-B", "-c", """
import os, sys
sys.path.insert(0, "/src/client/deploy")
import install
install._provision = lambda: os._exit(73)
raise SystemExit(install.main())
""", *args, check=False)
        assert interrupted.returncode == 73, (interrupted.stdout, interrupted.stderr)
        assert pwd.getpwnam("devops").pw_shell == "/usr/sbin/nologin"
        assert old.wait(timeout=4) != 0
        assert_held_by_listener()
        compare_controls()
        interrupted = run("/usr/bin/python3", "-I", "-B", "-c", """
import sys
sys.path.insert(0, "/src/client/deploy")
import install
command = install._command

def force_exit(program, *arguments, **options):
    if program == install.PRODUCT / "bin/python" and "activation.initialize()" in arguments[-1]:
        injected = chr(10).join((
            "import os", "chmod = os.fchmod",
            "os.fchmod = lambda fd, mode: os._exit(75) if mode == 0o640 else chmod(fd, mode)", "",
        ))
        arguments = (*arguments[:-1], injected + arguments[-1])
    return command(program, *arguments, **options)

install._command = force_exit
raise SystemExit(install.main())
""", *args, check=False)
        assert interrupted.returncode == 1 and "python failed" in interrupted.stderr, interrupted.stderr
        assert not Path("/var/lib/dss/control/operation.lock").exists()
        locked = run("/usr/sbin/runuser", "-u", "aiops", "--", "/usr/bin/flock", "-n",
                     "/var/lib/dss/control/.initialize.lock", "/usr/bin/true", check=False)
        assert locked.returncode != 0 and "Permission denied" in locked.stderr
        assert_held_by_listener()
        interrupted = run("/usr/bin/python3", "-I", "-B", "-c", """
import sys
sys.path.insert(0, "/src/client/deploy")
import install
install._BOOTSTRAP = chr(10).join((
    "import os", "from dss_client.authorization.store import LocalStore",
    "LocalStore.advance_policy = lambda *_: os._exit(74)", "",
)) + install._BOOTSTRAP
raise SystemExit(install.main())
""", *args, check=False)
        assert interrupted.returncode == 1 and "python failed" in interrupted.stderr, interrupted.stderr
        interrupted_pin = policy_pin.read_bytes()
        assert Path("/var/lib/dss/control/paused").read_bytes() == b""
        active_generation = json.loads(Path("/var/lib/dss/active/effective.json").read_bytes())["generation"]
        with sqlite3.connect("/var/lib/dss/authorization/local.sqlite3") as database:
            assert database.execute("SELECT generation FROM settings").fetchone()[0] < active_generation
    first = run(entry, *args)
    assert "SSH admission for devops remains held" in first.stdout
    assert b"session substack dss-sshd-environment\n" in pam.read_bytes()
    if exists:
        assert pam_branch.stat().st_ino == branch_inode
    original_pam = json.loads(Path("/var/lib/dss-install/pam-cutover.json").read_bytes())["original"]
    assert base64.b64decode(original_pam) == pam_original
    journal = Path("/var/lib/dss-install/ssh-cutover.json")
    journal_contents = journal.read_bytes()
    saved = json.loads(journal_contents)
    assert base64.b64decode(saved["original"]) == original
    held = config.read_bytes()
    assert held == base64.b64decode(saved["hold"]) and held.startswith(original)
    if not exists:
        key_for("devops", "/run/dss-install-fixture-key")
    if interrupted_pin is not None:
        assert policy_pin.read_bytes() == interrupted_pin
    assert pwd.getpwnam("devops").pw_shell == "/opt/dss/bin/dss-shell"
    assert_held_by_listener()
    direct = run("/usr/sbin/runuser", "-u", "devops", "--", "/opt/dss/bin/dssctl", "status", check=False)
    assert json.loads(direct.stdout)["code"] == "POLICY_PAUSED"
    active = Path("/var/lib/dss/active/manifest.json").read_bytes()
    database = Path("/var/lib/dss/authorization/local.sqlite3").stat().st_ino
    config_inode = config.stat().st_ino
    pam_inode = pam.stat().st_ino
    run(entry, *args)
    assert config.stat().st_ino == config_inode and config.read_bytes() == held
    assert pam.stat().st_ino == pam_inode
    assert journal.read_bytes() == journal_contents
    assert Path("/var/lib/dss/active/manifest.json").read_bytes() == active
    assert Path("/var/lib/dss/authorization/local.sqlite3").stat().st_ino == database
    if session is not None:
        session.stdin.write(b"still-connected\n")
        session.stdin.flush()
        assert select.select([session.stdout], [], [], 4)[0]
        assert session.stdout.readline() == b"still-connected\n"
    compare_controls()
    drift = held + b"# local administrator edit\n"
    config.write_bytes(drift)
    rejected = run(entry, *args, check=False)
    assert rejected.returncode == 1 and "OpenSSH main configuration changed" in rejected.stderr
    assert config.read_bytes() == drift
    print("checked:", sys.argv[1])
finally:
    for process in (session, old):
        if process is not None and process.poll() is None:
            process.terminate()
            process.wait(timeout=5)
'''


def docker(*args, **kwargs):
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=150, **kwargs)


@pytest.mark.parametrize("scenario", ["fresh", "existing"])
def test_client_prepare_uses_live_ssh_and_resumes_while_admission_stays_held(scenario):
    name = "dss-install-" + secrets.token_hex(6)
    label = "org.dss.fixture=" + name
    new = docker("run", "-d", "--name", name, "--label", label, "--network", "none", "--privileged",
                 "--cgroupns", "private", "--tmpfs", "/run", "--tmpfs", "/run/lock", IMAGE)
    assert new.returncode == 0, new.stderr
    try:
        deadline = monotonic() + 20
        while monotonic() < deadline:
            ready = docker("exec", name, "systemctl", "show", "-p", "Version", "--value")
            if ready.returncode == 0 and ready.stdout.strip():
                break
            sleep(.25)
        else:
            pytest.fail(ready.stderr)
        result = docker("exec", "-i", name, "/usr/bin/python3", "-I", "-", scenario, input=_RUN)
        if result.returncode:
            details = docker("exec", name, "journalctl", "--no-pager", "-n", "45", "-u", "ssh.service", "-u", "dss-*")
            pytest.fail(result.stdout + result.stderr + details.stdout + details.stderr)
        assert result.stdout.strip() == f"checked: {scenario}"
    finally:
        owner = docker("inspect", "--format", '{{index .Config.Labels "org.dss.fixture"}}', name)
        if owner.returncode == 0 and owner.stdout.strip() == name:
            docker("rm", "-f", name)
