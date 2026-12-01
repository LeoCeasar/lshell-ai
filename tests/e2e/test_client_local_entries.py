"""Verify actual host entry points and already queued tasks under Ubuntu PAM."""

import os
import secrets

import pytest

from test_client_install import docker
from test_shell_network import wait_for_systemd


IMAGE = os.environ.get("DSS_T10_SCHEDULER_IMAGE")
pytestmark = pytest.mark.skipif(not IMAGE or os.environ.get("DSS_P0_FIXTURE") == "1",
                                reason="set DSS_T10_SCHEDULER_IMAGE to the installed Client scheduler fixture")

_RUN = r'''
import os
from pathlib import Path
import pwd
import subprocess
import sys
from time import monotonic, sleep


def run(*args, check=True, **options):
    result = subprocess.run(args, capture_output=True, text=True, timeout=100, **options)
    if check and result.returncode:
        raise AssertionError((args, result.returncode, result.stdout, result.stderr))
    return result


def as_user(name, *args, **options):
    identity = pwd.getpwnam(name)
    return run(*args, user=identity.pw_uid, group=identity.pw_gid, extra_groups=[], cwd=identity.pw_dir,
               env={"HOME": identity.pw_dir, "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}, **options)


def account(service, user, *, allowed):
    reply = run("/usr/bin/pamtester", service, user, "acct_mgmt", check=False)
    assert (reply.returncode == 0) == allowed, (service, user, reply.stdout, reply.stderr)
    if not allowed:
        assert "Authentication failure" in reply.stderr or "Permission denied" in reply.stderr, reply.stderr


with open("/etc/hosts", "a") as hosts:
    hosts.write("127.0.1.1 " + os.uname().nodename + "\n")
Path("/run/sshd").mkdir(mode=0o755, exist_ok=True)
run("/usr/bin/ssh-keygen", "-A")
run("/usr/bin/systemctl", "stop", "cron.service", "atd.service")
run("/usr/bin/systemctl", "start", "systemd-user-sessions.service", "ssh.socket")
for name in ("devops", "aiops"):
    run("/usr/sbin/useradd", "--create-home", "--user-group", "--shell", "/bin/sh", name)
password = "Only-a-disposable-fixture-password-61"
run("/usr/sbin/chpasswd", input=f"devops:{password}\n")
su_probe = ("/usr/bin/su", "--command", "/usr/bin/id -un", "devops")
assert as_user("aiops", *su_probe, input=password + "\n").stdout.strip() == "devops"
cron_allow = Path("/etc/cron.allow")
cron_deny = Path("/etc/cron.deny")
at_allow = Path("/etc/at.allow")
at_deny = Path("/etc/at.deny")
if sys.argv[1] == "mixed":
    cron_allow.write_bytes(b"aiops\ndevops\n")
    at_deny.write_bytes(b"nobody\n")
    at_allow.write_bytes(b"aiops\n")
    at_allow.chmod(0o600)
    refused = run("/src/client/deploy/install-client.sh", "--preview", "--wheelhouse", "/wheelhouse",
                  "--source", "127.0.0.1/32", check=False)
    assert refused.returncode != 0 and "cannot read the selected scheduler ACL" in refused.stderr, refused.stderr
    assert at_allow.read_bytes() == b"aiops\n" and not Path("/var/lib/dss-install").exists()
    at_allow.unlink()
else:
    assert not cron_allow.exists() and not cron_deny.exists()
    at_allow.write_bytes(b"aiops\ndevops\n")
services = ("login", "su", "su-l", "cron", "atd")
for service in services:
    account(service, "devops", allowed=True)
    account(service, "aiops", allowed=True)
spool = {}
for name in ("devops", "aiops"):
    as_user(name, "/usr/bin/crontab", "-", input=f"@reboot /usr/bin/touch /home/{name}/cron.executed\n")
    as_user(name, "/usr/bin/at", "now", input=f"/usr/bin/touch /home/{name}/at.executed\n")
    spool[name] = Path(f"/var/spool/cron/crontabs/{name}").read_bytes()
queued = run("/usr/bin/atq").stdout
assert "devops" in queued and "aiops" in queued
devops_job = next(line.split()[0] for line in queued.splitlines() if line.split()[-1] == "devops")
at_spool = next(path for path in Path("/var/spool/cron/atjobs").iterdir()
                if path.stat().st_uid == pwd.getpwnam("devops").pw_uid)

install = ("/src/client/deploy/install-client.sh", "--prepare", "--wheelhouse", "/wheelhouse",
           "--source", "127.0.0.1/32", "--ssh-control-user", "aiops")
if sys.argv[1] == "mixed":
    stopped = run("/usr/bin/python3", "-I", "-B", "-c", """
import os, sys
sys.path.insert(0, '/src/client/deploy')
import install, local_entries
publish = local_entries.replace_file
def interrupt(path, *args, **options):
    if path.name == 'cron.allow':
        os._exit(81)
    return publish(path, *args, **options)
local_entries.replace_file = interrupt
raise SystemExit(install.main())
""", *install[1:], check=False)
    assert stopped.returncode == 81, stopped.stderr
    account("cron", "devops", allowed=False)
    assert cron_allow.read_bytes() == b"aiops\ndevops\n"
    assert run("/usr/bin/atq").stdout == queued
    assert b"DenyUsers devops" in Path("/etc/ssh/sshd_config").read_bytes()
run(*install)
for service in services:
    account(service, "devops", allowed=False)
    account(service, "aiops", allowed=True)
account("sshd", "devops", allowed=True)
account("login", "root", allowed=True)
denied_su = as_user("aiops", *su_probe, input=password + "\n", check=False)
assert denied_su.returncode == 1 and not denied_su.stdout and "Authentication failure" in denied_su.stderr, denied_su
assert as_user("devops", "/usr/bin/crontab", "-", input="", check=False).returncode != 0
assert as_user("devops", "/usr/bin/at", "now", input="/usr/bin/true\n", check=False).returncode != 0
if sys.argv[1] == "mixed":
    assert cron_allow.read_bytes() == b"aiops\n"
    assert at_deny.read_bytes() == b"devops\nnobody\n"
else:
    assert cron_deny.read_bytes() == b"devops\n" and not cron_allow.exists()
    assert at_allow.read_bytes() == b"aiops\n"
assert run("/usr/bin/atq").stdout == queued
for name in ("devops", "aiops"):
    assert Path(f"/var/spool/cron/crontabs/{name}").read_bytes() == spool[name]
assert b"DenyUsers devops" in Path("/etc/ssh/sshd_config").read_bytes()
run("/usr/bin/systemctl", "start", "cron.service", "atd.service")
deadline = monotonic() + 25
while not all(Path(f"/home/aiops/{tool}.executed").is_file() for tool in ("cron", "at")):
    assert monotonic() < deadline
    sleep(.1)
for daemon in ("cron.service", "atd.service"):
    logs = run("/usr/bin/journalctl", "--no-pager", "-u", daemon).stdout
    assert "devops" in logs and "Authentication failure" in logs, logs
assert not at_spool.exists()
assert all(line.split()[0] != devops_job or line.split()[-2] == "="
           for line in run("/usr/bin/atq").stdout.splitlines())
assert not any(Path(f"/home/devops/{tool}.executed").exists() for tool in ("cron", "at"))
'''


@pytest.mark.parametrize("policy", ["mixed", "cron-default"])
def test_preparation_blocks_other_entries_and_already_queued_scheduler_tasks(policy):
    name = "dss-scheduler-" + secrets.token_hex(6)
    label = "org.dss.fixture=" + name
    launched = docker("run", "-d", "--name", name, "--label", label, "--network", "none", "--privileged",
                      "--cgroupns", "private", "--tmpfs", "/run", "--tmpfs", "/run/lock", IMAGE)
    assert launched.returncode == 0, launched.stderr
    try:
        wait_for_systemd(name)
        result = docker("exec", "-i", name, "/usr/bin/python3", "-I", "-", policy, input=_RUN)
        if result.returncode:
            logs = docker("exec", name, "journalctl", "--no-pager", "-n", "50", "-u", "cron.service", "-u", "atd.service")
            pytest.fail(result.stdout + result.stderr + logs.stdout + logs.stderr)
    finally:
        owner = docker("inspect", "--format", '{{index .Config.Labels "org.dss.fixture"}}', name)
        if owner.returncode == 0 and owner.stdout.strip() == name:
            docker("rm", "-f", name)
