"""P0 acceptance checks against the isolated DSS OpenSSH fixture."""

import json
import os
from pathlib import Path
import subprocess

import pytest


pytestmark = pytest.mark.skipif(
    os.environ.get("DSS_P0_FIXTURE") != "1",
    reason="run with docker compose -f tests/e2e/compose.yaml run --rm ssh",
)
HOST = "127.0.0.1"
PORT = "2222"
AUTH_LOG = Path("/var/log/lshell/devops.log")


def ssh_options(user, source=HOST, *, batch=True):
    return [
        "-o", "BatchMode=yes" if batch else "BatchMode=no",
        "-o", "IdentitiesOnly=yes",
        "-o", "StrictHostKeyChecking=yes",
        "-o", "UserKnownHostsFile=/run/dss-p0/known_hosts",
        "-o", "ConnectTimeout=5",
        "-o", f"BindAddress={source}",
        "-i", f"/run/dss-p0/{user}",
    ]


def ssh(user, command=None, *, source=HOST, stdin=None, port=PORT):
    return subprocess.run(
        ["ssh", *ssh_options(user, source), "-p", port,
         "-tt" if stdin is not None else "-T", f"{user}@{HOST}"]
        + ([command] if command is not None else []),
        input=stdin, capture_output=True, text=True, timeout=12, check=False,
    )


def effective_config_text(user, address, profile="/etc/ssh/dss-p0-sshd.conf", port=PORT):
    result = subprocess.run(
        ["/usr/sbin/sshd", "-T", "-f", profile, "-C",
         f"user={user},addr={address},host=localhost,laddr={HOST},lport={port}"],
        capture_output=True, text=True, timeout=5, check=True,
    )
    return result.stdout


def effective_config(user, address, profile="/etc/ssh/dss-p0-sshd.conf", port=PORT):
    return dict(
        line.split(maxsplit=1)
        for line in effective_config_text(user, address, profile, port).splitlines()
    )


@pytest.mark.parametrize("command, header", [("df -h", "Filesystem"), ("free -h", "Mem:")])
def test_fixed_queries_work_interactively_and_remotely(command, header):
    remote = ssh("devops", command)
    interactive = ssh("devops", stdin=f"{command}\nexit\n")
    assert remote.returncode == interactive.returncode == 0, (remote, interactive)
    assert header in remote.stdout and header in interactive.stdout


@pytest.mark.parametrize(
    "command", ["df", "df -i", "df -h -h", "/usr/bin/df -h", 'df "-h"'],
)
def test_unlisted_forms_do_not_execute(command):
    result = ssh("devops", command)
    assert result.returncode not in (0, 255), result
    assert is_policy_denial(result), result
    assert "Filesystem" not in result.stdout
    interactive = ssh("devops", stdin=f"{command}\nexit\n")
    assert is_policy_denial(interactive), interactive
    assert "Filesystem" not in interactive.stdout


def is_policy_denial(result):
    message = (result.stdout + result.stderr).lower()
    return "lshell: forbidden" in message or "lshell: unknown syntax" in message


@pytest.mark.parametrize("user", ["p0admin", "aiops"])
def test_other_accounts_keep_normal_ssh_shell(user):
    before = ssh(user, "id -un", port="2223")
    result = ssh(user, "id -un")
    assert result.returncode == before.returncode == 0, (before, result)
    assert result.stdout == before.stdout == f"{user}\n"


def test_devops_origin_binding_does_not_restrict_other_users():
    denied = ssh("devops", "df -h", source="127.0.0.2")
    control = ssh("aiops", "id -un", source="127.0.0.2")
    assert denied.returncode == 255 and "Permission denied" in denied.stderr
    assert control.returncode == 0 and control.stdout.strip() == "aiops"


def test_effective_sshd_settings():
    allowed = effective_config("devops", HOST)
    denied = effective_config("devops", "127.0.0.2")
    expected = {
        "passwordauthentication": "no",
        "kbdinteractiveauthentication": "no",
        "pubkeyauthentication": "yes",
        "authenticationmethods": "publickey",
        "permittty": "yes",
        "permituserrc": "no",
        "disableforwarding": "yes",
        "permittunnel": "no",
        "maxsessions": "1",
    }
    assert {key: allowed.get(key) for key in expected} == expected
    assert "devops" in denied["denyusers"].split()


@pytest.mark.parametrize(
    "address, blocked", [("192.168.5.2", False), ("10.7.0.42", False),
                         ("10.7.1.42", True), ("192.169.5.2", True)],
)
def test_default_source_ranges_in_effective_configuration(address, blocked):
    config = effective_config("devops", address, "/run/dss-p0/default-cidrs.conf")
    assert ("devops" in config.get("denyusers", "").split()) is blocked


def password_ssh(port, source=HOST):
    return subprocess.run(
        ["ssh", *ssh_options("devops", source, batch=False), "-p", port, "-T",
         "-o", "PubkeyAuthentication=no", "-o", "PreferredAuthentications=password",
         "-o", "NumberOfPasswordPrompts=1", f"devops@{HOST}", "df -h"],
        env={**os.environ, "DISPLAY": "dss-p0", "SSH_ASKPASS_REQUIRE": "force",
             "SSH_ASKPASS": "/run/dss-p0/askpass"},
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10, check=False,
    )


def test_password_requires_explicit_enable_and_matching_source():
    methods = effective_config("devops", HOST, "/run/dss-p0/password-sshd.conf", "2224")
    assert methods["authenticationmethods"] == "publickey password"
    assert ssh("devops", "df -h", port="2224").returncode == 0
    success = password_ssh("2224")
    assert success.returncode == 0 and "Filesystem" in success.stdout, success
    for denied in (password_ssh(PORT), password_ssh("2224", source="127.0.0.2"),
                   ssh("devops", "df -h", port="2224", source="127.0.0.2")):
        assert denied.returncode == 255 and "Permission denied" in denied.stderr, denied


def sftp(user):
    return subprocess.run(
        ["sftp", *ssh_options(user), "-P", PORT, "-b", "-", f"{user}@{HOST}"],
        input="pwd\nbye\n", capture_output=True, text=True, timeout=10, check=False,
    )


def test_external_sftp_is_disabled_only_for_devops():
    offset = AUTH_LOG.stat().st_size
    denied = sftp("devops")
    control = sftp("aiops")
    assert denied.returncode != 0, denied
    assert audit_denied_since(offset, "forbidden SFTP connection")
    assert control.returncode == 0 and "Remote working directory" in control.stdout


def test_open_ssh_effective_subsystem_is_checked_before_accepting_a_profile(tmp_path):
    from dss_client.shell.integration import validate_effective_sshd_profile

    validate_effective_sshd_profile(effective_config_text("devops", HOST))
    candidate = tmp_path / "candidate.conf"
    baseline = Path("/etc/ssh/dss-p0-sshd.conf").read_text()
    candidate.write_text(
        baseline.replace("/usr/lib/openssh/sftp-server", "internal-sftp")
    )
    with pytest.raises(ValueError, match="unsupported SFTP subsystem"):
        validate_effective_sshd_profile(effective_config_text("devops", HOST, str(candidate)))


def audit_denied_since(offset, reason):
    return any(
        record.get("event.reason") == reason and record.get("event.outcome") == "failure"
        for record in audit_records_since(offset)
    )


def audit_records_since(offset):
    lines = AUTH_LOG.read_bytes()[offset:].decode("utf-8").splitlines()
    return [json.loads(line) for line in lines]


@pytest.mark.parametrize("legacy", [False, True], ids=["sftp", "legacy"])
def test_scp_cannot_download_as_devops(tmp_path, legacy):
    for user in ("devops", "aiops"):
        target = tmp_path / user
        offset = AUTH_LOG.stat().st_size
        result = subprocess.run(
            ["scp", *ssh_options(user), "-P", PORT, *(["-O"] if legacy else []),
             f"{user}@{HOST}:p0-fixture.txt", str(target)],
            capture_output=True, text=True, timeout=10, check=False,
        )
        if user == "devops":
            assert result.returncode != 0 and not target.exists(), result
            reason = "forbidden over SSH: SCP connection" if legacy else "forbidden SFTP connection"
            assert audit_denied_since(offset, reason)
        else:
            assert result.returncode == 0, result
            assert target.read_text() == "DSS P0 file transfer control\n"


def test_devops_direct_tcp_forward_is_rejected_by_sshd():
    result = subprocess.run(
        ["ssh", *ssh_options("devops"), "-p", PORT, "-W", f"{HOST}:2223",
         f"devops@{HOST}"],
        input="", capture_output=True, text=True, timeout=10, check=False,
    )
    assert result.returncode != 0, result
    assert "administratively prohibited" in result.stderr, result


def test_lshell_authorization_log_is_not_an_execution_transcript():
    """Record the capability gap without treating it as an accepted F15 result."""
    offset = AUTH_LOG.stat().st_size
    response = ssh("devops", "df -h")
    assert response.returncode == 0 and "Filesystem" in response.stdout
    records = audit_records_since(offset)
    matching = [
        record for record in records
        if record.get("process.command_line") == "df -h"
        and record.get("event.action") == "command_authorization"
    ]
    assert matching, records
    assert any(record.get("event.outcome") == "success" for record in matching)
    assert all(
        not {"process.exit_code", "process.stdout", "process.stderr"}.intersection(record)
        for record in matching
    )
    assert all("Filesystem" not in json.dumps(record) for record in records)


def test_compiled_policy_preserves_absolute_argv_and_blocks_inherited_allowances():
    from dss_client.policy.compiler import compile_policy
    from dss_client.policy.merge import build_effective_policy
    from dss_client.policy.registry import Registry
    from dss_shared.policy import Boundary, PolicyTable

    registry = Registry.from_data({
        "version": 2,
        "available": {"system.disk_usage": {
            "routes": [{"backend": "native", "argv": ["/usr/bin/df", "-h"]}],
        }},
    })
    boundary = Boundary.from_data({"version": 2, "allowed_capabilities": ["system.disk_usage"]})
    draft = PolicyTable.from_data({
        "version": 2, "default_action": "deny",
        "permissions": {"system.disk_usage": {"decision": "allow"}},
    })
    effective = build_effective_policy(registry, boundary, draft, native_enabled=True)
    candidate = compile_policy(effective, generation=10)

    # This changes only the container fixture, restoring it even on test failure.
    conf = Path("/etc/lshell.conf")
    original = conf.read_text()
    baseline = (
        original.split("[devops]", 1)[0]
        + "allowed_shell_escape : ['free']\npath : ['/usr/bin', '/home/devops']\n"
    )
    try:
        conf.write_text(baseline + "[devops]\nscp : 0\nsftp : 0\n")
        before = ssh("devops", stdin="free -h\nexit\n")
        assert "Mem:" in before.stdout, before

        conf.write_text(baseline + candidate.lshell)
        after = ssh("devops", stdin="free -h\nexit\n")
        assert is_policy_denial(after) and "Mem:" not in after.stdout, after
        qualified = ssh("devops", "/usr/bin/df -h")
        assert qualified.returncode == 0 and "Filesystem" in qualified.stdout, qualified
        unqualified = ssh("devops", "df -h")
        assert is_policy_denial(unqualified) and "Filesystem" not in unqualified.stdout, unqualified
    finally:
        conf.write_text(original)
