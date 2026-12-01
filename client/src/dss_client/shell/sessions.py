"""Admission for the dedicated DSS login shell and Linux session revocation."""

import ast
from configparser import ConfigParser, Error as ConfigurationError
import json
import os
from pathlib import Path
import pwd
import signal
import stat
import subprocess
import sys
import tempfile
from time import monotonic, sleep

from dss_shared.policy import PolicyError

from dss_client.platform.session_apparmor import require_session_profile
from dss_client.platform.session_network import restrict_session_network
from dss_client.policy.compiler import DSSCTL_ENTRY
from dss_client.policy.gate import PublicationGate
from dss_client.policy.platform_admission import PROBE_COMMAND
from dss_client.policy.snapshot import (
    ACTIVATED_POLICY, APPROVED_MANIFEST_PIN, MAX_SNAPSHOT_BYTES, read_approved_artifact,
    read_protected_file, require_root_directories,
)


SHELL_ENTRY = Path("/opt/dss/bin/dss-shell")
SHELL_PROGRAM = Path("/opt/dss/bin/lshell")
SHELL_CONFIG = Path("/etc/dss/lshell-devops.conf")
NATIVE_REQUEST = Path("/opt/dss/bin/dss-native-request")
_SHELL_BASE = b"""[global]
logpath : /var/log/dss/shell/
loglevel : 4
security_audit_json : 1
log_existing_only : 1

[default]
allowed : []
path : ['/usr/bin', '/opt/dss/bin', '/home/devops']
command_timeout : 30
max_sessions_per_user : 3
direct_exec : 1
path_noexec : ''

"""


def shell_configuration(fragment):
    return _SHELL_BASE + fragment


def verify_shell_configuration(directory, *, pin, config):
    fragment, _ = read_approved_artifact(directory / "lshell.conf", pin=pin)
    if read_protected_file(config, MAX_SNAPSHOT_BYTES + len(_SHELL_BASE)) != shell_configuration(fragment):
        raise PolicyError("installed lshell configuration drift")
    return fragment


def native_commands(fragment):
    """Read the exact native invocations from the already verified compiler output."""
    parser = ConfigParser(interpolation=None)
    try:
        parser.read_string(fragment.decode("utf-8"))
        commands = ast.literal_eval(parser["devops"]["allowed"])
    except (ConfigurationError, SyntaxError, KeyError, ValueError) as exc:
        raise PolicyError("invalid approved lshell allow list") from exc
    if not isinstance(commands, list) or any(not isinstance(command, str) for command in commands):
        raise PolicyError("invalid approved lshell allow list")
    return set(commands) - {DSSCTL_ENTRY}


def verify_candidate_shell(directory, fragment, commands, *, program=SHELL_PROGRAM):
    require_executable(program)
    with tempfile.NamedTemporaryFile(prefix=".validate-", dir=directory) as candidate:
        candidate.write(shell_configuration(fragment))
        candidate.flush()
        samples = [(command, True) for command in commands] + [("dss-policy-probe-unregistered", False)]
        for command, expected in samples:
            try:
                run = subprocess.run(
                    [str(program), "policy-show", "--config", candidate.name, "--user", "devops",
                     "--json", "--command", command], capture_output=True, timeout=5, check=False,
                    env={"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8", "HOME": "/root",
                         "TMPDIR": str(Path(candidate.name).parent)},
                )
                allowed = json.loads(run.stdout)["decision"]["allowed"]
            except (KeyError, ValueError, TypeError, subprocess.TimeoutExpired) as exc:
                raise PolicyError("could not verify candidate with lshell diagnostics") from exc
            if allowed is not expected or run.returncode != (0 if expected else 2):
                raise PolicyError("lshell candidate gave an unexpected policy decision")


def require_executable(path):
    require_root_directories(path.parent)
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
            or info.st_mode & 0o7022 or info.st_mode & 0o111 != 0o111):
        raise PolicyError("DSS login executable is not protected")


def controlled_account():
    account = pwd.getpwnam("devops")
    if (account.pw_uid <= 0 or account.pw_shell != str(SHELL_ENTRY)
            or account.pw_dir != "/home/devops"):
        raise PolicyError("DSS login shell is not installed on a dedicated devops account")
    require_executable(SHELL_ENTRY)
    require_executable(SHELL_PROGRAM)
    return account


def require_dedicated_uid(account):
    if any(item.pw_uid == account.pw_uid and item.pw_name != account.pw_name for item in pwd.getpwall()):
        raise PolicyError("DSS cannot revoke an account with a shared UID")


def _owned_live_process(pid, uid):
    try:
        with open(f"/proc/{pid}/status", "rb") as stream:
            state, identities = None, None
            for line in stream:
                key, _, value = line.partition(b":")
                if key == b"State":
                    state = value.split()[0]
                elif key == b"Uid":
                    identities = value.split()
                if state is not None and identities is not None:
                    # The fourth field is the transient filesystem UID.
                    return state not in (b"Z", b"X", b"x") and identities[:3] == [str(uid).encode()] * 3
    except (FileNotFoundError, ProcessLookupError):
        return False
    raise PolicyError("could not verify process identity")


def controlled_processes(uid):
    if type(uid) is not int or uid <= 0:
        raise PolicyError("only a dedicated non-root UID can be revoked")
    with os.scandir("/proc") as entries:
        return [int(entry.name) for entry in entries if entry.name.isdecimal()
                and _owned_live_process(int(entry.name), uid)]


def revoke_sessions(account, *, timeout=5):
    if controlled_account().pw_uid != account.pw_uid:
        raise PolicyError("controlled account changed during publication")
    revoke_account_processes(account, timeout)


def revoke_installation_sessions():
    """Drain the dedicated pre-installation account after its shell is disabled."""
    account = pwd.getpwnam("devops")
    if account.pw_shell != "/usr/sbin/nologin" or account.pw_dir != "/home/devops":
        raise PolicyError("the installation account is not quarantined")
    revoke_account_processes(account, 5)


def revoke_account_processes(account, timeout):
    """Revoke a verified dedicated account by UID independently of its login executable."""
    if (os.getuid() != 0 or os.geteuid() != 0 or sys.platform != "linux"
            or not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal")):
        raise PolicyError("Linux process handles are required for session revocation")
    if account.pw_name != "devops" or account.pw_uid <= 0 or pwd.getpwnam("devops").pw_uid != account.pw_uid:
        raise PolicyError("the dedicated account changed during session revocation")
    require_dedicated_uid(account)
    deadline = monotonic() + timeout
    while processes := controlled_processes(account.pw_uid):
        for pid in processes:
            try:
                fd = os.pidfd_open(pid)
            except ProcessLookupError:
                continue
            try:
                if _owned_live_process(pid, account.pw_uid):
                    signal.pidfd_send_signal(fd, signal.SIGKILL)
            except ProcessLookupError:
                pass
            finally:
                os.close(fd)
        if monotonic() >= deadline:
            raise PolicyError("old DSS sessions did not exit")
        sleep(0.02)


def enter_native_request(command, env):
    require_executable(NATIVE_REQUEST)
    os.execve(NATIVE_REQUEST, [str(NATIVE_REQUEST), command], env)


def main():
    """Enter the fixed lshell configuration using OpenSSH's login-shell ABI."""
    arguments = sys.argv[1:]
    if arguments and (len(arguments) != 2 or arguments[0] != "-c"):
        sys.stderr.write("Invalid DSS login request\n")
        return 1
    try:
        require_session_profile()
        account = controlled_account()
        if os.getuid() != account.pw_uid or os.geteuid() != account.pw_uid:
            raise PolicyError("wrong DSS shell identity")
        gate = PublicationGate()
        allow_probe = arguments == ["-c", PROBE_COMMAND]
        gate.admit_shell(allow_probe=allow_probe)
        fragment = verify_shell_configuration(ACTIVATED_POLICY.parent, pin=APPROVED_MANIFEST_PIN, config=SHELL_CONFIG)
        native = native_commands(fragment)
        allow_probe = allow_probe and PROBE_COMMAND not in native
        gate.admit_shell(allow_probe=allow_probe)
        env = {
            "HOME": account.pw_dir, "USER": account.pw_name, "LOGNAME": account.pw_name,
            "PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8", "LSHELL_SESSION_DIR": "/run/dss/sessions",
        }
        env.update({name: os.environ[name] for name in ("TERM", "SSH_CONNECTION") if name in os.environ})
        invocation = [str(SHELL_PROGRAM), *arguments, "--config", str(SHELL_CONFIG)]
        if native and not allow_probe:
            if (not arguments or arguments[1] not in native or "SSH_CLIENT" not in os.environ
                    or "SSH_TTY" in os.environ
                    or any(os.isatty(fd) for fd in (0, 1, 2))):
                raise PolicyError("native policy requires a fixed noninteractive command")
            env["SSH_CLIENT"] = os.environ["SSH_CLIENT"]
            return enter_native_request(arguments[1], env)
        restrict_session_network()
        os.execve(SHELL_PROGRAM, invocation, env)
    except (KeyError, OSError, PolicyError):
        sys.stderr.write("DSS policy unavailable\n")
        return 1
