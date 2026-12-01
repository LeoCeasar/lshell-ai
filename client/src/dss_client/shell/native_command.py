"""Run a fixed lshell invocation in the audit service's dedicated cgroup."""

import os
from pathlib import Path
import selectors
import socket
import subprocess
import sys
from time import monotonic, sleep

from dss_shared.policy import PolicyError
from dss_shared.protocol import MAX_LOCAL_OUTPUT_BYTES

from dss_client.native_guard.runner import Capture, _text_with_budget


PROFILE = "dss-native-command"
SERVICE = "dss-native-audit.service"
AA_EXEC = Path("/usr/bin/aa-exec")
NATIVE_BASH = Path("/opt/dss/libexec/dss-native/bash")
NATIVE_TEMP = Path("/run/dss/native-tmp")
_CGROUP = Path("/sys/fs/cgroup/system.slice") / SERVICE
_TIMEOUT = 35


class NativeCleanupError(PolicyError):
    """Execution stopped without proof that its launcher and cgroup drained."""


def execution_cgroup():
    path = Path("/proc/self/cgroup").read_text().strip()
    if path != f"0::/{_CGROUP.relative_to('/sys/fs/cgroup')}":
        raise PolicyError("native audit writer requires its dedicated cgroup v2 service")
    return _CGROUP


def _enter_group(group, account):
    try:
        (group / "cgroup.procs").write_text(f"{os.getpid()}\n")
    except OSError as exc:
        raise PolicyError(f"could not join the native cgroup: {exc}") from exc
    for drop, values in ((os.setgroups, ([],)), (os.setresgid, (account.pw_gid,) * 3),
                         (os.setresuid, (account.pw_uid,) * 3)):
        try:
            drop(*values)
        except OSError as exc:
            status = Path("/proc/self/status").read_text().splitlines()
            caps = next((line for line in status if line.startswith("CapEff:")), "")
            raise PolicyError(f"could not drop native launcher credentials ({drop.__name__}, {caps}): {exc}") from exc
    if (os.getresgid() != (account.pw_gid,) * 3 or os.getresuid() != (account.pw_uid,) * 3 or os.getgroups()):
        raise PolicyError("native launcher credentials did not become unprivileged")
    os.chdir(account.pw_dir)


def _drain(group, process):
    try:
        # Stop the privileged launcher first. It may still be entering the group.
        if process is not None and process.poll() is None:
            process.kill()
        (group / "cgroup.kill").write_text("1\n")
        deadline = monotonic() + 2
        while "populated 0" not in (group / "cgroup.events").read_text().splitlines():
            if process is not None:
                process.poll()
            if monotonic() >= deadline:
                raise NativeCleanupError("native query cgroup did not drain")
            sleep(0.02)
        if process is not None:
            process.wait(timeout=max(0.01, deadline - monotonic()))
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise NativeCleanupError("could not verify native query cgroup cleanup") from exc


def _collect(process, connection, deadline, output, stopping):
    remaining = MAX_LOCAL_OUTPUT_BYTES
    clipped = False
    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ, "stdout")
        selector.register(process.stderr, selectors.EVENT_READ, "stderr")
        selector.register(connection, selectors.EVENT_READ)
        while True:
            if stopping():
                return clipped, "NATIVE_SERVICE_STOPPED"
            left = deadline - monotonic()
            if left <= 0:
                return clipped, "NATIVE_TIMED_OUT"
            for key, _ in selector.select(min(left, 0.1)):
                if key.data is None:
                    unexpected = connection.recv(1, socket.MSG_PEEK)
                    return clipped, "NATIVE_INVALID_REQUEST" if unexpected else "NATIVE_CLIENT_DISCONNECTED"
                data = os.read(key.fd, 65536)
                if not data:
                    selector.unregister(key.fileobj)
                    continue
                output[key.data].extend(data[:remaining])
                clipped |= len(data) > remaining
                remaining = max(0, remaining - len(data))
            if len(selector.get_map()) == 1 and process.poll() is not None:
                return clipped, None


def run_fixed_native(event, stream, *, account, group_parent, admit, stopping, timeout=_TIMEOUT):
    """Capture under the dedicated UID and kill every descendant before sending results."""
    if event.argv[0] != "/usr/bin/df" or account.pw_uid != event.uid:
        raise PolicyError("native command is outside the reviewed executable profile")
    group = group_parent / "execution"
    group.mkdir(mode=0o700)
    process = None
    output = {"stdout": bytearray(), "stderr": bytearray()}
    command = " ".join(event.argv)
    env = {
        "PATH": f"{NATIVE_BASH.parent}:/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
        "DSS_NATIVE_COMMAND": command, "HOME": account.pw_dir, "USER": account.pw_name,
        "LOGNAME": account.pw_name, "TMPDIR": str(NATIVE_TEMP), "LSHELL_SESSION_DIR": "/run/dss/sessions",
        "DSS_NATIVE_UID": str(account.pw_uid), "DSS_NATIVE_GID": str(account.pw_gid),
        # The root writer accepts only remote-command requests from the enforcing SSH entry.
        # Stock lshell uses the presence of SSH_CLIENT to select overssh validation.
        "SSH_CLIENT": "",
    }
    try:
        if not (group / "cgroup.kill").is_file():
            raise PolicyError("native execution requires cgroup.kill")
        admit()
        process = subprocess.Popen(
            [sys.executable, "-I", "-B", "-m", "dss_client.shell.native_command"],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
        )
        with process.stdout, process.stderr:
            clipped, error = _collect(process, stream, monotonic() + timeout, output, stopping)
    finally:
        if (group / "cgroup.kill").is_file():
            _drain(group, process)
        try:
            group.rmdir()
        except OSError as exc:
            raise NativeCleanupError("could not retire the native query cgroup") from exc
    stdout, clipped_stdout = _text_with_budget(output["stdout"], MAX_LOCAL_OUTPUT_BYTES)
    stderr, clipped_stderr = _text_with_budget(output["stderr"], MAX_LOCAL_OUTPUT_BYTES - len(stdout.encode("utf-8")))
    status = process.returncode
    if status == 125:
        status, error = None, "NATIVE_START_FAILED"
    return Capture(status, stdout, stderr, clipped or clipped_stdout or clipped_stderr,
                   error == "NATIVE_TIMED_OUT"), error


def _launch():
    from dss_client.policy.gate import PublicationGate
    from dss_client.shell.sessions import SHELL_CONFIG, SHELL_PROGRAM, controlled_account, require_dedicated_uid

    try:
        if os.getuid() or os.geteuid() or len(sys.argv) != 1:
            raise PolicyError("native execution setup requires its root service")
        command = os.environ["DSS_NATIVE_COMMAND"]
        account = controlled_account()
        require_dedicated_uid(account)
        if (os.environ.pop("DSS_NATIVE_UID"), os.environ.pop("DSS_NATIVE_GID")) != (
            str(account.pw_uid), str(account.pw_gid)
        ):
            raise PolicyError("the dedicated native executor account changed")
        _enter_group(execution_cgroup() / "execution", account)
        PublicationGate().admit_shell()
        os.execve(AA_EXEC, [str(AA_EXEC), "-i", "-p", PROFILE, "--", str(SHELL_PROGRAM), "-c", command,
                            "--config", str(SHELL_CONFIG)], os.environ)
    except (OSError, ValueError, KeyError) as exc:
        sys.stderr.write(f"DSS native execution setup failed: {exc}\n")
        return 125


if __name__ == "__main__":
    raise SystemExit(_launch())
