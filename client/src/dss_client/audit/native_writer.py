"""Record results from the audit writer's own execution process."""

import argparse
from dataclasses import replace
import logging
import os
import signal
import socket
import subprocess

from dss_shared.policy import PolicyError

from dss_client.broker.transport import kernel_credentials
from dss_client.native_guard.runner import Capture, _linux_no_new_privileges
from dss_client.native_guard.service import _socket_from_supervisor
from dss_client.platform.kernel_apparmor import _require_live, live_profile
from dss_client.platform.native_apparmor import verified_profiles
from dss_client.platform.session_apparmor import REQUEST_PROFILE
from dss_client.policy.gate import PublicationGate
from dss_client.policy.snapshot import ACTIVATED_POLICY, APPROVED_MANIFEST_PIN
from dss_client.shell.native_command import AA_EXEC, NATIVE_BASH, NativeCleanupError, execution_cgroup, run_fixed_native
from dss_client.shell.sessions import (
    NATIVE_REQUEST, SHELL_CONFIG, controlled_account, require_dedicated_uid,
    require_executable, verify_shell_configuration,
)

from .execution_log import ExecutionLog
from .native import (
    NATIVE_AUDIT_SOCKET, NATIVE_EXECUTION_LOG, _OK, _START_TIMEOUT, authorize_native, execution_intent, send_frame,
)
from .redaction import omit_incomplete_line


_LOG = logging.getLogger(__name__)
_SO_PEERSEC = getattr(socket, "SO_PEERSEC", 31)


def authenticate_request(stream, account):
    pid, uid, gid = kernel_credentials(stream)
    label = stream.getsockopt(socket.SOL_SOCKET, _SO_PEERSEC, 256).removesuffix(b"\0")
    if ((uid, gid) != (account.pw_uid, account.pw_gid)
            or label != f"{REQUEST_PROFILE} (enforce)".encode("ascii")):
        raise PolicyError("native writer requires its enforcing login requester")
    return pid, uid


def serve_execution(stream, *, authenticate, authorize, append, execute):
    """Read one command request. Result data never comes from the requesting peer."""
    with stream:
        try:
            event = execution_intent(stream, authenticate, authorize)
            append(event)
        except (OSError, ValueError) as exc:
            _LOG.info("could not admit native request: %s", exc)
            return False

        try:
            send_frame(stream, _OK, timeout=_START_TIMEOUT)
        except OSError:
            capture = Capture(None, "", "", False, False)
            error = "NATIVE_ADMISSION_INTERRUPTED"
        else:
            try:
                capture, error = execute(event, stream)
            except (OSError, ValueError) as exc:
                capture = Capture(None, "", "", False, False)
                error = "NATIVE_RESULT_UNKNOWN"
                _LOG.warning("native execution %s was interrupted: %s", event.request_id, exc)

        audit_failed = False
        try:
            fields = capture.as_data()
            if capture.truncated:
                for field in ("stdout", "stderr"):
                    fields[field] = omit_incomplete_line(fields[field])
            append(replace(event, phase="result", error_code=error, **fields))
        except (OSError, ValueError):
            audit_failed = True
            _LOG.error("could not write native result for %s", event.request_id)
        try:
            status = capture.exit_code
            if capture.timed_out:
                status = 124
            elif status is None:
                status = 1
            elif status < 0:
                status = 128 - status
            send_frame(stream, {"exit_code": status, "stdout": capture.stdout, "stderr": capture.stderr,
                                "audit_failed": audit_failed}, timeout=_START_TIMEOUT)
        except OSError:
            return False
        return not audit_failed


def _serve():
    if not _linux_no_new_privileges():
        raise PolicyError("native audit service requires NoNewPrivileges")
    profiles = verified_profiles()
    for path in (AA_EXEC, NATIVE_BASH, NATIVE_REQUEST):
        require_executable(path)
    account = controlled_account()
    require_dedicated_uid(account)
    group = execution_cgroup()
    gate = PublicationGate()
    log = ExecutionLog(NATIVE_EXECUTION_LOG)
    stopped = False

    def stop(_sig, _frame):
        nonlocal stopped
        stopped = True

    def admit():
        if stopped:
            raise PolicyError("native writer is stopping")
        gate.admit_shell()

    def execute(event, stream):
        for name, expected in profiles.items():
            _require_live(live_profile(name), expected)
        verify_shell_configuration(ACTIVATED_POLICY.parent, pin=APPROVED_MANIFEST_PIN, config=SHELL_CONFIG)
        try:
            return run_fixed_native(event, stream, account=account, group_parent=group, admit=admit,
                                    stopping=lambda: stopped)
        except NativeCleanupError:
            nonlocal stopped
            stopped = True
            raise

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    with _socket_from_supervisor(NATIVE_AUDIT_SOCKET) as listener:
        listener.settimeout(0.25)
        while not stopped:
            try:
                stream, _ = listener.accept()
            except TimeoutError:
                continue
            with stream:
                try:
                    with gate.operation():
                        serve_execution(stream, authenticate=lambda peer: authenticate_request(peer, account),
                                        authorize=authorize_native, append=log.append, execute=execute)
                except (OSError, ValueError):
                    _LOG.info("native execution admission unavailable")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--load-profiles", action="store_true")
    options = parser.parse_args(argv)
    try:
        if os.getuid() or os.geteuid():
            raise PolicyError("native audit service requires root")
        if options.load_profiles:
            verified_profiles(load=True)
        else:
            _serve()
    except (KeyError, OSError, ValueError, subprocess.TimeoutExpired) as exc:
        _LOG.error("native audit service unavailable: %s", exc)
        return 1
    return 0
