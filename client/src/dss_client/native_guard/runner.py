"""Run registered fixed read-only commands as an ordinary Linux user."""

from contextlib import nullcontext
from dataclasses import dataclass, replace
import os
from pathlib import Path
import selectors
import signal
import stat
import subprocess
import sys
from time import monotonic, sleep

from dss_shared.policy import Backend, Decision, PolicyError
from dss_shared.protocol import MAX_LOCAL_OUTPUT_BYTES, Request, Response

from dss_client.audit.redaction import Redactor, omit_incomplete_line
from dss_client.broker.execution import OperationBusy
from dss_client.policy.snapshot import require_root_directories
from .lease import usable_locally


_OUTPUT_CONSTRAINTS = frozenset({"max_output_bytes", "timeout_seconds"})
_ENVIRONMENT = {"LANG": "C", "LC_ALL": "C", "PATH": "/usr/bin:/bin", "HOME": "/"}


@dataclass(frozen=True)
class Capture:
    exit_code: int | None
    stdout: str
    stderr: str
    truncated: bool
    timed_out: bool

    def as_data(self):
        return {
            "exit_code": self.exit_code, "stdout": self.stdout, "stderr": self.stderr,
            "truncated": self.truncated, "timed_out": self.timed_out,
        }


@dataclass(frozen=True)
class GuardRecord:
    uid: int
    operation: str
    generation: int
    argv: tuple[str, ...]
    capture: Capture
    pid: int | None = None
    independent_diagnostic: bool = False


def _protected_program(argv):
    if not argv:
        raise PolicyError("missing fixed executable")
    path = Path(argv[0])
    require_root_directories(path.parent)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o6022:
        raise PolicyError("unsafe fixed executable")
    if not info.st_mode & 0o111:
        raise PolicyError("fixed executable is not executable")


def _kill_group(process):
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except PermissionError:
        if process.poll() is None:
            process.kill()


def _exited_without_reaping(pid, deadline):
    # The exited leader retains its PID until the whole group has been cleaned up.
    while True:
        status = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        if status is not None:
            return True
        left = deadline - monotonic()
        if left <= 0:
            return False
        sleep(min(left, 0.005))


def _linux_no_new_privileges():
    for line in Path("/proc/thread-self/status").read_bytes().splitlines():
        if line.startswith(b"NoNewPrivs:"):
            return line.split() == [b"NoNewPrivs:", b"1"]
    return False


def _collect(process, max_output, deadline):
    output = {"stdout": bytearray(), "stderr": bytearray()}
    remaining = max_output
    with selectors.DefaultSelector() as ready:
        ready.register(process.stdout, selectors.EVENT_READ, "stdout")
        ready.register(process.stderr, selectors.EVENT_READ, "stderr")
        while ready.get_map():
            left = deadline - monotonic()
            if left <= 0:
                return output, False, True
            events = ready.select(left)
            for key, _ in events:
                chunk = os.read(key.fd, min(65536, remaining + 1))
                if not chunk:
                    ready.unregister(key.fileobj)
                    continue
                output[key.data].extend(chunk[:remaining])
                if len(chunk) > remaining:
                    return output, True, False
                remaining -= len(chunk)
    return output, False, False


def _text_with_budget(data, limit):
    payload = data.decode("utf-8", errors="replace").encode("utf-8")
    return payload[:limit].decode("utf-8", errors="ignore"), len(payload) > limit


def capture_fixed(argv, *, max_output: int, timeout: float) -> Capture:
    if (
        os.geteuid() == 0 or os.getuid() != os.geteuid()
        or os.getegid() == 0 or os.getgid() != os.getegid()
    ):
        raise PolicyError("Guard requires an unprivileged process")
    linux = sys.platform == "linux"
    if linux and not _linux_no_new_privileges():
        raise PolicyError("Linux Guard requires NoNewPrivileges")
    return _capture(argv, max_output, timeout)


def capture_reviewed_read(argv, *, max_output: int, timeout: float) -> Capture:
    """Internal kernel-log adapter. The Broker supplies reviewed argv."""
    if not argv or argv[0] not in ("/usr/bin/dmesg", "/usr/bin/journalctl"):
        raise PolicyError("unrecognized privileged read")
    return _capture(argv, max_output, timeout)


def _capture(argv, max_output, timeout):
    linux = sys.platform == "linux"
    if type(max_output) is not int or not 1 <= max_output <= MAX_LOCAL_OUTPUT_BYTES:
        raise PolicyError("unsupported output limit")
    if type(timeout) not in (int, float) or not 0 < timeout <= 60:
        raise PolicyError("unsupported command timeout")
    _protected_program(argv)
    deadline = monotonic() + timeout
    process = subprocess.Popen(
        argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        cwd="/", env=_ENVIRONMENT, start_new_session=True, close_fds=True,
    )
    truncated = timed_out = False
    try:
        output, truncated, timed_out = _collect(process, max_output, deadline)
        if not truncated and not timed_out:
            if linux:
                timed_out = not _exited_without_reaping(process.pid, deadline)
            else:
                try:
                    process.wait(timeout=max(0, deadline - monotonic()))
                except subprocess.TimeoutExpired:
                    timed_out = True
    finally:
        if linux or process.poll() is None or truncated or timed_out:
            _kill_group(process)
        process.stdout.close()
        process.stderr.close()
        try:
            process.wait(timeout=0.5)
        except subprocess.TimeoutExpired:
            pass
    stdout, stdout_truncated = _text_with_budget(output["stdout"], max_output)
    stderr, stderr_truncated = _text_with_budget(
        output["stderr"], max_output - len(stdout.encode("utf-8")),
    )
    return Capture(
        process.returncode, stdout, stderr, truncated or stdout_truncated or stderr_truncated, timed_out,
    )


class Guard:
    def __init__(self, policy_reader, *, run=capture_fixed, audit=None, slots=None,
                 reviewed_commands=None, redactor=None, verify_online=None, diagnostics_reader=None):
        self.policy_reader = policy_reader
        self.run = run
        self.audit = audit
        self.slots = slots
        self.reviewed_commands = reviewed_commands
        self.redactor = redactor or Redactor()
        self.verify_online = verify_online
        self.diagnostics_reader = diagnostics_reader

    def route(self, request: Request, *, peer=None) -> Response | None:
        """Run a registered Guard route or let the caller use the Broker."""
        try:
            policy = self.policy_reader()
        except (OSError, PolicyError):
            return self._diagnostic(request, peer)
        if policy.managed is not None and not policy.managed.valid_now():
            return self._diagnostic(request, peer) or Response("error", "POLICY_UNAVAILABLE")
        rule = policy.rules.get(request.operation)
        if not rule or not rule.route or rule.route.backend is not Backend.LOCAL_GUARD:
            return None
        return self._run(policy, rule, request, peer)

    def _diagnostic(self, request, peer):
        if self.diagnostics_reader is None:
            return None
        try:
            diagnostics = self.diagnostics_reader()
        except (OSError, PolicyError):
            return None
        rule = diagnostics.rules.get(request.operation)
        if rule is None:
            return None
        return self._run(diagnostics, rule, request, peer, independent_diagnostic=True)

    def __call__(self, request: Request) -> Response:
        return self.route(request) or Response("error", "POLICY_DENIED")

    def _run(self, policy, rule, request, peer, *, independent_diagnostic=False):
        online = not independent_diagnostic and rule.requires_online and policy.mode == "managed" and self.verify_online is not None
        if not independent_diagnostic and not online and not usable_locally(policy, rule):
            return Response("error", "POLICY_UNAVAILABLE")
        if rule.decision not in (Decision.ALLOW, Decision.RESTRICT) or not rule.route.argv:
            return Response("error", "OPERATION_UNAVAILABLE")
        if (self.reviewed_commands is not None
                and self.reviewed_commands.get(request.operation) != rule.route.argv):
            return Response("error", "OPERATION_UNAVAILABLE")
        try:
            rule.parameters.validate(request.parameters)
        except PolicyError:
            return Response("error", "INVALID_PARAMETERS")
        if request.parameters or rule.constraints.values.keys() - _OUTPUT_CONSTRAINTS:
            return Response("error", "POLICY_CONSTRAINT_UNSUPPORTED")
        if self.audit is None:
            return Response("error", "AUDIT_UNAVAILABLE")
        limits = rule.constraints.values
        uid, pid = (peer.uid, peer.pid) if peer is not None else (os.geteuid(), os.getpid())
        slots = self.slots(uid) if callable(self.slots) else self.slots
        budget = min(MAX_LOCAL_OUTPUT_BYTES, limits.get("max_output_bytes", MAX_LOCAL_OUTPUT_BYTES))
        try:
            with slots.hold() if slots is not None else nullcontext():
                if online and not self.verify_online(policy, request.operation):
                    return Response("error", "POLICY_UNAVAILABLE")
                if not independent_diagnostic and policy.managed is not None and not policy.managed.valid_now():
                    return Response("error", "POLICY_UNAVAILABLE")
                captured = self.run(
                    rule.route.argv, max_output=budget, timeout=min(30, limits.get("timeout_seconds", 30)),
                )
        except OperationBusy:
            return Response("error", "OPERATION_BUSY")
        except (OSError, PolicyError):
            return Response("error", "OPERATION_UNAVAILABLE")
        stdout, stderr = captured.stdout, captured.stderr
        if self.reviewed_commands is not None and (captured.truncated or captured.timed_out):
            stdout, stderr = omit_incomplete_line(stdout), omit_incomplete_line(stderr)
        stdout, stderr, clipped = self.redactor.streams(stdout, stderr, limit=budget)
        captured = replace(captured, stdout=stdout, stderr=stderr, truncated=captured.truncated or clipped)
        try:
            self.audit(GuardRecord(uid, request.operation, policy.generation, rule.route.argv, captured, pid, independent_diagnostic))
        except (OSError, PolicyError):
            return Response("error", "AUDIT_UNAVAILABLE")
        if captured.timed_out:
            return Response("error", "COMMAND_TIMEOUT", result=captured.as_data())
        if captured.truncated:
            return Response("error", "OUTPUT_LIMIT", result=captured.as_data())
        if captured.exit_code != 0:
            return Response("error", "COMMAND_FAILED", result=captured.as_data())
        return Response("ok", "OK", result=captured.as_data())
