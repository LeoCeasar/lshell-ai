"""Fixed operating system queries and bounded privileged kernel-log reads."""

from types import MappingProxyType

from dss_shared.policy import PolicyError

from dss_client.audit.redaction import omit_incomplete_line
from dss_client.native_guard.runner import capture_reviewed_read
from .inputs import limit, output_limit
from .result import ReadResult


SYSTEM_COMMANDS = MappingProxyType({
    "system.uptime": ("/usr/bin/uptime",),
    "system.cpu": ("/usr/bin/lscpu", "--json"),
    "system.disk_usage": ("/usr/bin/df", "-h"),
    "system.memory": ("/usr/bin/free", "-h"),
})


def line_budget(stdout, stderr, max_lines):
    first, second = stdout.splitlines(keepends=True), stderr.splitlines(keepends=True)
    kept_err = second[-max_lines:]
    remaining = max_lines - len(kept_err)
    kept_out = first[-remaining:] if remaining else []
    clipped = len(first) + len(second) > max_lines
    return "".join(kept_out), "".join(kept_err), clipped


def kernel_result(argv, capture, max_lines):
    stdout, stderr = capture.stdout, capture.stderr
    if capture.truncated or capture.timed_out:
        stdout, stderr = omit_incomplete_line(stdout), omit_incomplete_line(stderr)
    stdout, stderr, clipped = line_budget(stdout, stderr, max_lines)
    return ReadResult(
        argv=argv, exit_code=capture.exit_code, stdout=stdout, stderr=stderr,
        truncated=capture.truncated or clipped, timed_out=capture.timed_out,
    )


class KernelReads:
    def __init__(self, capture=capture_reviewed_read):
        self.capture = capture

    def _read(self, mode, params, constraints):
        if params:
            raise PolicyError("kernel log query does not take free-form input")
        lines = limit(constraints, "max_lines", 500)
        if mode == "dmesg":
            argv = ("/usr/bin/dmesg", "--color=never", "--level=emerg,alert,crit,err,warn")
        else:
            argv = (
                "/usr/bin/journalctl", "--no-pager", "--dmesg", "--output=short-iso",
                f"--lines={lines}",
            )
        result = self.capture(argv, max_output=output_limit(constraints),
                              timeout=limit(constraints, "timeout_seconds", 30))
        return kernel_result(argv, result, lines)

    def dmesg(self, _peer, params, constraints):
        return self._read("dmesg", params, constraints)

    def journalctl(self, _peer, params, constraints):
        return self._read("journalctl", params, constraints)
