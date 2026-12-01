"""Send an approved fixed SSH command to the independent native writer."""

from collections.abc import Mapping
import os
import select
import sys

from dss_shared.policy import PolicyError
from dss_shared.protocol import MAX_LOCAL_OUTPUT_BYTES

from dss_client.audit.native import NATIVE_AUDIT_SOCKET, connect_writer, receive_frame
from dss_client.platform.session_apparmor import REQUEST_PROFILE, require_session_profile
from dss_client.platform.session_network import restrict_session_network


def receive_result(stream, *, outputs=(1, 2), timeout=45):
    ready = select.poll()
    ready.register(stream, select.POLLIN)
    for fd in outputs:
        ready.register(fd, 0)
    events = dict(ready.poll(int(timeout * 1000)))
    if any(fd in events for fd in outputs):
        raise OSError("SSH session output closed")
    if stream.fileno() not in events:
        raise TimeoutError("native execution result timed out")
    return receive_frame(stream, timeout=4, limit=6 * MAX_LOCAL_OUTPUT_BYTES + 4096)


def main():
    try:
        require_session_profile(REQUEST_PROFILE)
        if len(sys.argv) != 2 or not os.getuid() or os.getuid() != os.geteuid():
            raise PolicyError("invalid native request identity")
        restrict_session_network()
        with connect_writer(sys.argv[1], NATIVE_AUDIT_SOCKET) as stream:
            result = receive_result(stream)
        if (not isinstance(result, Mapping) or result.keys() != {"exit_code", "stdout", "stderr", "audit_failed"}
                or type(result["exit_code"]) is not int or not 0 <= result["exit_code"] <= 255
                or type(result["audit_failed"]) is not bool
                or not isinstance(result["stdout"], str) or not isinstance(result["stderr"], str)):
            raise PolicyError("invalid native service result")
    except (OSError, ValueError):
        sys.stderr.write("DSS policy unavailable\n")
        return 1
    sys.stdout.write(result["stdout"])
    sys.stderr.write(result["stderr"])
    if result["audit_failed"]:
        sys.stderr.write("DSS native execution audit could not record the result\n")
    return result["exit_code"]
