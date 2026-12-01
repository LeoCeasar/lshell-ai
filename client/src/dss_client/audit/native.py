"""Record a single native execution over an authenticated local audit stream."""

from collections.abc import Mapping
from contextlib import contextmanager
from pathlib import Path
import socket
from time import monotonic
from uuid import uuid4

from dss_shared.canonical import canonical_bytes, decode_canonical
from dss_shared.policy import Backend, PolicyError

from dss_client.broker.transport import _receive_exactly, kernel_credentials
from dss_client.policy.snapshot import ACTIVATED_POLICY, load_activated_snapshot

from .execution_log import ExecutionEvent


NATIVE_AUDIT_SOCKET = Path("/run/dss/native-audit.sock")
NATIVE_EXECUTION_LOG = Path("/var/log/dss/native")
_COMMAND_LIMIT = 8192
_START_TIMEOUT = 4
_OK = {"ok": True}


def send_frame(stream, message, *, timeout):
    payload = canonical_bytes(message)
    stream.settimeout(timeout)
    stream.sendall(len(payload).to_bytes(4, "big") + payload)


def receive_frame(stream, *, timeout, limit=_COMMAND_LIMIT):
    deadline = monotonic() + timeout
    count = int.from_bytes(_receive_exactly(stream, 4, deadline), "big")
    if not 0 < count <= limit:
        raise PolicyError("invalid native audit frame size")
    return decode_canonical(_receive_exactly(stream, count, deadline))


def _expect_ack(stream):
    if receive_frame(stream, timeout=_START_TIMEOUT) != _OK:
        raise PolicyError("native audit writer did not confirm the record")


@contextmanager
def connect_writer(command, endpoint):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
        try:
            stream.settimeout(_START_TIMEOUT)
            stream.connect(str(endpoint))
            if kernel_credentials(stream)[1] != 0:
                raise PolicyError("native audit writer is not owned by root")
            send_frame(stream, {"command": command}, timeout=_START_TIMEOUT)
            _expect_ack(stream)
        except (OSError, ValueError) as exc:
            raise PolicyError("native audit writer is unavailable") from exc
        yield stream


def authorize_native(command, *, snapshot=None):
    active = load_activated_snapshot(ACTIVATED_POLICY) if snapshot is None else snapshot
    if active.mode == "standalone":
        for operation, rule in active.rules.items():
            if rule.route and rule.route.backend is Backend.NATIVE and " ".join(rule.route.argv) == command:
                return operation, active.generation, rule.route.argv
    raise PolicyError("native audit command is outside the approved policy")


def execution_intent(stream, authenticate, authorize):
    pid, uid = authenticate(stream)
    start = receive_frame(stream, timeout=_START_TIMEOUT)
    if (not isinstance(start, Mapping) or start.keys() != {"command"}
            or not isinstance(start["command"], str)):
        raise PolicyError("invalid native audit request")
    operation, generation, argv = authorize(start["command"])
    return ExecutionEvent(uid=uid, pid=pid, generation=generation, backend="native", operation=operation,
                          parameters={}, argv=argv, exit_code=None, stdout="", stderr="",
                          request_id=uuid4().hex, executor_uid=uid, phase="start")
