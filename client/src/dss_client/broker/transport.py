"""One bounded request per Unix socket connection."""

import socket
import struct
from time import monotonic

from dss_shared.protocol import ProtocolError, decode_response, encode_frame, frame_payload_length


_CREDENTIALS = struct.Struct("=iII")


def kernel_credentials(stream: socket.socket) -> tuple[int, int, int]:
    if not hasattr(socket, "SO_PEERCRED") or stream.family != socket.AF_UNIX:
        raise ProtocolError("Linux Unix peer credentials are required")
    raw = stream.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _CREDENTIALS.size)
    pid, uid, gid = _CREDENTIALS.unpack(raw)
    if pid <= 0 or uid == 0xFFFFFFFF or gid == 0xFFFFFFFF:
        raise ProtocolError("invalid kernel peer credentials")
    return pid, uid, gid


def _timeout_at(stream, deadline):
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise TimeoutError("IPC deadline expired")
    stream.settimeout(remaining)


def _receive_exactly(stream, size, deadline):
    data = bytearray()
    while len(data) < size:
        _timeout_at(stream, deadline)
        part = stream.recv(min(size - len(data), 65536))
        if not part:
            raise ProtocolError("incomplete IPC frame")
        data.extend(part)
    return bytes(data)


def receive_frame(stream, deadline, *, response=False):
    header = _receive_exactly(stream, 4, deadline)
    length = frame_payload_length(header, response=response)
    body = _receive_exactly(stream, length, deadline)
    _timeout_at(stream, deadline)
    if stream.recv(1):
        raise ProtocolError("unexpected data following IPC frame")
    return header + body


def request_once(path, request, *, timeout=35, expected_uid=0):
    deadline = monotonic() + timeout
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        _timeout_at(conn, deadline)
        conn.connect(str(path))
        if kernel_credentials(conn)[1] != expected_uid:
            raise ProtocolError("unexpected IPC server owner")
        _timeout_at(conn, deadline)
        try:
            conn.sendall(encode_frame(request))
            conn.shutdown(socket.SHUT_WR)
        except BrokenPipeError:
            # An endpoint can deny authenticated peer identity before reading.
            pass
        return decode_response(receive_frame(conn, deadline, response=True))
