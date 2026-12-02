"""Authenticate Unix peers before dispatch, with bounded concurrent connections."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass
import errno
import fcntl
import logging
import os
from pathlib import Path
import socket
import stat
from threading import BoundedSemaphore
from time import monotonic
from typing import Callable

from dss_shared.policy import PolicyError
from dss_shared.protocol import MAX_FRAME_BYTES, ProtocolError, Request, Response, decode_request, encode_frame

from dss_client.policy.snapshot import require_root_directories
from .transport import kernel_credentials, receive_frame


_LOGGER = logging.getLogger(__name__)
USER_SOCKET = Path("/run/dss/broker.sock")
ADMIN_SOCKET = Path("/run/dss/admin.sock")
GUARD_POLICY_SOCKET = Path("/run/dss/guard-policy.sock")


@dataclass(frozen=True)
class Peer:
    pid: int
    uid: int
    gid: int


@dataclass(frozen=True)
class Endpoint:
    allowed_uids: frozenset[int]
    dispatch: Callable[[Peer, Request], Response]
    read_timeout: float = 2
    reply_timeout: float = 2
    denied: Callable[[Peer], None] | None = None


def _reply(stream, reply, timeout):
    try:
        # A short buffered suffix should not turn a structured denial into a reset.
        stream.setblocking(False)
        remaining = MAX_FRAME_BYTES
        while remaining:
            try:
                block = stream.recv(min(4096, remaining))
            except BlockingIOError:
                break
            if not block:
                break
            remaining -= len(block)
        stream.shutdown(socket.SHUT_RD)
        stream.settimeout(timeout)
        try:
            data = encode_frame(reply)
        except ProtocolError:
            data = encode_frame(Response("error", "RESPONSE_TOO_LARGE"))
        stream.sendall(data)
        stream.shutdown(socket.SHUT_WR)
    except OSError:
        pass


def handle_connection(stream: socket.socket, endpoint: Endpoint) -> None:
    with stream:
        try:
            peer = Peer(*kernel_credentials(stream))
        except (OSError, ProtocolError):
            _reply(stream, Response("error", "IDENTITY_UNAVAILABLE"), endpoint.reply_timeout)
            return
        if peer.uid not in endpoint.allowed_uids:
            if endpoint.denied is not None:
                endpoint.denied(peer)
            _reply(stream, Response("error", "IDENTITY_DENIED"), endpoint.reply_timeout)
            return
        try:
            raw = receive_frame(stream, monotonic() + endpoint.read_timeout)
            reply = endpoint.dispatch(peer, decode_request(raw))
        except (OSError, ProtocolError):
            reply = Response("error", "INVALID_REQUEST")
        except Exception as error:
            _LOGGER.error("DSS dispatcher failed (%s)", type(error).__name__)
            reply = Response("error", "INTERNAL_ERROR")
        _reply(stream, reply, endpoint.reply_timeout)


@contextmanager
def broker_instance(*endpoints):
    """Hold the process singleton and remove only protected, inactive Broker sockets."""
    runtime = USER_SOCKET.parent
    require_root_directories(runtime)
    descriptor = os.open(runtime / "broker.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o177 or info.st_nlink != 1:
            raise OSError("Broker instance lock is unsafe")
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for endpoint, group in endpoints:
            if endpoint not in (ADMIN_SOCKET, USER_SOCKET, GUARD_POLICY_SOCKET):
                raise ValueError("unknown Broker endpoint")
            try:
                old = endpoint.lstat()
            except FileNotFoundError:
                continue
            # Interrupted startup can leave a root socket before chmod/chown.
            if not stat.S_ISSOCK(old.st_mode) or old.st_uid != 0 or old.st_gid not in (0, group) or old.st_nlink != 1:
                raise OSError("Broker socket is not a protected prior endpoint")
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
                probe.settimeout(0.25)
                try:
                    probe.connect(str(endpoint))
                except OSError as error:
                    if error.errno != errno.ECONNREFUSED:
                        raise
                else:
                    raise OSError("a Broker socket is still active")
            current = endpoint.lstat()
            if (old.st_dev, old.st_ino) != (current.st_dev, current.st_ino):
                raise OSError("Broker socket changed during recovery")
            endpoint.unlink()
        yield
    finally:
        os.close(descriptor)


def open_listener(path: Path, *, group: int, admin: bool = False) -> socket.socket:
    """Bind inside a root-controlled directory; never clear an unknown old entry."""
    require_root_directories(path.parent)
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    bound = False
    try:
        listener.bind(str(path))
        bound = True
        os.chown(path, 0, 0 if admin else group, follow_symlinks=False)
        path.chmod(0o600 if admin else 0o660)
        listener.listen(8)
        return listener
    except BaseException:
        listener.close()
        if bound:
            path.unlink()
        raise


@contextmanager
def bound_listener(path: Path, *, group: int, admin: bool = False):
    listener = open_listener(path, group=group, admin=admin)
    info = path.lstat()
    try:
        yield listener
    finally:
        listener.close()
        try:
            current = path.lstat()
            if (current.st_dev, current.st_ino) == (info.st_dev, info.st_ino):
                path.unlink()
        except FileNotFoundError:
            pass


def socket_from_supervisor(path: Path):
    if os.environ.get("LISTEN_PID") != str(os.getpid()) or os.environ.get("LISTEN_FDS") != "1":
        raise PolicyError("service requires one socket from its supervisor")
    listener = socket.socket(fileno=3)
    try:
        if (listener.family != socket.AF_UNIX or listener.type != socket.SOCK_STREAM
                or listener.getsockname() != str(path)
                or not listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)):
            raise PolicyError("service received the wrong listening socket")
        listener.set_inheritable(False)
        return listener
    except BaseException:
        listener.close()
        raise


def serve(listener, endpoint, stop, *, workers=3):
    """Serve a finite number of live connections without an unbounded work queue."""
    slots = BoundedSemaphore(workers)
    listener.settimeout(0.25)

    def work(stream):
        try:
            handle_connection(stream, endpoint)
        finally:
            slots.release()

    with ThreadPoolExecutor(max_workers=workers) as pool:
        while not stop.is_set():
            try:
                stream, _ = listener.accept()
            except TimeoutError:
                continue
            if slots.acquire(blocking=False):
                pool.submit(work, stream)
            else:
                stream.close()
