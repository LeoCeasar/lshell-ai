"""Bounded HTTP reads for fixed local and IP-pinned endpoints."""

import socket
from threading import Timer
from time import monotonic

from dss_shared.policy import PolicyError


def remaining_time(deadline):
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise TimeoutError("read deadline expired")
    return remaining


def exchange(connection, path, *, deadline, limit, status_only=False, method="GET"):
    """Issue one fixed HTTP exchange with a total deadline."""
    timer = None
    try:
        connection.connect()
        stream = connection.sock

        def abort():
            try:
                stream.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

        timer = Timer(remaining_time(deadline), abort)
        timer.daemon = True
        timer.start()
        connection.request(method, path, headers={"Connection": "close"})
        with connection.getresponse() as response:
            if status_only:
                remaining_time(deadline)
                return response.status
            if response.status != 200:
                raise PolicyError("read-only backend returned an unsuccessful response")
            chunks = bytearray()
            while len(chunks) <= limit:
                remaining_time(deadline)
                part = response.read1(min(65536, limit + 1 - len(chunks)))
                if not part:
                    if response.length not in (None, 0):
                        raise PolicyError("read-only backend response ended early")
                    break
                chunks.extend(part)
            remaining_time(deadline)
            return bytes(chunks[:limit]), len(chunks) > limit
    finally:
        if timer is not None:
            timer.cancel()
            timer.join()
        connection.close()
