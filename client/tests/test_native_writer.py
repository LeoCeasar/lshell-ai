"""Check that native execution results come from the writer's own runner."""

from dataclasses import replace
import os
import socket
import sys
from threading import Thread

import pytest

from dss_client.audit.native import receive_frame, send_frame
from dss_client.native_guard.runner import Capture


@pytest.mark.parametrize("fail_result", [False, True])
def test_native_writer_owns_the_result_and_preserves_status(fail_result):
    from dss_client.audit.native_writer import serve_execution

    rows, calls = [], []
    argv = ("/usr/bin/df", "-h")

    def append(event):
        if fail_result and event.phase == "result":
            raise OSError("fixture disk unavailable")
        rows.append(event)

    def execute(event, stream):
        assert rows == [event] and event.phase == "start" and event.argv == argv
        assert stream.family == socket.AF_UNIX
        calls.append(event.request_id)
        return Capture(7, "stdout\n", "stderr\n", False, False), None

    service, client = socket.socketpair()
    thread = Thread(target=serve_execution, args=(service,), kwargs={
        "authenticate": lambda _: (11, 12), "authorize": lambda _: ("system.disk_usage", 4, argv),
        "append": append, "execute": execute,
    }, daemon=True)
    with client:
        thread.start()
        send_frame(client, {"command": " ".join(argv)}, timeout=1)
        assert receive_frame(client, timeout=1) == {"ok": True}
        assert receive_frame(client, timeout=1) == {
            "exit_code": 7, "stdout": "stdout\n", "stderr": "stderr\n", "audit_failed": fail_result,
        }
    thread.join(2)
    start = rows[0]
    assert not thread.is_alive() and calls == [start.request_id]
    if fail_result:
        assert rows == [start]
    else:
        assert rows[1:] == [replace(start, phase="result", exit_code=7, stdout="stdout\n", stderr="stderr\n")]


@pytest.mark.parametrize("forged", [False, True])
def test_native_writer_does_not_execute_without_a_valid_durable_request(forged):
    from dss_client.audit.native_writer import serve_execution

    def refuse(*_):
        raise OSError("fixture start could not be committed")

    def no_launch(*_):
        pytest.fail("unexpected command execution")

    service, client = socket.socketpair()
    thread = Thread(target=serve_execution, args=(service,), kwargs={
        "authenticate": lambda _: (11, 12), "authorize": lambda _: ("system.disk_usage", 4, ("/usr/bin/df", "-h")),
        "append": no_launch if forged else refuse, "execute": no_launch,
    }, daemon=True)
    with client:
        thread.start()
        request = {"command": "/usr/bin/df -h"}
        if forged:
            request.update(exit_code=0, stdout="forged")
        send_frame(client, request, timeout=1)
        client.settimeout(1)
        assert client.recv(1) == b""
    thread.join(2)
    assert not thread.is_alive()


@pytest.mark.skipif(sys.platform != "linux", reason="requires Linux pipe hangup reporting")
def test_native_request_stops_waiting_when_ssh_output_closes():
    from dss_client.shell.native_request import receive_result

    service, client = socket.socketpair()
    read_end, write_end = os.pipe()
    os.close(read_end)
    with service, client:
        try:
            with pytest.raises(OSError, match="SSH session"):
                receive_result(client, outputs=(write_end,), timeout=1)
        finally:
            os.close(write_end)
