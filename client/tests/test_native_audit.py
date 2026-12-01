"""Exercise the writer's pipe and cgroup cleanup boundaries."""

import socket
import subprocess
import sys
from time import monotonic

import pytest

from dss_client.shell import native_command


def test_native_capture_bounds_output_without_losing_exit_status(monkeypatch):
    monkeypatch.setattr(native_command, "MAX_LOCAL_OUTPUT_BYTES", 64)
    output = {"stdout": bytearray(), "stderr": bytearray()}
    writer, client = socket.socketpair()
    command = [sys.executable, "-c", "import os; os.write(1, b'x' * 4096); raise SystemExit(19)"]
    with writer, client, subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
        clipped, error = native_command._collect(process, writer, monotonic() + 2, output, lambda: False)
        assert (clipped, error, process.returncode) == (True, None, 19)
    assert output == {"stdout": b"x" * 64, "stderr": b""}


@pytest.mark.parametrize("payload,reason", [(b"", "NATIVE_CLIENT_DISCONNECTED"),
                                            (b"extra", "NATIVE_INVALID_REQUEST")])
def test_native_capture_detects_requester_termination_or_unexpected_data(payload, reason):
    writer, client = socket.socketpair()
    output = {"stdout": bytearray(), "stderr": bytearray()}
    with writer, client, subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"],
                                         stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
        try:
            if payload:
                client.sendall(payload)
            else:
                client.close()
            assert native_command._collect(process, writer, monotonic() + 2, output, lambda: False) == (False, reason)
        finally:
            process.kill()


def test_native_cleanup_requires_the_launcher_to_be_reaped(tmp_path):
    (tmp_path / "cgroup.events").write_text("populated 0\n")

    class StalledLauncher:
        def poll(self):
            return None

        def kill(self):
            self.killed = True

        def wait(self, timeout):
            raise subprocess.TimeoutExpired("fixture-launcher", timeout)

    launcher = StalledLauncher()
    with pytest.raises(native_command.NativeCleanupError, match="cgroup"):
        native_command._drain(tmp_path, launcher)
    assert launcher.killed and (tmp_path / "cgroup.kill").read_text() == "1\n"
