"""Abrupt Broker loss with a submitted operation and restart on the same sockets."""

from http.server import BaseHTTPRequestHandler
import json
import os
from pathlib import Path
import shutil
import signal
import socket
from socketserver import UnixStreamServer
from threading import Event, Thread
from time import sleep

import pytest

from test_read_services import _active, _broker, _quota, _shell
from test_ssh import ssh


pytestmark = pytest.mark.skipif(
    os.environ.get("DSS_P0_FIXTURE") != "1" or os.geteuid() != 0 or not Path("/.dockerenv").is_file(),
    reason="requires the disposable Linux DSS fixture",
)


@pytest.mark.parametrize("window", ["before-submit", "response-unconfirmed", "known-before-output-log"])
def test_abrupt_broker_exit_recovers_authoritative_state_without_replaying(window):
    from dss_client.audit.execution_log import EXECUTION_LOG
    from dss_client.broker.socket_server import ADMIN_SOCKET, USER_SOCKET
    from dss_client.broker.transport import request_once
    from dss_shared.protocol import Request

    docket = Path("/run/dss-crash-engine.sock")
    observed, release = Event(), Event()
    known = window == "known-before-output-log"
    before_submit = window == "before-submit"
    if known:
        release.set()
    sent = []
    resource = "c" * 64

    class Engine(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            assert self.path == "/v1.44/containers/fixture/json"
            data = json.dumps({"Id": resource, "Name": "/fixture", "State": {"Status": "running", "Running": True}}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            assert self.path == f"/v1.44/containers/{resource}/restart?t=5"
            sent.append(resource)
            observed.set()
            assert release.wait(timeout=8)
            try:
                self.send_response(204)
                self.end_headers()
            except BrokenPipeError:
                pass

    declared = {"docker.restart": {
        "routes": [{"backend": "broker", "handler": "docker.restart"}], "changes_state": True,
        "required_scope": ["containers"], "constraints": ["containers"],
        "parameters": {"container": {"type": "text"}},
    }}
    boundary = {"docker.restart": {"containers": ["fixture"], "minimum_decision": "approval"}}
    policy = {"docker.restart": {"decision": "approval"}}
    prep = f"from dss_client.handlers import docker; from pathlib import Path; docker._SOCKET=Path({str(docket)!r})"
    initial = prep + ("""
from dss_client.audit.execution_log import ExecutionLog
import os
append = ExecutionLog.append
def stop_on_output(self, event):
    if event.phase == 'result':
        os._exit(73)
    return append(self, event)
ExecutionLog.append = stop_on_output
""" if known else "")
    if before_submit:
        initial += "\nimport os\nfrom dss_client.authorization.store import LocalStore\nLocalStore.mark_submitted = lambda self, binding: os._exit(74)\n"
    expected_exit = 74 if before_submit else 73 if known else -signal.SIGKILL
    EXECUTION_LOG.mkdir(mode=0o700, parents=True)
    try:
        with UnixStreamServer(str(docket), Engine) as server:
            docket.chmod(0o600)
            thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
            thread.start()
            try:
                with _quota(), _active(declared, boundary, policy) as compiled, _shell(compiled) as entry:
                    with _broker(prepare=initial, expected_exit=expected_exit) as broker:
                        enabled = request_once(ADMIN_SOCKET, Request("admin.config.authorization", {"provider": "local"}))
                        assert enabled.status == "ok"
                        submitted = ssh("devops", f"{entry} docker restart fixture")
                        assert submitted.returncode == 0, submitted.stderr
                        request_id = json.loads(submitted.stdout)["request_id"]
                        approval = request_once(ADMIN_SOCKET, Request("admin.approval.approve", {"request_id": request_id}))
                        assert approval.status == "ok"
                        if not before_submit:
                            assert observed.wait(2)
                        if not known and not before_submit:
                            broker.kill()
                        broker.wait(timeout=5)
                    assert USER_SOCKET.exists() and ADMIN_SOCKET.exists()
                    release.set()
                    with _broker(prepare=prep):
                        answer = ssh("devops", f"{entry} approval result {request_id}")
                        assert answer.returncode == 0, answer.stderr
                        result = json.loads(answer.stdout)["result"]
                        if known:
                            assert result["state"] == "SUCCESS" and result["output_log_missing"]
                        else:
                            assert result["state"] == "UNKNOWN" and result["reason"] == "BROKER_INTERRUPTED"
                        sleep(0.35)
                        assert sent == ([] if before_submit else [resource])
            finally:
                release.set()
                server.shutdown()
                thread.join()
    finally:
        docket.unlink(missing_ok=True)
        shutil.rmtree(EXECUTION_LOG)


def test_recovers_partial_socket_from_interrupted_startup():
    from dss_client.broker.socket_server import USER_SOCKET
    from test_os_boundary import _runtime

    _runtime()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.bind(str(USER_SOCKET))
    try:
        with _active({}, {}, {}), _broker():
            assert USER_SOCKET.stat().st_mode & 0o777 == 0o660
    finally:
        USER_SOCKET.unlink(missing_ok=True)
