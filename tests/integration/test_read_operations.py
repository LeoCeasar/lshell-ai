"""Read results are filtered, journaled locally and scoped to active policy."""

import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import struct
from threading import Thread
from time import monotonic

import pytest

from dss_client.audit.execution_log import ExecutionLog
from dss_client.authorization.disabled import DisabledProvider
from dss_client.broker.dispatch import Handler, UserDispatcher
from dss_client.broker.socket_server import Peer
from dss_client.handlers.docker import DockerReads
from dss_client.handlers.health_service import dispatcher
from dss_client.handlers.http import HealthEndpoint, HealthReads
from dss_client.handlers.http_transport import exchange
from dss_client.policy.snapshot import Snapshot
from dss_shared.canonical import canonical_bytes
from dss_shared.policy import PolicyError
from dss_shared.protocol import Request


def _policy(name, scope, *, generation=8):
    parameter = "service" if name == "api.health" else "container"
    return Snapshot.from_bytes(canonical_bytes({
        "mode": "standalone", "generation": generation, "rules": {name: {
            "decision": "restrict", "route": {"backend": "broker", "handler": name},
            "constraints": scope, "reason": "allowed_by_policy", "requires_online": False,
            "parameters": {parameter: {"type": "text"}},
        }},
    }))


def test_docker_result_and_audit_are_redacted_before_return(tmp_path):
    cid = "a" * 64

    def transport(path, **opts):
        if path.endswith("/json"):
            return json.dumps({
                "Id": cid, "Name": "/sample", "State": {"Status": "running", "Running": True},
            }).encode(), False
        assert path.startswith(f"/v1.44/containers/{cid}/logs?")
        payload = b"ready\napi_key=synthetic-credential\n"
        return struct.pack("!B3xI", 1, len(payload)) + payload, False

    reads = DockerReads(transport)
    policy = _policy("docker.logs", {"containers": ["sample"]})
    handlers = {"docker.logs": Handler(reads.logs, {"containers"}, {"containers": "container"})}
    dispatcher = UserDispatcher(lambda: policy, DisabledProvider(), handlers, audit=ExecutionLog(tmp_path))
    result = dispatcher(Peer(97, 1001, 1001), Request("docker.logs", {"container": "sample"}))
    assert result.status == "ok" and result.result["data"]["id"] == cid
    assert result.result["stdout"] == "ready\napi_key=[REDACTED]\n"
    row = json.loads(next(tmp_path.glob("*.jsonl")).read_text())
    assert row["uid"] == 1001 and row["source"]["pid"] == 97
    assert row["argv"] == ["docker.logs", cid, "tail=100"]
    assert row["result"] == {"id": cid} and row["stdout"] == result.result["stdout"]
    tmp_path.chmod(0o755)
    try:
        denied = dispatcher(Peer(97, 1001, 1001), Request("docker.logs", {"container": "sample"}))
        assert denied.code == "AUDIT_UNAVAILABLE" and denied.result is None
    finally:
        tmp_path.chmod(0o700)


def test_health_worker_requires_broker_policy_generation_before_fetch():
    calls = []
    health = HealthReads({"local": HealthEndpoint("127.0.0.1", 80, "/health")},
                         lambda target, **opts: calls.append(target) or 200)
    snapshot = _policy("api.health", {"services": ["local"]})
    dispatch = dispatcher(lambda: snapshot, lambda _generation: health)
    wrong = Request("api.health", {"service": "local", "policy_generation": 9})
    assert dispatch(None, wrong).code == "POLICY_UNAVAILABLE" and calls == []
    matching = Request("api.health", {"service": "local", "policy_generation": 8})
    assert dispatch(None, matching).result["healthy"]
    assert len(calls) == 1


def test_broker_records_bounded_backend_failure_without_exposing_error_text(tmp_path):
    def timeout(*_args):
        raise TimeoutError("internal diagnostic must stay private")

    policy = _policy("docker.logs", {"containers": ["sample"]})
    dispatch = UserDispatcher(
        lambda: policy, DisabledProvider(),
        {"docker.logs": Handler(timeout, {"containers"}, {"containers": "container"})},
        audit=ExecutionLog(tmp_path),
    )
    result = dispatch(Peer(7, 1001, 1001), Request("docker.logs", {"container": "sample"}))
    assert result.code == "COMMAND_TIMEOUT" and result.result["exit_code"] is None
    row = json.loads(next(tmp_path.glob("*.jsonl")).read_text())
    assert row["error_code"] == "COMMAND_TIMEOUT"
    assert row["timed_out"] and "internal diagnostic" not in str(row)


def test_read_transport_does_not_accept_truncated_content_length_as_eof():
    class ShortResponse(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", "20")
            self.end_headers()
            self.wfile.write(b"short")

        def log_message(self, *_args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), ShortResponse) as server:
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=1)
            with pytest.raises(PolicyError, match="ended early"):
                exchange(conn, "/health", limit=50, deadline=monotonic() + 1)
        finally:
            server.shutdown()
            thread.join()
