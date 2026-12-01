"""Local request dispatch, Linux peer identity and stable CLI responses."""

import json
import os
import socket
import struct
from threading import Thread

import pytest

from dss_client.authorization.disabled import DisabledProvider
from dss_client.broker.dispatch import Handler, UserDispatcher
from dss_client.broker.socket_server import Endpoint, Peer, handle_connection
from dss_client.cli.main import main
from dss_client.policy.snapshot import Snapshot
from dss_shared.canonical import canonical_bytes
from dss_shared.protocol import Request, Response, decode_response, encode_frame


def snapshot(rule, *, mode="standalone"):
    return Snapshot.from_bytes(canonical_bytes({
        "mode": mode, "generation": 10, "rules": {"docker.logs": rule},
    }))


def broker_rule(decision="restrict"):
    return {
        "decision": decision, "reason": "allowed_by_policy", "requires_online": False,
        "route": {"backend": "broker", "handler": "docker.logs"},
        "constraints": {"containers": ["sample"], "max_lines": 50},
        "parameters": {
            "container": {"type": "text"},
            "tail": {"type": "integer", "min": 1, "required": False},
        },
    }


def test_dispatch_rejects_unknown_wrong_resource_and_unsupported_limits():
    calls = []
    peer = Peer(17, 1001, 1001)
    handlers = {"docker.logs": Handler(
        lambda actual, params, constraints: calls.append((actual, params, constraints)) or {"lines": ["sample"]},
        enforced_constraints={"max_lines"},
    )}
    dispatcher = UserDispatcher(lambda: snapshot(broker_rule()), DisabledProvider(), handlers)
    request = Request("docker.logs", {"container": "sample"})
    assert dispatcher(peer, request).code == "POLICY_CONSTRAINT_UNSUPPORTED"
    assert dispatcher(peer, Request("admin.approve", {})).code == "UNKNOWN_OPERATION"
    assert not calls

    handlers["docker.logs"] = Handler(
        handlers["docker.logs"].run, enforced_constraints={"containers", "max_lines"},
        scope_parameters={"containers": "container"},
    )
    dispatcher = UserDispatcher(lambda: snapshot(broker_rule()), DisabledProvider(), handlers)
    assert dispatcher(peer, Request("docker.logs", {"container": "unknown"})).code == "POLICY_DENIED"
    assert dispatcher(peer, Request("docker.logs", {"container": "sample", "tail": True})).code == "INVALID_PARAMETERS"
    assert dispatcher(peer, request).status == "ok"
    assert len(calls) == 1 and calls[0][0] == peer


def test_default_approval_unavailable_and_managed_policy_not_reinterpreted():
    peer = Peer(17, 1001, 1001)
    request = Request("docker.logs", {"container": "sample"})
    dispatcher = UserDispatcher(lambda: snapshot(broker_rule("approval")), DisabledProvider(), {})
    assert dispatcher(peer, request).code == "AUTHORIZATION_UNAVAILABLE"
    managed = UserDispatcher(lambda: snapshot(broker_rule(), mode="managed"), DisabledProvider(), {})
    assert managed(peer, request).code == "POLICY_UNAVAILABLE"


def test_provider_is_called_only_after_scope_and_stable_resource_resolution():
    calls = []

    class Available:
        available = True

        def request(self, uid, request, **binding):
            calls.append((uid, request, binding))
            return Response("pending", "APPROVAL_REQUIRED", request_id="example")

    handler = Handler(
        lambda *_: pytest.fail("approval must not execute the operation"),
        enforced_constraints={"containers", "max_lines"},
        scope_parameters={"containers": "container"},
        resolve_for_approval=lambda *_: "accepted-container-id",
    )
    dispatcher = UserDispatcher(lambda: snapshot(broker_rule("approval")), Available(), {"docker.logs": handler})
    peer = Peer(17, 1001, 1001)
    assert dispatcher(peer, Request("docker.logs", {"container": "outside"})).code == "POLICY_DENIED"
    assert calls == []
    approved = Request("docker.logs", {"container": "sample"})
    assert dispatcher(peer, approved).status == "pending"
    assert calls == [(1001, approved, {"generation": 10, "resource_id": "accepted-container-id", "pid": 17})]


def _exchange(endpoint, wire):
    server, client = socket.socketpair()
    worker = Thread(target=handle_connection, args=(server, endpoint), daemon=True)
    worker.start()
    with client:
        client.settimeout(3)
        if wire:
            client.sendall(wire)
            client.shutdown(socket.SHUT_WR)
        response = b""
        while chunk := client.recv(4096):
            response += chunk
    worker.join(3)
    assert not worker.is_alive()
    return decode_response(response)


@pytest.mark.skipif(not hasattr(socket, "SO_PEERCRED"), reason="requires Linux SO_PEERCRED")
def test_socket_uses_kernel_peer_and_denies_bad_frame_before_dispatch():
    calls = []
    boundary = Endpoint(frozenset({os.geteuid()}), lambda peer, req: (
        calls.append((peer, req)) or Response("ok", "OK")
    ))
    request = Request("client.status", {})
    assert _exchange(boundary, encode_frame(request)).code == "OK"
    assert calls == [(Peer(os.getpid(), os.geteuid(), os.getegid()), request)]
    raw = b'{"version":1,"operation":"client.status","parameters":{},"uid":0}'
    assert _exchange(boundary, struct.pack("!I", len(raw)) + raw).code == "INVALID_REQUEST"
    assert _exchange(boundary, encode_frame(request) + encode_frame(request)).code == "INVALID_REQUEST"
    assert len(calls) == 1
    other = Endpoint(frozenset({os.geteuid() + 1}), boundary.dispatch)
    assert _exchange(other, b"").code == "IDENTITY_DENIED"
    assert len(calls) == 1


def test_fixed_cli_has_structured_output_and_no_generic_request_route(capsys):
    calls = []

    def send(request):
        calls.append(request)
        return Response("ok", "OK")

    assert main(["docker", "logs", "sample", "--tail", "10"], send=send) == 0
    assert calls == [Request("docker.logs", {"container": "sample", "tail": 10})]
    assert json.loads(capsys.readouterr().out)["code"] == "OK"
    assert main(["exec", "/usr/bin/free"], send=send) != 0
    assert json.loads(capsys.readouterr().out)["code"] == "INVALID_ARGUMENTS"
    assert main(["docker", "logs", "sample", "--tail", "1", "--tail", "2"], send=send) != 0
    assert json.loads(capsys.readouterr().out)["code"] == "INVALID_ARGUMENTS"
    assert len(calls) == 1
