"""Shared protocol and authorization contract tests."""

from dataclasses import replace
import json
import struct

import pytest

from dss_shared.authorization import OperationBinding, RequestState, can_transition
from dss_shared.canonical import CanonicalError, MAX_JSON_DEPTH, canonical_bytes
from dss_shared.protocol import (
    MAX_FRAME_BYTES,
    ExecutionSummary,
    ProtocolError,
    Request,
    Response,
    decode_request,
    decode_response,
    encode_frame,
)


def frame(payload):
    return struct.pack("!I", len(payload)) + payload


def test_request_round_trip_is_order_independent():
    request = Request("docker.logs", {"tail": 20, "container": "sample"})
    wire = encode_frame(request)
    assert decode_request(wire) == request
    assert wire == encode_frame(Request("docker.logs", {"container": "sample", "tail": 20}))


@pytest.mark.parametrize(
    "payload",
    [
        b'{"version":1,"operation":"docker.logs","parameters":{},"uid":0}',
        b'{"version":1,"operation":"docker.logs","parameters":{"tail":1,"tail":2}}',
        b'{"version":true,"operation":"docker.logs","parameters":{}}',
        b'{"version":2,"operation":"docker.logs","parameters":{}}',
        b'{"version":1,"operation":"docker.logs","parameters":[]}',
        b'{"version":1,"operation":"docker.logs","parameters":{"tail":NaN}}',
        b'{"version":1,"operation":"docker.logs","parameters":{"tail":1.5}}',
        b'{"version":1,"operation":"docker.logs","parameters":{"name":"\\ud800"}}',
        b'{"version":1,"operation":"docker.logs","parameters":{"n":123456789012345678}}',
        b'{"version":1,"operation":"docker.logs","parameters":{"n":'
        + b"[" * 30 + b"0" + b"]" * 30 + b"}}",
    ],
)
def test_request_rejects_untrusted_or_ambiguous_data(payload):
    with pytest.raises(ProtocolError):
        decode_request(frame(payload))


@pytest.mark.parametrize(
    "wire",
    [b"", b"\x00\x00\x00", struct.pack("!I", MAX_FRAME_BYTES + 1),
     frame(b"{}") + b"x", b"\x00\x00\x00\x04{}"],
)
def test_decoder_rejects_incomplete_oversized_or_multiple_frames(wire):
    with pytest.raises(ProtocolError):
        decode_request(wire)


def test_binding_digest_binds_request_identity_policy_and_resource():
    params = {"tail": 20, "fields": ["name", "status"]}
    binding = OperationBinding("r-1", "machine-a", 1001, "docker.logs", params, "id-a", 9, 3)
    reordered = replace(binding, parameters={"fields": ["name", "status"], "tail": 20})
    assert binding.digest == reordered.digest
    params["fields"].append("secret")
    assert binding.digest == reordered.digest
    for field, value in (
        ("request_id", "r-2"), ("machine_id", "machine-b"), ("requester_uid", 1002),
        ("operation", "docker.inspect"), ("resource_id", "id-b"), ("policy_generation", 10),
        ("binding_generation", 4), ("parameters", {"tail": 21}),
    ):
        assert replace(binding, **{field: value}).digest != binding.digest
    assert json.loads(canonical_bytes(binding.parameters))["fields"] == ["name", "status"]


def test_approval_terminal_states_cannot_reenter_execution():
    assert can_transition(RequestState.CODE_ISSUED, RequestState.APPROVED)
    assert can_transition(RequestState.CODE_ISSUED, RequestState.CODE_ISSUED)
    assert can_transition(RequestState.APPROVED, RequestState.CONSUMED)
    assert can_transition(RequestState.CONSUMED, RequestState.UNKNOWN)
    assert not can_transition(RequestState.PENDING, RequestState.EXECUTING)
    assert not can_transition(RequestState.CONSUMED, RequestState.CONSUMED)
    for terminal in (RequestState.SUCCESS, RequestState.FAILED, RequestState.UNKNOWN,
                     RequestState.REJECTED, RequestState.EXPIRED, RequestState.REVOKED):
        assert all(not can_transition(terminal, new) for new in RequestState)


def test_reply_round_trip_and_center_summary_rejects_output_fields():
    reply = Response("pending", "APPROVAL_REQUIRED", request_id="request-a")
    assert decode_response(encode_frame(reply)) == reply
    summary = {
        "event_id": "event-a", "request_id": "request-a", "state": "SUCCESS",
        "elapsed_ms": 200, "error_code": None, "log_missing": False,
    }
    assert ExecutionSummary.from_data(summary).as_data() == summary
    with pytest.raises(ProtocolError):
        ExecutionSummary.from_data({**summary, "stdout": "local output"})


def test_constructed_contracts_validate_the_complete_serialized_envelope():
    too_deep = 0
    for _ in range(MAX_JSON_DEPTH - 1):
        too_deep = [too_deep]
    params = {"sample": too_deep}
    with pytest.raises(ProtocolError):
        Request("system.cpu", params)
    with pytest.raises(ProtocolError):
        Response("ok", "OK", result=params)
    with pytest.raises(CanonicalError):
        OperationBinding("r-1", "machine-a", 1001, "system.cpu", params, "host", 1, 1)


def test_maximum_local_output_can_roundtrip_even_with_json_escaping():
    # A control byte can expand to six ASCII bytes in JSON.
    raw = "\x00" * (2 * 1024 * 1024)
    result = Response("ok", "OK", result={"stdout": raw})
    assert decode_response(encode_frame(result)) == result
