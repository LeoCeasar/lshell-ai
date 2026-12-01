"""DSS v1 local socket messages and typed center execution summaries."""

from collections.abc import Mapping
from dataclasses import dataclass
import re
import struct

from .authorization import RequestState, identifier, operation_name
from .canonical import CanonicalError, MAX_EXACT_INTEGER, canonical_bytes, decode_canonical, freeze_json


PROTOCOL_VERSION = 1
CENTER_API_VERSIONS = (1,)
CENTER_COMPATIBILITY_PATH = "/api/compatibility"
CENTER_API_OFFER_HEADER = "X-DSS-API-Versions"
CENTER_API_VERSION_HEADER = "X-DSS-API-Version"
MAX_FRAME_BYTES = 64 * 1024
MAX_LOCAL_OUTPUT_BYTES = 2 * 1024 * 1024
# JSON can encode one raw control byte as six ASCII bytes.
MAX_RESPONSE_FRAME_BYTES = (6 * MAX_LOCAL_OUTPUT_BYTES) + MAX_FRAME_BYTES
EXECUTION_ERROR_CODES = frozenset({
    "AUDIT_UNAVAILABLE", "AUTHORIZATION_UNAVAILABLE", "BACKEND_RESULT_UNKNOWN", "BINDING_CHANGED", "CENTER_PROTOCOL_INCOMPATIBLE",
    "BROKER_INTERRUPTED", "COMMAND_TIMEOUT", "DISPATCH_DEADLINE", "OPERATION_BUSY", "OPERATION_UNAVAILABLE",
    "POLICY_DENIED", "POLICY_PAUSED", "POLICY_UNAVAILABLE", "RESOURCE_BUSY", "RESOURCE_CHANGED",
    "RESOURCE_COOLDOWN", "RESOURCE_UNAVAILABLE", "TARGET_UNAVAILABLE",
})
_FRAME_HEADER = struct.Struct("!I")
_CODE = re.compile(r"[A-Z][A-Z0-9_]{0,63}")
_REPLY_STATUSES = {"ok", "pending", "error"}
_EXECUTION_STATES = {RequestState.EXECUTING, RequestState.SUCCESS, RequestState.FAILED, RequestState.UNKNOWN}


class ProtocolError(ValueError):
    """A message could not be interpreted under the current wire contract."""


def _validate_fields(value, required, optional=()):
    if not isinstance(value, Mapping) or not required <= value.keys():
        raise ProtocolError("missing or invalid message fields")
    if value.keys() - required - set(optional):
        raise ProtocolError("unknown message fields")


def _validate_version(value):
    if type(value) is not int or value != PROTOCOL_VERSION:
        raise ProtocolError("unsupported protocol version")


def _valid_code(value):
    return isinstance(value, str) and _CODE.fullmatch(value) is not None


def _freeze_field(message, field):
    try:
        return freeze_json(message.as_data())[field]
    except CanonicalError as exc:
        raise ProtocolError("message data exceeds the canonical JSON contract") from exc


@dataclass(frozen=True)
class Request:
    operation: str
    parameters: Mapping
    version: int = PROTOCOL_VERSION

    def __post_init__(self):
        _validate_version(self.version)
        if not operation_name(self.operation) or not isinstance(self.parameters, Mapping):
            raise ProtocolError("invalid operation or parameters")
        object.__setattr__(self, "parameters", _freeze_field(self, "parameters"))

    def as_data(self):
        return {"version": self.version, "operation": self.operation, "parameters": self.parameters}

    @classmethod
    def from_data(cls, data):
        _validate_fields(data, {"version", "operation", "parameters"})
        return cls(**data)


@dataclass(frozen=True)
class Response:
    status: str
    code: str
    request_id: str | None = None
    result: Mapping | None = None
    version: int = PROTOCOL_VERSION

    def __post_init__(self):
        _validate_version(self.version)
        if not isinstance(self.status, str) or self.status not in _REPLY_STATUSES or not _valid_code(self.code):
            raise ProtocolError("invalid response status or code")
        if (self.status == "pending" or self.request_id is not None) and not identifier(self.request_id):
            raise ProtocolError("invalid response request ID")
        if self.result is not None:
            if not isinstance(self.result, Mapping):
                raise ProtocolError("result must be an object")
            object.__setattr__(self, "result", _freeze_field(self, "result"))

    def as_data(self):
        data = {"version": self.version, "status": self.status, "code": self.code}
        if self.request_id is not None:
            data["request_id"] = self.request_id
        if self.result is not None:
            data["result"] = self.result
        return data

    @classmethod
    def from_data(cls, data):
        _validate_fields(data, {"version", "status", "code"}, {"request_id", "result"})
        return cls(**data)


@dataclass(frozen=True)
class ExecutionSummary:
    """Allowed center payload; machine identity is established by transport."""

    event_id: str
    request_id: str
    state: RequestState
    elapsed_ms: int | None
    error_code: str | None
    log_missing: bool

    def __post_init__(self):
        if not identifier(self.event_id) or not identifier(self.request_id):
            raise ProtocolError("invalid summary ID")
        if not isinstance(self.state, RequestState) or self.state not in _EXECUTION_STATES:
            raise ProtocolError("invalid execution state")
        if self.elapsed_ms is not None and (
            type(self.elapsed_ms) is not int or not 0 <= self.elapsed_ms <= MAX_EXACT_INTEGER
        ):
            raise ProtocolError("invalid elapsed time")
        if (self.error_code is not None and not _valid_code(self.error_code)) or type(self.log_missing) is not bool:
            raise ProtocolError("invalid execution summary")

    def as_data(self):
        return {
            "event_id": self.event_id,
            "request_id": self.request_id,
            "state": self.state.value,
            "elapsed_ms": self.elapsed_ms,
            "error_code": self.error_code,
            "log_missing": self.log_missing,
        }

    @classmethod
    def from_data(cls, data):
        _validate_fields(data, {"event_id", "request_id", "state", "elapsed_ms", "error_code", "log_missing"})
        try:
            state = RequestState(data["state"])
        except (ValueError, TypeError) as exc:
            raise ProtocolError("invalid execution state") from exc
        return cls(**{**data, "state": state})


def encode_frame(message: Request | Response) -> bytes:
    if isinstance(message, Request):
        limit = MAX_FRAME_BYTES
    elif isinstance(message, Response):
        limit = MAX_RESPONSE_FRAME_BYTES
    else:
        raise ProtocolError("unsupported frame message")
    try:
        payload = canonical_bytes(message.as_data())
    except CanonicalError as exc:
        raise ProtocolError("invalid message data") from exc
    if len(payload) > limit:
        raise ProtocolError("frame exceeds byte limit")
    return _FRAME_HEADER.pack(len(payload)) + payload


def frame_payload_length(header: bytes, *, response: bool = False) -> int:
    """Validate the header before a socket reader allocates the payload."""
    if len(header) != _FRAME_HEADER.size:
        raise ProtocolError("invalid frame header")
    (length,) = _FRAME_HEADER.unpack(header)
    limit = MAX_RESPONSE_FRAME_BYTES if response else MAX_FRAME_BYTES
    if not 0 < length <= limit:
        raise ProtocolError("invalid frame length")
    return length


def _decode_frame(wire, *, response):
    length = frame_payload_length(wire[:_FRAME_HEADER.size], response=response)
    if len(wire) != _FRAME_HEADER.size + length:
        raise ProtocolError("truncated frame or trailing data")
    try:
        return decode_canonical(wire[_FRAME_HEADER.size:])
    except CanonicalError as exc:
        raise ProtocolError("invalid frame data") from exc


def decode_request(wire: bytes) -> Request:
    return Request.from_data(_decode_frame(wire, response=False))


def decode_response(wire: bytes) -> Response:
    return Response.from_data(_decode_frame(wire, response=True))
