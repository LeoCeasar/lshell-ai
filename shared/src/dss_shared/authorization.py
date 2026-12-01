"""Shared state transitions and immutable identity for an approved operation."""

from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
import hashlib
import re

from .canonical import MAX_EXACT_INTEGER, canonical_bytes, freeze_json


_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9.:_-]{0,127}")
_OPERATION = re.compile(r"[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+")


def identifier(value):
    return isinstance(value, str) and _IDENTIFIER.fullmatch(value) is not None


def operation_name(value):
    return isinstance(value, str) and len(value) <= 128 and _OPERATION.fullmatch(value) is not None


class RequestState(str, Enum):
    PENDING = "PENDING"
    CODE_ISSUED = "CODE_ISSUED"
    APPROVED = "APPROVED"
    CONSUMED = "CONSUMED"
    EXECUTING = "EXECUTING"
    SUCCESS = "SUCCESS"
    FAILED = "FAILED"
    UNKNOWN = "UNKNOWN"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"
    REVOKED = "REVOKED"


_TERMINATE_WAIT = {RequestState.REJECTED, RequestState.EXPIRED, RequestState.REVOKED}
_TRANSITIONS = {
    RequestState.PENDING: _TERMINATE_WAIT | {RequestState.CODE_ISSUED, RequestState.APPROVED},
    RequestState.CODE_ISSUED: _TERMINATE_WAIT | {RequestState.CODE_ISSUED, RequestState.APPROVED},
    RequestState.APPROVED: {
        RequestState.CONSUMED, RequestState.FAILED, RequestState.EXPIRED, RequestState.REVOKED,
    },
    RequestState.CONSUMED: {RequestState.EXECUTING, RequestState.UNKNOWN},
    RequestState.EXECUTING: {RequestState.SUCCESS, RequestState.FAILED, RequestState.UNKNOWN},
}


def can_transition(current: RequestState, target: RequestState) -> bool:
    """Check a state edge. Credential rotation and atomicity belong to storage."""
    return (
        isinstance(current, RequestState)
        and isinstance(target, RequestState)
        and target in _TRANSITIONS.get(current, ())
    )


@dataclass(frozen=True)
class OperationBinding:
    """Trusted request values after authenticating identity and resolving the resource."""

    request_id: str
    machine_id: str
    requester_uid: int
    operation: str
    parameters: Mapping
    resource_id: str
    policy_generation: int
    binding_generation: int

    def __post_init__(self):
        if not all(identifier(value) for value in (self.request_id, self.machine_id, self.resource_id)):
            raise ValueError("invalid request, machine or resource ID")
        if not operation_name(self.operation) or not isinstance(self.parameters, Mapping):
            raise ValueError("operation requires an ID and a parameter object")
        if type(self.requester_uid) is not int or not 0 <= self.requester_uid < (1 << 32) - 1:
            raise ValueError("invalid requester UID")
        if any(
            type(value) is not int or not 1 <= value <= MAX_EXACT_INTEGER
            for value in (self.policy_generation, self.binding_generation)
        ):
            raise ValueError("invalid policy or binding generation")
        object.__setattr__(self, "parameters", freeze_json(self.as_data())["parameters"])

    def as_data(self):
        return {
            "request_id": self.request_id,
            "machine_id": self.machine_id,
            "requester_uid": self.requester_uid,
            "operation": self.operation,
            "parameters": self.parameters,
            "resource_id": self.resource_id,
            "policy_generation": self.policy_generation,
            "binding_generation": self.binding_generation,
        }

    @property
    def digest(self) -> str:
        return hashlib.sha256(b"dss-operation-v1\0" + canonical_bytes(self.as_data())).hexdigest()
