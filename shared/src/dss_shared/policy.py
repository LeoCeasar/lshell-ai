"""Versioned capability policy data and monotonic resource constraints."""

from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType

from .authorization import identifier, operation_name
from .canonical import MAX_EXACT_INTEGER


POLICY_SCHEMA_VERSION = 2
PRODUCT_HARD_DENY = frozenset({
    "security.modify", "docker.arbitrary", "docker.socket.direct", "shell.arbitrary",
    "shell.root", "filesystem.secrets.read",
})
SCOPES = frozenset({
    "containers", "devices", "endpoints", "fields", "models", "paths", "projects", "services",
})
CEILINGS = frozenset({
    "max_concurrent_operations", "max_input_tokens", "max_lines", "max_output_bytes",
    "max_output_tokens", "max_requests_per_minute", "max_samples", "timeout_seconds",
})
FLOORS = frozenset({"cooldown_seconds"})
SWITCHES = frozenset({"allow_redirects"})
CONSTRAINT_NAMES = SCOPES | CEILINGS | FLOORS | SWITCHES


class PolicyError(ValueError):
    """A policy input is ambiguous, invalid, or outside the declared contract."""


class Decision(str, Enum):
    ALLOW = "allow"
    RESTRICT = "restrict"
    APPROVAL = "approval"
    DENY = "deny"
    HARD_DENY = "hard_deny"


class Backend(str, Enum):
    NATIVE = "native"
    LOCAL_GUARD = "local_guard"
    BROKER = "broker"


_SEVERITY = {decision: rank for rank, decision in enumerate(Decision)}


def strictest(*decisions: Decision) -> Decision:
    return max(decisions, key=_SEVERITY.__getitem__)


def parsed_enum(enum_type, value, label):
    if not isinstance(value, str):
        raise PolicyError(f"invalid {label}")
    try:
        return enum_type(value)
    except ValueError as exc:
        raise PolicyError(f"invalid {label}") from exc


def require_fields(data, required, optional=()):
    if not isinstance(data, Mapping) or not required <= data.keys():
        raise PolicyError("missing or invalid policy fields")
    if data.keys() - required - set(optional):
        raise PolicyError("unknown policy fields")


def check_schema_version(value):
    if type(value) is not int or value != POLICY_SCHEMA_VERSION:
        raise PolicyError("unsupported policy schema version")


def require_operation(value):
    if not operation_name(value):
        raise PolicyError("invalid capability ID")
    return value


def unique_sequence(value, label):
    if not isinstance(value, (list, tuple)):
        raise PolicyError(f"{label} must be a list")
    if any(not isinstance(item, str) or not item for item in value):
        raise PolicyError(f"invalid {label} item")
    if len(value) != len(set(value)):
        raise PolicyError(f"duplicate {label} item")
    return tuple(value)


@dataclass(frozen=True)
class Constraints:
    values: Mapping

    def __post_init__(self):
        if not isinstance(self.values, Mapping) or self.values.keys() - CONSTRAINT_NAMES:
            raise PolicyError("unknown or invalid policy constraints")
        checked = {}
        for key, value in self.values.items():
            if key in SCOPES:
                scope = unique_sequence(value, key)
                if any(len(item) > 2048 or any(ord(c) < 32 or 0xD800 <= ord(c) <= 0xDFFF for c in item)
                       for item in scope):
                    raise PolicyError(f"invalid {key} item")
                checked[key] = tuple(sorted(scope))
            elif key in SWITCHES:
                if type(value) is not bool:
                    raise PolicyError(f"{key} must be boolean")
                checked[key] = value
            else:
                minimum = 0 if key in FLOORS else 1
                if type(value) is not int or not minimum <= value <= MAX_EXACT_INTEGER:
                    raise PolicyError(f"invalid {key} limit")
                checked[key] = value
        object.__setattr__(self, "values", MappingProxyType(checked))

    def overlay_defaults(self, default: "Constraints") -> "Constraints":
        """Fill omitted fields from a product default, retaining explicit edits."""
        return Constraints({**default.values, **self.values})

    def intersect(self, other: "Constraints") -> "Constraints":
        """Apply a boundary or tightening rule without broadening either input."""
        combined = dict(self.values)
        for key, value in other.values.items():
            if key not in combined:
                combined[key] = value
            elif key in SCOPES:
                combined[key] = sorted(set(combined[key]).intersection(value))
            elif key in CEILINGS:
                combined[key] = min(combined[key], value)
            elif key in FLOORS:
                combined[key] = max(combined[key], value)
            else:
                combined[key] = combined[key] and value
        return Constraints(combined)

    def as_data(self):
        return {key: list(value) if key in SCOPES else value for key, value in self.values.items()}


EMPTY_CONSTRAINTS = Constraints({})


@dataclass(frozen=True)
class Rule:
    decision: Decision
    constraints: Constraints
    requires_online: bool

    @classmethod
    def from_data(cls, data):
        require_fields(data, {"decision"}, {"constraints", "requires_online"})
        decision = parsed_enum(Decision, data["decision"], "decision")
        if decision is Decision.HARD_DENY:
            raise PolicyError("HARD_DENY is a product safety rule")
        online = data.get("requires_online", False)
        if type(online) is not bool:
            raise PolicyError("requires_online must be boolean")
        return cls(decision, Constraints(data.get("constraints", {})), online)


@dataclass(frozen=True)
class PolicyTable:
    rules: Mapping[str, Rule]
    revision: str | None = None
    baseline: str | None = None

    @classmethod
    def from_data(cls, data):
        require_fields(data, {"version", "default_action", "permissions"}, {"revision", "baseline"})
        check_schema_version(data["version"])
        if data["default_action"] != "deny" or not isinstance(data["permissions"], Mapping):
            raise PolicyError("policy requires deny by default and a permissions mapping")
        for key in ("revision", "baseline"):
            if key in data and not identifier(data[key]):
                raise PolicyError(f"invalid policy {key}")
        rules = {require_operation(name): Rule.from_data(rule) for name, rule in data["permissions"].items()}
        return cls(MappingProxyType(rules), data.get("revision"), data.get("baseline"))


@dataclass(frozen=True)
class CapabilityBoundary:
    minimum_decision: Decision = Decision.ALLOW
    constraints: Constraints = EMPTY_CONSTRAINTS
    allowed_backends: frozenset[Backend] | None = None
    requires_online: bool = False

    @classmethod
    def from_data(cls, data):
        if not isinstance(data, Mapping):
            raise PolicyError("capability boundary must be an object")
        fields = dict(data)
        decision = parsed_enum(Decision, fields.pop("minimum_decision", "allow"), "minimum decision")
        if decision is Decision.HARD_DENY:
            raise PolicyError("use DENY for a local prohibition")
        backends = None
        if "allowed_backends" in fields:
            backends = frozenset(
                parsed_enum(Backend, value, "allowed backend")
                for value in unique_sequence(fields.pop("allowed_backends"), "allowed backends")
            )
        online = fields.pop("requires_online", False)
        if type(online) is not bool:
            raise PolicyError("requires_online must be boolean")
        return cls(decision, Constraints(fields), backends, online)


@dataclass(frozen=True)
class Boundary:
    allowed_capabilities: frozenset[str]
    limits: Mapping[str, CapabilityBoundary]
    independent_diagnostics: frozenset[str] = frozenset()

    @classmethod
    def from_data(cls, data):
        require_fields(data, {"version", "allowed_capabilities"}, {"constraints", "independent_diagnostics"})
        check_schema_version(data["version"])
        allowed = frozenset(require_operation(name) for name in unique_sequence(
            data["allowed_capabilities"], "allowed capabilities",
        ))
        raw = data.get("constraints", {})
        if not isinstance(raw, Mapping) or raw.keys() - allowed:
            raise PolicyError("constraints require a locally listed capability")
        limits = {name: CapabilityBoundary.from_data(value) for name, value in raw.items()}
        diagnostics = frozenset(require_operation(name) for name in unique_sequence(
            data.get("independent_diagnostics", ()), "independent diagnostics",
        ))
        if diagnostics - allowed:
            raise PolicyError("independent diagnostics must be locally allowed capabilities")
        return cls(allowed, MappingProxyType(limits), diagnostics)
