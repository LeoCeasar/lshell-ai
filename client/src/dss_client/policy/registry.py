"""Validate product-owned capability declarations and supported dispatch routes."""

from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
import posixpath
import re
from types import MappingProxyType

from dss_shared.parameters import NO_PARAMETERS, Parameters
from dss_shared.policy import (
    Backend, CONSTRAINT_NAMES, PRODUCT_HARD_DENY, PolicyError, SCOPES, check_schema_version, parsed_enum,
    require_fields, require_operation, unique_sequence,
)


_FIXED_TOKEN = re.compile(r"[A-Za-z0-9_./=:+-]+")


class Implementation(str, Enum):
    AVAILABLE = "available"
    PLANNED = "planned"
    UNSUPPORTED = "unsupported"
    HARD_DENY = "hard_deny"


@dataclass(frozen=True)
class Route:
    backend: Backend
    argv: tuple[str, ...] = ()
    handler: str | None = None

    @classmethod
    def from_data(cls, operation, value):
        require_fields(value, {"backend"}, {"argv", "handler"})
        backend = parsed_enum(Backend, value["backend"], "backend")
        if "argv" in value and "handler" in value:
            raise PolicyError("route uses either a fixed command or a handler")
        if "handler" in value:
            if backend is Backend.NATIVE or value["handler"] != operation:
                raise PolicyError("invalid route handler")
            return cls(backend, handler=operation)
        raw_argv = value.get("argv")
        if (
            backend is Backend.BROKER or not isinstance(raw_argv, (list, tuple)) or not raw_argv
            or any(not isinstance(arg, str) or len(arg) > 256 or not _FIXED_TOKEN.fullmatch(arg)
                   for arg in raw_argv)
        ):
            raise PolicyError("invalid fixed argv")
        argv = tuple(raw_argv)
        if not argv[0].startswith("/") or argv[0] in ("/", "//") or posixpath.normpath(argv[0]) != argv[0]:
            raise PolicyError("fixed executable must be a normalized absolute path")
        if backend is Backend.NATIVE and len(argv) < 2:
            raise PolicyError("lshell cannot make a bare program a fixed zero-argument rule")
        return cls(backend, argv)

    def as_data(self):
        data = {"backend": self.backend.value}
        if self.handler is not None:
            data["handler"] = self.handler
        if self.argv:
            data["argv"] = list(self.argv)
        return data


@dataclass(frozen=True)
class Capability:
    implementation: Implementation
    routes: tuple[Route, ...] = ()
    constraints: frozenset[str] = frozenset()
    required_scope: frozenset[str] = frozenset()
    changes_state: bool = False
    parameters: Parameters = NO_PARAMETERS

    @classmethod
    def available_from_data(cls, operation, value):
        require_fields(value, {"routes"}, {"constraints", "required_scope", "changes_state", "parameters"})
        items = value["routes"]
        if not isinstance(items, (list, tuple)) or not items:
            raise PolicyError("an available capability requires a route")
        routes = tuple(Route.from_data(operation, item) for item in items)
        if len(routes) != len({route.backend for route in routes}):
            raise PolicyError("duplicate capability backend")
        constraints = frozenset(unique_sequence(value.get("constraints", ()), "constraints"))
        required = frozenset(unique_sequence(value.get("required_scope", ()), "required scope"))
        if constraints - CONSTRAINT_NAMES or required - (SCOPES & constraints):
            raise PolicyError("incompatible constraint declaration")
        changes_state = value.get("changes_state", False)
        if type(changes_state) is not bool or (
            changes_state and any(route.backend is not Backend.BROKER for route in routes)
        ):
            raise PolicyError("state changes require the Broker")
        parameters = Parameters.from_data(value.get("parameters", {}))
        if parameters.fields and any(route.argv for route in routes):
            raise PolicyError("fixed argv cannot accept caller parameters")
        return cls(Implementation.AVAILABLE, routes, constraints, required, changes_state, parameters)


@dataclass(frozen=True)
class Registry:
    capabilities: Mapping[str, Capability]

    @classmethod
    def from_data(cls, data):
        require_fields(data, {"version", "available"}, {"planned", "unsupported", "hard_deny"})
        check_schema_version(data["version"])
        available = data["available"]
        if not isinstance(available, Mapping):
            raise PolicyError("available capabilities must be a mapping")
        capabilities = {name: Capability(Implementation.HARD_DENY) for name in PRODUCT_HARD_DENY}

        def add(name, capability):
            require_operation(name)
            if name in capabilities:
                raise PolicyError(f"duplicate or product-prohibited capability: {name}")
            capabilities[name] = capability

        for name in unique_sequence(data.get("hard_deny", ()), "hard deny"):
            if name not in PRODUCT_HARD_DENY:
                add(name, Capability(Implementation.HARD_DENY))
        for name in unique_sequence(data.get("planned", ()), "planned capabilities"):
            add(name, Capability(Implementation.PLANNED))
        for name in unique_sequence(data.get("unsupported", ()), "unsupported capabilities"):
            add(name, Capability(Implementation.UNSUPPORTED))
        for name, declaration in available.items():
            add(name, Capability.available_from_data(name, declaration))
        return cls(MappingProxyType(capabilities))
