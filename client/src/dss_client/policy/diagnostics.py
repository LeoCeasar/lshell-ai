"""Local-only diagnostic rules authorized independently of a center lease."""

from collections.abc import Mapping
from dataclasses import dataclass, replace
from types import MappingProxyType

from dss_shared.canonical import CanonicalError, decode_canonical
from dss_shared.policy import Backend, Constraints, Decision, PolicyError, PolicyTable, require_fields

from .merge import build_effective_policy
from .registry import Implementation
from .snapshot import ACTIVATED_DIAGNOSTICS, _parse_rule, read_approved_artifact


_LIMITS = Constraints({"timeout_seconds": 5, "max_output_bytes": 65536})


def _reviewed_commands():
    from dss_client.handlers.system import SYSTEM_COMMANDS

    return SYSTEM_COMMANDS


def build_diagnostics(registry, boundary, overrides):
    selected = boundary.independent_diagnostics
    if not selected:
        return {}
    commands = _reviewed_commands()
    for operation in sorted(selected):
        entry = registry.capabilities.get(operation)
        if (operation not in commands or entry is None or entry.implementation is not Implementation.AVAILABLE
                or entry.changes_state or entry.parameters.fields
                or not any(route.backend is Backend.LOCAL_GUARD and route.argv == commands[operation] for route in entry.routes)):
            raise PolicyError(f"independent diagnostic requires a reviewed fixed Guard query: {operation}")
    table = PolicyTable.from_data({"version": 2, "default_action": "deny",
                                  "permissions": {op: {"decision": "restrict"} for op in selected}})
    effective = build_effective_policy(registry, boundary, table, overrides=overrides, deny_unavailable_routes=True)
    result = {}
    for operation in sorted(selected):
        rule = effective[operation]
        if (rule.decision is Decision.RESTRICT and rule.route is not None and not rule.requires_online
                and rule.route.backend is Backend.LOCAL_GUARD and rule.route.argv == commands[operation]
                and not (rule.constraints.values.keys() - _LIMITS.values.keys())):
            result[operation] = replace(rule, constraints=rule.constraints.intersect(_LIMITS), reason="independent_diagnostic")
    return result


@dataclass(frozen=True)
class DiagnosticPolicy:
    generation: int
    rules: Mapping

    @classmethod
    def from_bytes(cls, payload, generation):
        try:
            data = decode_canonical(payload)
        except CanonicalError as error:
            raise PolicyError("invalid independent diagnostics") from error
        require_fields(data, {"generation", "rules"})
        if type(generation) is not int or type(data["generation"]) is not int or data["generation"] != generation:
            raise PolicyError("independent diagnostics generation mismatch")
        raw = data["rules"]
        commands = _reviewed_commands()
        if not isinstance(raw, Mapping) or not raw or raw.keys() - commands.keys():
            raise PolicyError("independent diagnostics must be reviewed fixed queries")
        parsed = {}
        for operation, entry in raw.items():
            rule = _parse_rule(operation, entry)
            if (rule.decision is not Decision.RESTRICT or rule.route is None or rule.route.backend is not Backend.LOCAL_GUARD
                    or rule.route.argv != commands[operation] or rule.requires_online or rule.parameters.fields
                    or rule.constraints.values.keys() != _LIMITS.values.keys()
                    or rule.constraints.intersect(_LIMITS) != rule.constraints):
                raise PolicyError("invalid independent diagnostic rule")
            parsed[operation] = rule
        return cls(generation, MappingProxyType(parsed))


def load_activated_diagnostics():
    payload, manifest = read_approved_artifact(ACTIVATED_DIAGNOSTICS)
    return DiagnosticPolicy.from_bytes(payload, manifest["generation"])
