"""Compile policy layers to an immutable fail-closed dispatch table."""

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType

from dss_shared.parameters import NO_PARAMETERS, Parameters
from dss_shared.policy import (
    Backend, Boundary, CapabilityBoundary, Constraints, Decision, EMPTY_CONSTRAINTS,
    PolicyError, PolicyTable, SCOPES, strictest,
)

from .registry import Implementation, Registry, Route


@dataclass(frozen=True)
class EffectiveRule:
    decision: Decision
    constraints: Constraints = EMPTY_CONSTRAINTS
    route: Route | None = None
    requires_online: bool = False
    reason: str = "allowed_by_policy"
    parameters: Parameters = NO_PARAMETERS

    def as_data(self):
        return {
            "decision": self.decision.value,
            "constraints": self.constraints.as_data(),
            "route": self.route.as_data() if self.route else None,
            "requires_online": self.requires_online,
            "reason": self.reason,
            "parameters": self.parameters.as_data(),
        }


@dataclass(frozen=True)
class EffectivePolicy(Mapping):
    mode: str
    rules: Mapping

    def __getitem__(self, key):
        return self.rules[key]

    def __iter__(self):
        return iter(self.rules)

    def __len__(self):
        return len(self.rules)


def _validate_table(registry, table):
    if table is None:
        return
    for name, rule in table.rules.items():
        capability = registry.capabilities.get(name)
        if capability is None:
            raise PolicyError(f"unknown capability: {name}")
        if capability.implementation is not Implementation.AVAILABLE and rule.decision is not Decision.DENY:
            raise PolicyError(f"capability is unavailable: {name}")
        if rule.constraints.values.keys() - capability.constraints:
            raise PolicyError(f"incompatible constraints: {name}")


def _select_route(capability, decision, constraint, boundary, online, native_enabled):
    for route in capability.routes:
        backend = route.backend
        if boundary.allowed_backends is not None and backend not in boundary.allowed_backends:
            continue
        if decision is Decision.APPROVAL and backend is not Backend.BROKER:
            continue
        if backend is Backend.NATIVE and (
            not native_enabled or decision is not Decision.ALLOW or constraint.values or online
        ):
            continue
        return route
    raise PolicyError("no supported backend for effective policy")


def build_effective_policy(
    registry: Registry,
    boundary: Boundary,
    defaults: PolicyTable,
    *,
    mode: str = "standalone",
    local: PolicyTable | None = None,
    managed: PolicyTable | None = None,
    overrides: PolicyTable | None = None,
    native_enabled: bool = False,
    deny_unavailable_routes: bool = False,
):
    """Merge configuration already authenticated by its caller.

    A caller may supply a managed table only after confirming signature, binding,
    version and validity. Pass None when that policy is missing or expired. Native
    dispatch is opt-in after platform verification and requires no center lease here.
    """
    if mode not in ("standalone", "managed") or (mode == "standalone" and managed is not None):
        raise PolicyError("incompatible operating mode and policy")
    if type(native_enabled) is not bool or boundary.allowed_capabilities - registry.capabilities.keys():
        raise PolicyError("invalid platform flag or unknown local capability")
    selected = local if mode == "standalone" else managed
    for table in (defaults, selected, overrides):
        _validate_table(registry, table)
    for name, limit in boundary.limits.items():
        if limit.constraints.values.keys() - registry.capabilities[name].constraints:
            raise PolicyError(f"incompatible boundary constraints: {name}")

    inherit = mode == "standalone"
    if mode == "managed" and managed is not None and managed.baseline is not None:
        if managed.baseline != defaults.revision:
            raise PolicyError("managed policy baseline does not match this product")
        inherit = True
    rules = {}
    for name, capability in registry.capabilities.items():
        if capability.implementation is Implementation.HARD_DENY:
            rules[name] = EffectiveRule(Decision.HARD_DENY, reason="product_prohibited")
            continue
        if capability.implementation is not Implementation.AVAILABLE:
            rules[name] = EffectiveRule(Decision.DENY, reason="capability_unavailable")
            continue
        if name not in boundary.allowed_capabilities:
            rules[name] = EffectiveRule(Decision.DENY, reason="outside_local_boundary")
            continue
        product = defaults.rules.get(name) if inherit else None
        explicit = selected.rules.get(name) if selected is not None else None
        chosen = explicit or product
        if chosen is None:
            rules[name] = EffectiveRule(Decision.DENY, reason="no_active_rule")
            continue

        limit = boundary.limits.get(name, CapabilityBoundary())
        decision = strictest(chosen.decision, limit.minimum_decision)
        if capability.changes_state:
            decision = strictest(decision, Decision.APPROVAL)
        constraints = chosen.constraints
        online = chosen.requires_online or limit.requires_online
        if explicit is not None and product is not None:
            constraints = constraints.overlay_defaults(product.constraints)
            online = online or product.requires_online
        constraints = constraints.intersect(limit.constraints)
        tightening = overrides.rules.get(name) if overrides is not None else None
        if tightening is not None:
            decision = strictest(decision, tightening.decision)
            constraints = constraints.intersect(tightening.constraints)
            online = online or tightening.requires_online
        if decision is Decision.DENY:
            rules[name] = EffectiveRule(decision, reason="policy_denied")
            continue
        if (
            any(not limit.constraints.values.get(key) for key in capability.required_scope)
            or any(key in SCOPES and not scope for key, scope in constraints.values.items())
        ):
            rules[name] = EffectiveRule(Decision.DENY, reason="missing_resource_scope")
            continue
        try:
            route = _select_route(capability, decision, constraints, limit, online, native_enabled and mode == "standalone")
        except PolicyError:
            if not deny_unavailable_routes:
                raise
            rules[name] = EffectiveRule(Decision.DENY, reason="restored_route_changed")
            continue
        rules[name] = EffectiveRule(
            decision, constraints, route, online, parameters=capability.parameters,
        )
    return EffectivePolicy(mode, MappingProxyType(rules))
