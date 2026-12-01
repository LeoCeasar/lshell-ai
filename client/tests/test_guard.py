"""Non-privileged guard validation and output limits."""

import os
from pathlib import Path

import pytest

from dss_client.native_guard.runner import Capture, Guard, capture_fixed
from dss_client.policy.snapshot import Snapshot
from dss_shared.canonical import canonical_bytes
from dss_shared.protocol import Request


def fixed_snapshot(*, mode="standalone", online=False, argv=None):
    return Snapshot.from_bytes(canonical_bytes({
        "mode": mode, "generation": 7, "rules": {"system.uptime": {
            "decision": "allow", "reason": "allowed_by_policy", "requires_online": online,
            "route": {"backend": "local_guard", "argv": argv or ["/usr/bin/printf", "safe"]},
            "constraints": {"max_output_bytes": 4, "timeout_seconds": 1},
            "parameters": {},
        }},
    }))


def test_guard_never_uses_caller_arguments_requires_audit_and_checks_mode():
    calls = []
    records = []

    def run(argv, *, max_output, timeout):
        calls.append((argv, max_output, timeout))
        return Capture(0, "safe", "", False, False)

    reader = lambda: fixed_snapshot()
    guard = Guard(reader, run=run, audit=records.append)
    assert guard(Request("system.uptime", {"argument": "other"})).code == "INVALID_PARAMETERS"
    assert guard(Request("other.operation", {})).code == "POLICY_DENIED"
    assert Guard(lambda: fixed_snapshot(online=True), run=run, audit=records.append)(
        Request("system.uptime", {}),
    ).code == "POLICY_UNAVAILABLE"
    with pytest.raises(ValueError, match="requires a lease stamp"):
        fixed_snapshot(mode="managed")
    assert Guard(reader, run=run)(Request("system.uptime", {})).code == "AUDIT_UNAVAILABLE"
    assert not calls and not records
    assert guard(Request("system.uptime", {})).result["stdout"] == "safe"
    assert calls == [(("/usr/bin/printf", "safe"), 4, 1)]
    assert records[0].generation == 7 and records[0].uid == os.geteuid()


@pytest.mark.skipif(os.geteuid() == 0, reason="guard must not run as root")
def test_real_guard_enforces_total_output_and_kills_on_timeout():
    result = capture_fixed(("/usr/bin/printf", "abcdefghij"), max_output=4, timeout=2)
    assert result.stdout == "abcd" and not result.stderr and result.truncated
    sleep = str(Path("/bin/sleep").resolve())
    result = capture_fixed((sleep, "3"), max_output=128, timeout=0.05)
    assert result.timed_out and result.exit_code != 0


def test_snapshot_rejects_inconsistent_route_and_decision():
    with pytest.raises(ValueError):
        Snapshot.from_bytes(canonical_bytes({
            "mode": "standalone", "generation": 7, "rules": {"system.uptime": {
                "decision": "deny", "reason": "policy_denied", "requires_online": False,
                "route": {"backend": "local_guard", "argv": ["/usr/bin/printf", "safe"]},
                "constraints": {}, "parameters": {},
            }},
        }))


def test_active_snapshot_cannot_reintroduce_a_hard_deny():
    with pytest.raises(ValueError, match="product prohibition"):
        Snapshot.from_bytes(canonical_bytes({
            "mode": "standalone", "generation": 7, "rules": {"shell.root": {
                "decision": "allow", "reason": "allowed_by_policy", "requires_online": False,
                "route": {"backend": "broker", "handler": "shell.root"},
                "constraints": {}, "parameters": {},
            }},
        }))


def test_diagnostics_require_local_opt_in_to_a_reviewed_guard_query():
    from dss_client.policy.diagnostics import build_diagnostics
    from dss_client.policy.registry import Registry
    from dss_shared.policy import Boundary, PolicyError, PolicyTable

    operation = "system.uptime"
    registry = Registry.from_data({"version": 2, "available": {
        operation: {"routes": [{"backend": "local_guard", "argv": ["/usr/bin/uptime"]}],
                    "constraints": ["timeout_seconds", "max_output_bytes"]},
        "docker.logs": {"routes": [{"backend": "broker", "handler": "docker.logs"}]},
    }})
    data = {"version": 2, "allowed_capabilities": [operation, "docker.logs"]}
    assert build_diagnostics(registry, Boundary.from_data(data), None) == {}
    with pytest.raises(PolicyError, match="locally allowed"):
        Boundary.from_data({**data, "independent_diagnostics": ["gpu.status"]})
    with pytest.raises(PolicyError, match="reviewed fixed Guard"):
        build_diagnostics(registry, Boundary.from_data({**data, "independent_diagnostics": ["docker.logs"]}), None)
    approved = {**data, "independent_diagnostics": [operation], "constraints": {operation: {"timeout_seconds": 3}}}
    rules = build_diagnostics(registry, Boundary.from_data(approved), None)
    rule = rules[operation]
    assert rule.constraints.as_data() == {"timeout_seconds": 3, "max_output_bytes": 65536}
    for override in ({"decision": "deny"}, {"decision": "restrict", "requires_online": True}):
        overrides = PolicyTable.from_data({"version": 2, "default_action": "deny", "permissions": {operation: override}})
        assert build_diagnostics(registry, Boundary.from_data(approved), overrides) == {}


def test_diagnostic_artifact_rejects_wrong_generation_command_and_limits():
    from dss_client.policy.diagnostics import DiagnosticPolicy
    from dss_shared.policy import PolicyError

    operation = "system.uptime"
    rule = {"decision": "restrict", "route": {"backend": "local_guard", "argv": ["/usr/bin/uptime"]},
            "constraints": {"timeout_seconds": 5, "max_output_bytes": 65536}, "parameters": {},
            "requires_online": False, "reason": "independent_diagnostic"}

    def artifact(changes):
        return canonical_bytes({"generation": 17, "rules": {operation: {**rule, **changes}}})

    assert operation in DiagnosticPolicy.from_bytes(artifact({}), 17).rules
    with pytest.raises(PolicyError, match="generation mismatch"):
        DiagnosticPolicy.from_bytes(artifact({}), 18)
    for changes in ({"route": {"backend": "local_guard", "argv": ["/usr/bin/date"]}},
                    {"constraints": {"timeout_seconds": 5, "max_output_bytes": 65537}}, {"requires_online": True}):
        with pytest.raises(PolicyError):
            DiagnosticPolicy.from_bytes(artifact(changes), 17)


@pytest.mark.parametrize("backend", ("guard", "broker"))
def test_managed_read_rechecks_lease_after_acquiring_execution_slot(backend):
    from contextlib import contextmanager
    from types import SimpleNamespace

    from dss_client.authorization.disabled import DisabledProvider
    from dss_client.broker.dispatch import Handler, UserDispatcher
    from dss_client.broker.socket_server import Peer

    operation = "system.uptime"
    calls = []
    available = True

    @contextmanager
    def hold():
        nonlocal available
        available = False
        yield

    rules = fixed_snapshot().rules
    if backend == "broker":
        rule = {**rules[operation].as_data(), "route": {"backend": "broker", "handler": operation}}
        rules = Snapshot.from_bytes(canonical_bytes({"mode": "standalone", "generation": 7, "rules": {operation: rule}})).rules
    current = Snapshot("managed", 7, rules, SimpleNamespace(valid_now=lambda: available))
    slots = lambda _uid: SimpleNamespace(hold=hold)
    request = Request(operation, {})
    if backend == "guard":
        service = Guard(lambda: current, run=lambda *_a, **_k: calls.append(1) or Capture(0, "safe", "", False, False),
                        audit=lambda _record: None, slots=slots)
        reply = service(request)
    else:
        service = UserDispatcher(lambda: current, DisabledProvider(), {operation: Handler(
            lambda *_a: calls.append(1) or {}, frozenset({"max_output_bytes", "timeout_seconds"}),
        )}, slots=slots)
        reply = service(Peer(13, 1234, 1234), request)
    assert reply.code == "POLICY_UNAVAILABLE" and calls == []
