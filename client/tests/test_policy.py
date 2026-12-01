"""Policy decisions and generated rules at the T02 boundary."""

import json
from pathlib import Path

import pytest

from dss_client.policy.compiler import compile_policy
from dss_client.policy.config import load_yaml
from dss_client.policy.merge import build_effective_policy
from dss_client.policy.registry import Registry
from dss_shared.policy import Backend, Boundary, Decision, PolicyError, PolicyTable


@pytest.fixture
def registry():
    return Registry.from_data({
        "version": 2,
        "hard_deny": ["shell.root"],
        "planned": ["gpu.reset"],
        "available": {
            "system.disk_usage": {"routes": [
                {"backend": "native", "argv": ["/usr/bin/df", "-h"]},
                {"backend": "local_guard", "argv": ["/usr/bin/df", "-h"]},
            ]},
            "gpu.status": {"routes": [
                {"backend": "native", "argv": ["/usr/bin/nvidia-smi", "-q"]},
            ]},
            "docker.logs": {
                "routes": [{"backend": "broker", "handler": "docker.logs"}],
                "constraints": ["containers", "max_lines"], "required_scope": ["containers"],
                "parameters": {
                    "container": {"type": "text", "max_length": 128},
                    "tail": {"type": "integer", "min": 1, "max": 2000, "required": False},
                },
            },
            "docker.restart": {
                "routes": [{"backend": "broker", "handler": "docker.restart"}],
                "constraints": ["containers", "cooldown_seconds"], "required_scope": ["containers"],
                "changes_state": True,
            },
        },
    })


def table(rules, *, revision=None, baseline=None):
    result = {"version": 2, "default_action": "deny", "permissions": rules}
    if revision:
        result["revision"] = revision
    if baseline:
        result["baseline"] = baseline
    return PolicyTable.from_data(result)


def boundary(*names, constraints=None):
    return Boundary.from_data({
        "version": 2, "allowed_capabilities": list(names), "constraints": constraints or {},
    })


def test_merge_takes_intersection_minimum_limit_and_stricter_cooldown(registry):
    local = table({
        "docker.logs": {"decision": "restrict", "constraints": {
            "containers": ["alpha", "gamma"], "max_lines": 1000,
        }},
        "docker.restart": {"decision": "allow", "constraints": {
            "containers": ["alpha"], "cooldown_seconds": 5,
        }},
    })
    local_boundary = boundary(
        "docker.logs", "docker.restart",
        constraints={
            "docker.logs": {"containers": ["alpha", "beta"], "max_lines": 200},
            "docker.restart": {
                "containers": ["alpha"], "cooldown_seconds": 1800, "minimum_decision": "approval",
            },
        },
    )
    effective = build_effective_policy(registry, local_boundary, table({}), local=local)
    assert effective["docker.logs"].constraints.as_data() == {
        "containers": ["alpha"], "max_lines": 200,
    }
    assert effective["docker.restart"].decision == Decision.APPROVAL
    assert effective["docker.restart"].constraints.as_data()["cooldown_seconds"] == 1800


def test_empty_or_missing_scope_cannot_open_a_resource(registry):
    for allowed in ([], ["other"]):
        effective = build_effective_policy(
            registry, boundary("docker.logs", constraints={"docker.logs": {"containers": allowed}}),
            table({}), local=table({"docker.logs": {
                "decision": "restrict", "constraints": {"containers": ["alpha"]},
            }}),
        )
        assert effective["docker.logs"].decision is Decision.DENY
    missing = build_effective_policy(
        registry, boundary("docker.logs"), table({}),
        local=table({"docker.logs": {"decision": "allow"}}),
    )
    assert missing["docker.logs"].reason == "missing_resource_scope"


@pytest.mark.parametrize("name", ["gpu.reset", "shell.root", "other.unknown"])
def test_inactive_capability_cannot_be_opened(registry, name):
    with pytest.raises(PolicyError):
        build_effective_policy(
            registry, boundary(name), table({}), local=table({name: {"decision": "allow"}}),
        )


def test_operation_parameter_schema_rejects_unexpected_or_wrong_types(registry):
    schema = registry.capabilities["docker.logs"].parameters
    assert dict(schema.validate({"tail": 10, "container": "alpha"})) == {
        "tail": 10, "container": "alpha",
    }
    for data in (
        {"tail": 10}, {"container": "alpha", "tail": True},
        {"container": "alpha", "tail": 2001}, {"container": "alpha", "extra": False},
    ):
        with pytest.raises(PolicyError):
            schema.validate(data)


def test_explicit_empty_parameter_choices_do_not_mean_all_choices():
    from dss_shared.parameters import Parameters

    with pytest.raises(PolicyError, match="choices"):
        Parameters.from_data({"mode": {"type": "text", "choices": []}})


def test_standalone_explicit_override_of_business_deny_and_native_disabled_by_default(registry):
    defaults = table({"system.disk_usage": {"decision": "deny"}})
    local = table({"system.disk_usage": {"decision": "allow"}})
    effective = build_effective_policy(registry, boundary("system.disk_usage"), defaults, local=local)
    assert effective["system.disk_usage"].route.backend is Backend.LOCAL_GUARD
    assert "df" not in compile_policy(effective, generation=2).lshell


def test_native_only_capability_cannot_be_edited_to_approval(registry):
    with pytest.raises(PolicyError, match="backend"):
        build_effective_policy(
            registry, boundary("gpu.status"), table({}),
            local=table({"gpu.status": {"decision": "approval"}}), native_enabled=True,
        )


def test_managed_native_only_allow_is_rejected_by_merge_and_compiler(registry):
    from dss_client.policy.merge import EffectivePolicy
    from dss_client.policy.snapshot import ManagedStamp

    allow = table({"gpu.status": {"decision": "allow"}})
    local_boundary = boundary("gpu.status")
    with pytest.raises(PolicyError, match="backend"):
        build_effective_policy(registry, local_boundary, table({}), mode="managed", managed=allow, native_enabled=True)

    standalone = build_effective_policy(registry, local_boundary, table({}), local=allow, native_enabled=True)
    assert "/usr/bin/nvidia-smi -q" in compile_policy(standalone, generation=1).lshell
    stamp = ManagedStamp.from_data({
        "serial": "a" * 32, "binding_generation": 1, "policy_version": 2, "policy_digest": "b" * 64,
        "issued_at": 1, "expires_at": 60, "boot_id": "ba8b2e51-30d8-4134-96cd-1b7923f123e3", "deadline_ms": 60000,
    })
    with pytest.raises(PolicyError, match="native route requires a verified fixed local allow rule"):
        compile_policy(EffectivePolicy("managed", standalone.rules), generation=2, managed=stamp)


def test_managed_never_falls_back_and_requires_matching_named_baseline(registry):
    local_boundary = boundary("system.disk_usage")
    local = table({"system.disk_usage": {"decision": "allow"}})
    product = table({"system.disk_usage": {"decision": "allow"}}, revision="product-a")
    for managed in (None, table({})):
        effective = build_effective_policy(
            registry, local_boundary, product, mode="managed", local=local, managed=managed,
        )
        assert effective["system.disk_usage"].decision is Decision.DENY
    with pytest.raises(PolicyError, match="baseline"):
        build_effective_policy(
            registry, local_boundary, product, mode="managed", managed=table({}, baseline="older"),
        )
    inherited = build_effective_policy(
        registry, local_boundary, product, mode="managed", managed=table({}, baseline="product-a"),
    )
    assert inherited["system.disk_usage"].decision is Decision.ALLOW
    overridden = build_effective_policy(
        registry, local_boundary, product, mode="managed", managed=table({}, baseline="product-a"),
        overrides=table({"system.disk_usage": {"decision": "deny"}}),
    )
    assert overridden["system.disk_usage"].decision is Decision.DENY


def test_compilation_uses_same_generation_and_never_natively_emits_approval(registry):
    effective = build_effective_policy(
        registry, boundary(
            "system.disk_usage", "docker.restart",
            constraints={"docker.restart": {"containers": ["alpha"]}},
        ),
        table({}), native_enabled=True,
        local=table({
            "system.disk_usage": {"decision": "allow"},
            "docker.restart": {"decision": "approval", "constraints": {"containers": ["alpha"]}},
        }),
    )
    compiled = compile_policy(effective, generation=7)
    assert "allowed : ['/usr/bin/df -h']\noverssh : ['/usr/bin/df -h']" in compiled.lshell
    assert json.loads(compiled.guard)["generation"] == json.loads(compiled.effective)["generation"] == 7
    assert "docker" not in compiled.lshell
    assert json.loads(compiled.effective)["rules"]["docker.restart"]["decision"] == "approval"


@pytest.mark.parametrize(
    "text",
    [
        "version: 2\nversion: 2\n",
        "version: 2\npermissions: &a {}\nbad: *a\n",
        "---\nversion: 2\n---\nversion: 2\n",
        "false: denied\n",
    ],
)
def test_yaml_rejects_duplicate_keys_aliases_multi_documents_and_nonstring_keys(text):
    with pytest.raises(PolicyError):
        load_yaml(text)


def test_production_candidate_keeps_unverified_capabilities_closed():
    config_dir = Path(__file__).parents[1] / "configs"
    registry = Registry.from_data(load_yaml((config_dir / "capabilities.yaml").read_text()))
    defaults = PolicyTable.from_data(load_yaml((config_dir / "default-policy.yaml").read_text()))
    effective = build_effective_policy(
        registry, boundary("system.disk_usage", "gpu.status", "shell.root"), defaults,
    )
    assert len(effective) == 80
    assert effective["shell.root"].decision is Decision.HARD_DENY
    assert all(rule.route is None for rule in effective.values())


def test_native_cannot_compile_an_implicit_zero_argument_command():
    with pytest.raises(PolicyError, match="zero-argument"):
        Registry.from_data({
            "version": 2,
            "available": {"system.uptime": {
                "routes": [{"backend": "native", "argv": ["/usr/bin/uptime"]}],
            }},
        })


def test_product_hard_deny_is_independent_of_the_registry_file():
    with pytest.raises(PolicyError, match="product-prohibited"):
        Registry.from_data({
            "version": 2,
            "available": {"shell.root": {
                "routes": [{"backend": "broker", "handler": "shell.root"}],
            }},
        })


def test_compiler_explicitly_clears_inherited_authority():
    conf = compile_policy({}, generation=1).lshell
    for declaration in (
        "allowed_cmd_path : []", "allowed_shell_escape : []", "aliases : {}",
        "env_vars_files : []", "login_script : 0", "winscp : 0",
    ):
        assert declaration in conf
