"""Render one effective policy into versioned candidate artifacts."""

from collections.abc import Mapping
from dataclasses import dataclass
import hashlib

from dss_shared.canonical import MAX_EXACT_INTEGER, canonical_bytes
from dss_shared.policy import Backend, Decision, PolicyError

from .merge import EffectivePolicy, EffectiveRule
from .snapshot import ACTIVATED_DIAGNOSTICS, ManagedStamp


DSSCTL_ENTRY = "/opt/dss/bin/dssctl"


@dataclass(frozen=True)
class CompiledPolicy:
    generation: int
    effective: bytes
    guard: bytes
    lshell: str
    health_config_digest: str | None = None
    diagnostics: bytes | None = None

    def artifacts(self):
        files = {
            "effective.json": self.effective,
            "guard.json": self.guard,
            "lshell.conf": self.lshell.encode("utf-8"),
        }
        if self.diagnostics is not None:
            files[ACTIVATED_DIAGNOSTICS.name] = self.diagnostics
        return files


def compile_policy(
    rules: Mapping[str, EffectiveRule], *, generation: int, cli_enabled: bool = False,
    health_config: bytes | None = None, managed: ManagedStamp | None = None, diagnostics=None,
) -> CompiledPolicy:
    """Generate only tested literal native allow rules, with identical SSH rules."""
    if type(generation) is not int or not 1 <= generation <= MAX_EXACT_INTEGER:
        raise PolicyError("invalid policy generation")
    if type(cli_enabled) is not bool:
        raise PolicyError("invalid fixed CLI entry selection")
    if health_config is not None and (not isinstance(health_config, bytes) or len(health_config) > 65536):
        raise PolicyError("invalid health configuration artifact")
    mode = rules.mode if isinstance(rules, EffectivePolicy) else "standalone"
    if (mode == "managed") != (managed is not None) or (managed is not None and not isinstance(managed, ManagedStamp)):
        raise PolicyError("managed policy compilation requires a lease stamp")
    if diagnostics and managed is None:
        raise PolicyError("independent diagnostics require Managed mode")
    native = {}
    guard_rules = {}
    for operation, rule in rules.items():
        if rule.route is None:
            if rule.decision not in (Decision.DENY, Decision.HARD_DENY):
                raise PolicyError("allowed capability requires a backend")
            continue
        if rule.decision in (Decision.DENY, Decision.HARD_DENY):
            raise PolicyError("denied capability cannot have an execution route")
        if rule.route.backend is Backend.LOCAL_GUARD:
            guard_rules[operation] = rule.as_data()
        if rule.route.backend is Backend.NATIVE:
            if (managed is not None or rule.decision is not Decision.ALLOW or rule.requires_online
                    or rule.constraints.values or rule.parameters.fields or len(rule.route.argv) < 2):
                raise PolicyError("native route requires a verified fixed local allow rule")
            command = " ".join(rule.route.argv)
            if command in native:
                raise PolicyError("conflicting native command paths")
            native[command] = operation
    commands = repr(sorted([*native, *([DSSCTL_ENTRY] if cli_enabled else [])]))
    forbidden = repr([";", "&", "|", "`", ">", "<", "$(", "${"])
    lshell = (
        f"# DSS generation {generation}\n[devops]\n"
        f"allowed : {commands}\noverssh : {commands}\n"
        f"forbidden : {forbidden}\n"
        "aliases : {}\nenv_vars : {}\nenv_vars_files : []\nenv_path : ''\n"
        "allowed_cmd_path : []\nallowed_shell_escape : []\n"
        "login_script : 0\nsudo_commands : []\npolicy_commands : 0\nwinscp : 0\n"
        "strict : 1\nwarning_counter : 2\nscp : 0\nsftp : 0\n"
    )
    metadata = {"mode": mode, "generation": generation}
    if managed is not None:
        metadata["managed"] = managed.as_data()
    effective = canonical_bytes({**metadata, "rules": {name: rule.as_data() for name, rule in rules.items()}})
    guard = canonical_bytes({**metadata, "rules": guard_rules})
    config_hash = hashlib.sha256(health_config).hexdigest() if health_config is not None else None
    local = (canonical_bytes({"generation": generation, "rules": {name: rule.as_data() for name, rule in diagnostics.items()}})
             if diagnostics else None)
    return CompiledPolicy(generation, effective, guard, lshell, config_hash, local)
