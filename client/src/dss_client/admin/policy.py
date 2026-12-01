"""Local policy drafts, verified publication, and rollback for administrators."""

from collections.abc import Mapping
from datetime import datetime, timezone
import json
import logging
import os
from pathlib import Path
import re
import shlex
import sqlite3

from dss_shared.canonical import canonical_bytes, decode_canonical
from dss_shared.policy import Backend, Boundary, Decision, PolicyError, PolicyTable, Rule, check_schema_version, require_fields, strictest

from dss_client.authorization.bindings import BindingStore
from dss_client.policy.activation import PolicyActivation, replace_protected_file, validate_candidate
from dss_client.policy.compiler import DSSCTL_ENTRY, compile_policy
from dss_client.policy.config import MAX_CONFIG_BYTES, load_yaml
from dss_client.policy.diagnostics import build_diagnostics
from dss_client.policy.gate import standalone_admission_ticket
from dss_client.policy.merge import build_effective_policy
from dss_client.policy.publisher import CandidateStore, _digest
from dss_client.policy.registry import Registry
from dss_client.policy.snapshot import read_approved_manifest, read_protected_file, require_root_directories
from dss_client.shell.sessions import require_executable


_DENIED = (Decision.DENY, Decision.HARD_DENY)
_EMPTY_POLICY = {"version": 2, "default_action": "deny", "permissions": {}}
_NO_LOCAL_LIMIT = Rule.from_data({"decision": "allow"})
_MAX_RECORD = 8 * 1024 * 1024
_LOG = logging.getLogger(__name__)


def _login_uid():
    try:
        uid = int(Path("/proc/self/loginuid").read_text(encoding="ascii"))
    except (OSError, ValueError):
        return None
    return uid if 0 <= uid < (1 << 32) - 1 else None


def _yaml(path):
    return load_yaml(read_protected_file(path, MAX_CONFIG_BYTES).decode("utf-8"))


def _optional_yaml(path, fallback):
    return _yaml(path) if os.path.lexists(path) else fallback


def _wider(old, new):
    if new is None or new.decision in _DENIED:
        return False
    return (old is None or old.decision in _DENIED or strictest(old.decision, new.decision) != new.decision
            or old.route != new.route or old.parameters != new.parameters
            or (old.requires_online and not new.requires_online)
            or old.constraints.intersect(new.constraints).values != new.constraints.values)


def _rule_changes(old, new):
    return {name: {"old": old[name].as_data() if name in old else None,
                   "new": new[name].as_data() if name in new else None}
            for name in sorted(old.keys() | new.keys()) if old.get(name) != new.get(name)}


class PolicyAdministrator:
    def __init__(self, *, config=Path("/etc/dss"), product=Path("/opt/dss/share/dss"), activation=None):
        self.config = config
        self.product = product
        self.activation = activation or PolicyActivation()
        self.draft_path = config / "policy.yaml"
        self.overrides_path = config / "local-overrides.yaml"
        self.history_path = self.activation.state / "history"

    def _product_inputs(self):
        return _yaml(self.product / "capabilities.yaml"), _yaml(self.product / "default-policy.yaml")

    def _input_documents(self, *, include_overrides=True):
        registered, template = self._product_inputs()
        return (_yaml(self.config / "client.yaml"), registered, template, _yaml(self.config / "security.yaml"),
                _optional_yaml(self.overrides_path, None) if include_overrides else None)

    def _inputs(self, sources=None):
        config, registered, template, security, overrides = self._input_documents() if sources is None else sources
        require_fields(config, {"version", "mode"}, {"authorization", "shell", "server", "policy", "audit", "runtime"})
        check_schema_version(config["version"])
        if config["mode"] != "standalone":
            raise PolicyError("local source configuration must describe the standalone baseline")
        fingerprints = [_digest(canonical_bytes(data)) for data in (config, registered, template, security, overrides)]
        return (Registry.from_data(registered), PolicyTable.from_data(template), Boundary.from_data(security),
                PolicyTable.from_data(overrides) if overrides is not None else None, fingerprints)

    def _draft(self, managed=None):
        if managed is None:
            return _yaml(self.draft_path)
        return _optional_yaml(self.overrides_path, self._managed_sources(managed)[-1] or _EMPTY_POLICY)

    def _managed(self):
        from .binding import BindingAdministrator

        store = self.activation._approval_store()
        if store is None or not store.has_managed_binding():
            return None
        manager = BindingAdministrator(self, local=store)
        binding = manager.bindings.current()
        if binding is None or binding.phase != "managed":
            raise PolicyError("local policy edits require a completed binding transition")
        return manager, binding

    @staticmethod
    def _managed_sources(managed):
        manager, binding = managed
        sources = manager.bindings.sync_sources(binding.serial)
        if sources is None:
            raise PolicyError("confirm the approved sources for this legacy binding before editing its policy")
        return manager._checked_sync_sources(sources)

    @staticmethod
    def _managed_rules(inputs, draft, lease):
        registry, defaults, boundary, approved, _ = inputs
        overrides = PolicyTable.from_data(draft)
        if overrides.baseline is not None:
            raise PolicyError("a local override cannot select a center policy baseline")
        for name, rule in overrides.rules.items():
            if rule.decision is Decision.APPROVAL:
                capability = registry.capabilities.get(name)
                boundary_rule = boundary.limits.get(name)
                backends = boundary_rule.allowed_backends if boundary_rule else None
                if (capability is None or not any(route.backend is Backend.BROKER for route in capability.routes)
                        or (backends is not None and Backend.BROKER not in backends)):
                    raise PolicyError(f"local approval requires an approved Broker backend: {name}")
        for name, old in approved.rules.items() if approved is not None else ():
            new = overrides.rules.get(name, _NO_LOCAL_LIMIT)
            if new.decision is not Decision.DENY and (
                    strictest(old.decision, new.decision) != new.decision or old.requires_online and not new.requires_online
                    or old.constraints.intersect(new.constraints).values != new.constraints.values):
                raise PolicyError(f"managed local overrides may only tighten an approved restriction: {name}")
        return build_effective_policy(registry, boundary, defaults, mode="managed", managed=lease.policy, overrides=overrides)

    def _require_unbound(self):
        approval = self.activation._approval_store()
        if approval is not None and approval.has_managed_binding():
            raise PolicyError("standalone policy commands require explicit center unbind")

    @staticmethod
    def _effective(inputs, draft):
        registry, defaults, boundary, overrides, _ = inputs
        build_diagnostics(registry, boundary, overrides)
        local = PolicyTable.from_data(draft)
        if local.baseline is not None:
            raise PolicyError("standalone drafts cannot name a managed baseline")
        for name, rule in local.rules.items():
            if rule.decision is Decision.DENY:
                continue
            if name not in boundary.allowed_capabilities:
                raise PolicyError(f"capability outside the local boundary: {name}")
            limit = boundary.limits.get(name)
            if limit is not None:
                bounded = rule.constraints.intersect(limit.constraints).values
                if (strictest(rule.decision, limit.minimum_decision) != rule.decision
                        or any(bounded[key] != value for key, value in rule.constraints.values.items())):
                    raise PolicyError(f"draft exceeds the local boundary: {name}")
        return build_effective_policy(registry, boundary, defaults, local=local, overrides=overrides)

    def _current(self, *, strict=False):
        try:
            self.activation.pin.lstat()
        except FileNotFoundError:
            if strict:
                raise
            return None, None
        try:
            active = self.activation.verify()
            pin = read_protected_file(self.activation.pin, 65).decode("ascii").strip()
        except (OSError, ValueError):
            if strict or not self.activation.gate.is_paused():
                raise
            return None, None
        return active, pin

    def _managed_current(self, managed):
        manager, binding = managed
        try:
            active, pin = self._current(strict=True)
        except (OSError, ValueError):
            active, pin = self.activation.verify_archived_active(binding.local_generation)
        stamp = manager.bindings.applied_stamp(binding.serial)
        if (active is None or active.mode != "managed" or active.generation != binding.local_generation or stamp is None
                or active.managed != stamp or not stamp.matches(binding.serial, binding.lease)
                or manager.local.policy_generation() != active.generation):
            raise PolicyError("managed publication does not match the binding ledger")
        return active, pin

    def _health(self, generation, active):
        source = _optional_yaml(self.config / "health-endpoints.yaml", None)
        if source is not None:
            require_fields(source, {"version", "services"})
            if type(source["version"]) is not int or source["version"] != 1:
                raise PolicyError("invalid health endpoint draft version")
        payload = canonical_bytes({**source, "policy_generation": generation}) if source is not None else None
        unchanged = source is None
        if active is not None:
            manifest = read_approved_manifest(self.activation.active, self.activation.pin)
            if "health_config" in manifest:
                raw = read_protected_file(self.activation.health_config, 65536)
                if _digest(raw) != manifest["health_config"]:
                    raise PolicyError("active health configuration drift")
                unchanged = raw == canonical_bytes({**source, "policy_generation": active.generation}) if source else False
        return payload, unchanged

    def inspect(self, operation=None):
        managed = self._managed()
        inputs = self._inputs(self._managed_sources(managed)) if managed is not None else self._inputs()
        registry, defaults, boundary, overrides, _ = inputs
        draft = self._draft(managed)
        if managed is None:
            selected = self._effective(inputs, draft)
            current, _ = self._current()
            if current is not None and current.mode != "standalone":
                raise PolicyError("managed policy is missing its binding ledger")
            context = {"mode": "standalone"}
        else:
            lease = managed[1].lease
            selected = self._managed_rules(inputs, draft, lease)
            current, _ = self._managed_current(managed)
            context = {"mode": "managed", "policy_version": lease.version, "lease_valid": current.managed.valid_now()}
        items = {}
        if operation is not None and operation not in registry.capabilities:
            raise PolicyError("unknown capability")
        for name in (sorted(registry.capabilities) if operation is None else [operation]):
            active = current.rules.get(name) if current else None
            default = defaults.rules.get(name)
            limit = boundary.limits.get(name)
            items[name] = {
                "implementation": registry.capabilities[name].implementation.value,
                "default_decision": default.decision.value if default else "deny",
                "within_local_boundary": name in boundary.allowed_capabilities,
                "minimum_decision": limit.minimum_decision.value if limit else "allow",
                "draft": selected[name].as_data(), "active": active.as_data() if active else None,
                "sources": {"local_draft": name in draft["permissions"], "product_default": default is not None,
                            "local_override": overrides is not None and name in overrides.rules},
            }
            if managed is not None:
                items[name]["sources"]["center_policy"] = name in lease.policy.rules
        if operation is not None:
            return {**context, "operation": operation, **items[operation]}
        return {**context, "rules": items, "generation": current.generation if current else None}

    def explain(self, *, operation=None, command=None):
        if command is None:
            return self.inspect(operation)
        argv = shlex.split(command)
        managed = self._managed()
        registry = self._inputs(self._managed_sources(managed) if managed is not None else None)[0]
        matches = {name for name, capability in registry.capabilities.items() for route in capability.routes
                   if route.argv and argv in (list(route.argv), [Path(route.argv[0]).name, *route.argv[1:]])}
        if len(matches) != 1:
            raise PolicyError("command does not name a registered fixed operation")
        detail = self.inspect(matches.pop())
        active = detail["active"]
        route = active["route"] if active is not None else None
        direct = bool(route and route["backend"] == "native" and " ".join(route["argv"]) == command
                      and not self.activation.gate.is_paused())
        return {**detail, "literal_native_command_admitted": direct}

    def edit(self, text):
        with self.activation.gate.writer():
            return self._save(load_yaml(text), self._managed())

    def set(self, operation, decision, max_lines):
        with self.activation.gate.writer():
            managed = self._managed()
            draft = json.loads(canonical_bytes(self._draft(managed)))
            PolicyTable.from_data(draft)
            rule = draft["permissions"].setdefault(operation, {})
            rule["decision"] = decision
            if max_lines is not None:
                rule.setdefault("constraints", {})["max_lines"] = max_lines
            return self._save(draft, managed)

    def _save(self, draft, managed):
        path = self.draft_path
        if managed is None:
            self._effective(self._inputs(), draft)
        else:
            self._managed_rules(self._inputs(self._managed_sources(managed)), draft, managed[1].lease)
            path = self.overrides_path
        payload = canonical_bytes(draft)
        if len(payload) + 1 > MAX_CONFIG_BYTES:
            raise PolicyError("policy draft exceeds size limit")
        replace_protected_file(path, payload + b"\n", mode=0o600)
        return {"draft_saved": True}

    def _preview(self, draft, rollback_of):
        self._require_unbound()
        inputs = self._inputs()
        rules = self._effective(inputs, draft)
        active, active_digest = self._current()
        if active is not None and active.mode != "standalone":
            raise PolicyError("registered host requires an explicit unbind before standalone publication")
        old_rules = active.rules if active else {}
        generation = self.activation.next_generation()
        health, unchanged = self._health(generation, active)
        require_executable(Path(DSSCTL_ENTRY))
        compiled = compile_policy(rules, generation=generation, cli_enabled=True, health_config=health)
        validate_candidate(compiled, health)
        differences = _rule_changes(old_rules, rules)
        widening = any(_wider(old_rules.get(name), rule) for name, rule in rules.items())
        http = rules.get("api.health")
        widening = widening or (not unchanged and http is not None and http.route is not None)
        digest = CandidateStore.manifest_digest(compiled)
        confirmation = _digest(canonical_bytes({"active": active_digest, "candidate": digest,
                                                "draft": _digest(canonical_bytes(draft)), "inputs": inputs[-1],
                                                "rollback_of": rollback_of}))
        view = {"generation": generation, "previous_generation": active.generation if active else None,
                "manifest_digest": digest, "changes": differences, "health_endpoints_changed": not unchanged,
                "requires_confirmation": widening, "confirmation": confirmation, "rollback_of": rollback_of,
                "source_digests": inputs[-1]}
        return compiled, health, view

    def _preview_managed(self, draft, rollback_of, managed):
        manager, binding = managed
        active, pin = self._managed_current(managed)
        sources = self._managed_sources(managed)
        inputs = self._inputs(sources)
        effective = self._managed_rules(inputs, draft, binding.lease)
        compiled, health = manager._compile_managed(binding, binding.lease, (*sources[:-1], draft), stamp=active.managed,
                                                    approved_generation=active.generation)
        validate_candidate(compiled, health)
        digest = CandidateStore.manifest_digest(compiled)
        confirmation = _digest(canonical_bytes({"active": pin, "candidate": digest, "binding": binding.serial,
                                                "draft": _digest(canonical_bytes(draft)), "inputs": inputs[-1],
                                                "rollback_of": rollback_of}))
        view = {"mode": "managed", "policy_version": binding.lease.version, "binding_serial": binding.serial,
                "generation": compiled.generation, "previous_generation": active.generation, "manifest_digest": digest,
                "changes": _rule_changes(active.rules, effective), "health_endpoints_changed": False,
                "requires_confirmation": False, "confirmation": confirmation, "rollback_of": rollback_of,
                "source_digests": self._inputs((*sources[:-1], draft))[-1]}
        return compiled, health, view

    def preview(self, rollback_of=None):
        managed = self._managed()
        draft = self._source(rollback_of, managed)
        if managed is not None:
            return self._preview_managed(draft, rollback_of, managed)[2]
        return self._preview(draft, rollback_of)[2]

    def _source(self, rollback_of, managed=None):
        if rollback_of is None:
            return self._draft(managed)
        if type(rollback_of) is not int or rollback_of <= 0:
            raise PolicyError("invalid historical generation")
        record = self._observed_record(self._record(self.history_path / f"{rollback_of}.json"))
        mode, serial = ("managed", managed[1].serial) if managed is not None else ("standalone", None)
        if (record["state"] != "applied" or record["generation"] != rollback_of
                or (record.get("mode", "standalone"), record.get("binding_serial")) != (mode, serial)):
            raise PolicyError("rollback requires a previously applied generation")
        return record["draft"]

    def _record(self, path):
        return json.loads(read_protected_file(path, _MAX_RECORD))

    def _observed_record(self, record, *, strict=False):
        if record["state"] != "verified":
            return record
        try:
            mode = record.get("mode", "standalone")
            if mode == "standalone" and record.get("requires_admission_receipt") is True:
                try:
                    receipt = self.activation.gate.release_ticket()
                except FileNotFoundError:
                    return record
                generation, digest = record["generation"], record["manifest_digest"]
                if receipt != standalone_admission_ticket(generation, digest):
                    return record
                previous = self.activation.verify_archived(generation, digest)
                if previous.mode != mode or previous.generation != generation:
                    raise PolicyError("archived standalone release does not match the admission receipt")
                return {**record, "state": "applied"}
            archived = False
            try:
                active, digest = self._current(strict=strict or mode == "managed")
            except (FileNotFoundError, PolicyError):
                if mode != "managed":
                    raise
                active, digest = self.activation.verify_archived_active(record["generation"])
                archived = True
            if active is None or active.mode != mode:
                return record
            try:
                pause = self.activation.gate.pause_ticket()
            except FileNotFoundError:
                pause = None
            if pause is not None and (active.mode != "managed" or pause != b""):
                return record
            if active.mode == "managed":
                store = self.activation._approval_store()
                if (store is None or active.managed.serial != record.get("binding_serial")
                        or store.binding_publication() != (active.managed.serial, "managed", active.generation)
                        or store.policy_generation() != active.generation):
                    return record
                if archived and BindingStore(store).applied_stamp(active.managed.serial) != active.managed:
                    raise PolicyError("archived activation receipt does not match the applied lease stamp")
        except (OSError, ValueError, sqlite3.Error):
            if strict:
                raise
            return record
        if (active.generation, digest) == (record["generation"], record["manifest_digest"]):
            return {**record, "state": "applied"}
        return record

    @staticmethod
    def _write_record(path, record, state):
        payload = json.dumps({**record, "state": state}, sort_keys=True, ensure_ascii=False).encode("utf-8")
        if len(payload) > _MAX_RECORD:
            raise PolicyError("policy history record exceeds size limit")
        replace_protected_file(path, payload, mode=0o600)

    def _reconcile_current(self, generation=None):
        if generation is None:
            active, _ = self._current()
            if active is not None:
                generation = active.generation
            else:
                try:
                    receipt = self.activation.gate.release_ticket()
                except FileNotFoundError:
                    return
                data = decode_canonical(receipt) if receipt else {}
                if (not isinstance(data, Mapping) or set(data) != {"generation", "manifest_digest", "mode"}
                        or data["mode"] != "standalone" or type(data["generation"]) is not int
                        or data["generation"] < 1):
                    return
                generation = data["generation"]
        path = self.history_path / f"{generation}.json"
        try:
            record = self._record(path)
        except FileNotFoundError:
            return
        if record["state"] == "verified" and self._observed_record(record, strict=True)["state"] == "applied":
            self._write_record(path, record, "applied")

    def history(self):
        paused = self.activation.gate.is_paused()
        if not os.path.lexists(self.history_path):
            return {"entries": [], "paused": paused}
        require_root_directories(self.history_path)
        paths = sorted((path for path in self.history_path.iterdir() if re.fullmatch(r"[1-9][0-9]*\.json", path.name)),
                       key=lambda path: int(path.stem))
        return {"paused": paused,
                "entries": [{key: value for key, value in self._observed_record(self._record(path)).items() if key != "draft"}
                            for path in paths]}

    def apply(self, confirmation, *, rollback_of=None):
        with self.activation.gate.writer():
            managed = self._managed()
            self._reconcile_current(managed[1].local_generation if managed is not None else None)
            draft = self._source(rollback_of, managed)
            if managed is None:
                compiled, health, view = self._preview(draft, rollback_of)
            else:
                compiled, health, view = self._preview_managed(draft, rollback_of, managed)
            if ((view["requires_confirmation"] and confirmation is None)
                    or (confirmation is not None and confirmation != view["confirmation"])):
                raise PolicyError("confirm the current policy preview before applying")
            self.history_path.mkdir(mode=0o700, exist_ok=True)
            generation = view["generation"]
            path = self.history_path / f"{generation}.json"
            record = {key: item for key, item in view.items() if key != "confirmation"}
            record.update({"draft": json.loads(canonical_bytes(draft)), "actor_uid": os.getuid(),
                           "login_uid": _login_uid(), "signature": "local_policy", "time": datetime.now(timezone.utc).isoformat()})
            if managed is None:
                record["requires_admission_receipt"] = True

            def save(state):
                self._write_record(path, record, state)

            publication = {}
            installed = False
            if managed is not None:
                manager, binding = managed
                paused = self.activation.gate.is_paused()
                if paused and self.activation.gate.pause_ticket() != b"":
                    raise PolicyError("complete the interrupted managed publication before editing local policy")
                record.update({"signature": "verified_center_policy_with_local_override", "paused": paused})
                publication = {"binding_serial": binding.serial, "local_override": True, "keep_paused": paused,
                               "approved_generation": view["previous_generation"]}

            def commit(candidate):
                nonlocal installed
                save("verified")
                if managed is not None:
                    verified = self.activation.verify_candidate_active(candidate)
                    manager.bindings.install_policy(binding.serial, verified=verified, reuse_signed_lease=True, local_overrides=draft)
                    installed = True

            try:
                self.activation.publish_locked(compiled, health_config=health, on_started=lambda: save("prepared"),
                                               on_verified=commit, **publication)
            except (OSError, ValueError, sqlite3.Error):
                if managed is not None and not installed:
                    try:
                        installed = manager.local.binding_publication() == (binding.serial, "managed", generation)
                    except (OSError, sqlite3.Error):
                        _LOG.error("could not reconcile the local policy publication; retaining its history receipt")
                        raise
                if not installed:
                    try:
                        save("failed")
                    except OSError:
                        _LOG.error("could not record failed policy publication")
                raise
            result = {"generation": generation, "manifest_digest": view["manifest_digest"], "state": "applied"}
            try:
                save("applied")
            except OSError:
                _LOG.error("policy applied with a verified receipt awaiting reconciliation")
                result["history_pending"] = True
            return result
