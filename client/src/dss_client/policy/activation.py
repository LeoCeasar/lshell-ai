"""Install a verified local policy while every execution entry is paused."""

import ast
from collections.abc import Mapping
import configparser
import os
from pathlib import Path
import re
import tempfile

from dss_shared.canonical import MAX_EXACT_INTEGER, canonical_bytes, decode_canonical
from dss_shared.policy import Backend, PolicyError, require_fields

from dss_client.handlers.health_service import HEALTH_CONFIG, endpoints_from_bytes
from dss_client.shell.sessions import (
    SESSION_CONFIG_NAME, SHELL_CONFIG, controlled_account, native_commands, require_dedicated_uid, revoke_sessions,
    session_policy, shell_configuration, verify_candidate_shell, verify_session_configuration, verify_shell_configuration,
)
from .compiler import DSSCTL_ENTRY, compile_policy
from .diagnostics import DiagnosticPolicy
from .gate import PublicationGate, standalone_admission_ticket
from .merge import EffectivePolicy
from .publisher import CandidateStore, _digest, _sync_dir
from .snapshot import (
    ACTIVATED_DIAGNOSTICS, Snapshot, load_activated_snapshot, read_approved_artifact, read_approved_manifest,
    read_protected_file, require_root_directories,
)


def replace_protected_file(path, content, *, mode=0o644):
    require_root_directories(path.parent)
    with tempfile.NamedTemporaryFile(prefix=".dss-", dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            os.fchmod(stream.fileno(), mode)
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
            os.replace(temporary, path)
            _sync_dir(path.parent)
        finally:
            temporary.unlink(missing_ok=True)


def validate_candidate(policy, health_config):
    if (_digest(health_config) if health_config is not None else None) != policy.health_config_digest:
        raise PolicyError("candidate health configuration does not match its manifest")
    effective, guard = Snapshot.from_bytes(policy.effective), Snapshot.from_bytes(policy.guard)
    if (effective.mode, effective.managed) != (guard.mode, guard.managed):
        raise PolicyError("candidate execution policies disagree on mode or lease")
    expected_guard = {name: rule for name, rule in effective.rules.items()
                      if rule.route is not None and rule.route.backend is Backend.LOCAL_GUARD}
    if guard.rules != expected_guard:
        raise PolicyError("Guard candidate differs from the effective rules")
    if policy.diagnostics is not None:
        if effective.managed is None:
            raise PolicyError("independent diagnostics require Managed mode")
        DiagnosticPolicy.from_bytes(policy.diagnostics, policy.generation)
    endpoints = endpoints_from_bytes(health_config, generation=policy.generation) if health_config is not None else {}
    health = effective.rules.get("api.health")
    if health is not None and health.route is not None:
        services = set(health.constraints.values.get("services", ()))
        if not services or services - endpoints.keys():
            raise PolicyError("an enabled health service lacks an approved endpoint")

    config = configparser.ConfigParser(interpolation=None)
    try:
        config.read_string(policy.lshell)
        interactive = ast.literal_eval(config["devops"]["allowed"])
        remote = ast.literal_eval(config["devops"]["overssh"])
    except (configparser.Error, KeyError, SyntaxError, ValueError) as exc:
        raise PolicyError("invalid candidate lshell configuration") from exc
    expected_native = {" ".join(rule.route.argv) for rule in effective.rules.values()
                       if rule.route is not None and rule.route.backend is Backend.NATIVE}
    if (config.sections() != ["devops"] or not isinstance(interactive, list)
            or not all(isinstance(command, str) for command in interactive) or remote != interactive
            or set(interactive) - {DSSCTL_ENTRY} != expected_native):
        raise PolicyError("candidate lshell commands differ from effective rules")
    # Exact equality prevents the candidate from carrying unrelated lshell directives.
    expected = compile_policy(EffectivePolicy(effective.mode, effective.rules), generation=policy.generation,
                              cli_enabled=DSSCTL_ENTRY in interactive, managed=effective.managed)
    if policy.lshell != expected.lshell:
        raise PolicyError("candidate lshell configuration contains unexpected directives")
    return interactive


def verify_active_ledger(active, approval):
    if approval is None or approval.policy_generation() != active.generation:
        raise PolicyError("active policy does not match the authorization ledger")
    expected = (active.managed.serial, "managed", active.generation) if active.managed else None
    if approval.binding_publication() != expected:
        raise PolicyError("active policy does not match the binding ledger")


class PolicyActivation:
    def __init__(self, *, state=Path("/var/lib/dss"), shell_config=SHELL_CONFIG, health_config=HEALTH_CONFIG):
        self.state = Path(state)
        self.active = self.state / "active"
        self.pin = self.state / "approved-manifest.sha256"
        self.shell_config = Path(shell_config)
        self.health_config = Path(health_config)
        self.gate = PublicationGate(self.state / "control")

    def initialize(self):
        """Prepare state on an installed system without activating a policy."""
        if os.getuid() != 0 or os.geteuid() != 0:
            raise PolicyError("local policy publication requires root")
        require_root_directories(self.state.parent)
        self.state.mkdir(mode=0o755, exist_ok=True)
        require_root_directories(self.state)
        for directory, mode in ((self.active, 0o755), (self.state / "candidates", 0o700)):
            directory.mkdir(mode=mode, exist_ok=True)
            require_root_directories(directory)
        self.gate.initialize()

    def _store(self):
        return CandidateStore(self.state / "candidates")

    def next_generation(self, *, approved_generation=None):
        directory = self._store().root
        generations = [int(name[11:]) for entry in directory.iterdir()
                       if re.fullmatch(r"generation-[1-9][0-9]{0,15}", name := entry.name)]
        history = self.state / "history"
        if os.path.lexists(history):
            require_root_directories(history)
            generations.extend(int(entry.stem) for entry in history.iterdir()
                               if re.fullmatch(r"[1-9][0-9]{0,15}\.json", entry.name))
        if os.path.lexists(self.pin):
            try:
                generations.append(self.active_snapshot().generation)
            except (OSError, PolicyError):
                # Incomplete activation is recoverable only from the durable candidate record.
                if approved_generation not in generations and (not self.gate.is_paused() or not generations):
                    raise
        generation = max(generations, default=0) + 1
        if generation > MAX_EXACT_INTEGER:
            raise PolicyError("policy generations exhausted")
        return generation

    def active_snapshot(self):
        return load_activated_snapshot(self.active / "effective.json", pin=self.pin)

    def verify_archived_active(self, generation):
        pin = read_protected_file(self.pin, 65).removesuffix(b"\n").decode("ascii")
        return self.verify_archived(generation, pin), pin

    def verify_archived(self, generation, manifest_digest):
        store = self._store()
        candidate = store.verify(generation, expected_digest=manifest_digest)
        return Snapshot.from_bytes(store._read_file(candidate.path / "effective.json"))

    def verify(self):
        effective = self.active_snapshot()
        guard = load_activated_snapshot(self.active / "guard.json", pin=self.pin)
        if (guard.generation, guard.mode, guard.managed) != (effective.generation, effective.mode, effective.managed):
            raise PolicyError("execution entrypoints disagree on the active policy")
        fragment = verify_shell_configuration(self.active, pin=self.pin, config=self.shell_config)
        if (native_commands(fragment)
                and os.path.lexists(self.shell_config.with_name(SESSION_CONFIG_NAME))):
            verify_session_configuration(self.shell_config, fragment)
        manifest = read_approved_manifest(self.active, self.pin)
        if ACTIVATED_DIAGNOSTICS.name in manifest["files"]:
            if effective.managed is None:
                raise PolicyError("independent diagnostics require Managed mode")
            raw, _ = read_approved_artifact(self.active / ACTIVATED_DIAGNOSTICS.name, pin=self.pin)
            DiagnosticPolicy.from_bytes(raw, effective.generation)
        if "health_config" in manifest:
            data = read_protected_file(self.health_config, 65536)
            if _digest(data) != manifest["health_config"]:
                raise PolicyError("active health configuration drift")
            endpoints_from_bytes(data, generation=effective.generation)
        return effective

    def publish(self, policy, *, health_config=None):
        with self.gate.writer():
            return self.publish_locked(policy, health_config=health_config)

    def prepare_initial_policy(self):
        """Install or recover the disabled default policy with admission held."""
        with self.gate.writer():
            approval = self._approval_store()
            if approval is None or approval.provider() != "disabled" or approval.binding_publication() is not None:
                raise PolicyError("initial installation requires the disabled standalone authorization ledger")
            self.gate.pause()
            if os.path.lexists(self.pin):
                active = self.verify()
                archived, _ = self.verify_archived_active(active.generation)
                if active.mode != "standalone" or active.rules or active != archived:
                    raise PolicyError("the active policy is not the verified installation default")
                approval.advance_policy(active.generation)
            else:
                compiled = compile_policy({}, generation=self.next_generation(), cli_enabled=True)
                self.publish_locked(compiled, installation_hold=True)
            active = self.verify()
            if approval.policy_generation() != active.generation:
                raise PolicyError("active policy does not match the installation ledger")
            return active

    def verify_candidate_active(self, candidate):
        active = self.verify()
        pin = read_protected_file(self.pin, 65).removesuffix(b"\n")
        if active.generation != candidate.generation or pin != candidate.manifest_digest.encode("ascii"):
            raise PolicyError("candidate did not become the verified active generation")
        return active

    def _approval_store(self):
        from dss_client.authorization.store import LocalStore, local_machine_id

        approval = self.state / "authorization"
        return LocalStore(approval, machine_id=local_machine_id()) if os.path.lexists(approval) else None

    def publish_locked(self, policy, *, health_config=None, on_started=None, on_verified=None, binding_serial=None,
                       local_override=False, keep_paused=False, approved_generation=None, installation_hold=False):
        if approved_generation is not None and not local_override:
            raise PolicyError("archived generation proof is only valid for a local override")
        if policy.generation != self.next_generation(approved_generation=approved_generation):
            raise PolicyError("policy preview no longer names the next generation")
        effective = Snapshot.from_bytes(policy.effective)
        approval = self._approval_store()
        binding = approval.binding_publication() if approval else None
        if installation_hold and (binding is not None or local_override or keep_paused or effective.mode != "standalone"
                                  or effective.rules or health_config is not None or approval is None
                                  or approval.provider() != "disabled" or not self.gate.is_paused()):
            raise PolicyError("initial policy publication must preserve the installation hold")
        if binding is None:
            if binding_serial is not None or effective.managed is not None:
                raise PolicyError("managed policy publication requires the current binding")
        else:
            serial, phase, _previous = binding
            if (binding_serial != serial or on_verified is None or
                    (effective.mode == "managed" and (phase not in ("joining", "managed") or effective.managed.serial != serial)) or
                    (effective.mode == "standalone" and phase != "retiring")):
                raise PolicyError("binding transition requires the corresponding management command")
        if on_started is not None:
            on_started()
        account = controlled_account()
        require_dedicated_uid(account)
        require_root_directories(self.shell_config.parent)
        if health_config is not None:
            require_root_directories(self.health_config.parent)
        commands = validate_candidate(policy, health_config)
        store = self._store()
        fragment = policy.artifacts()["lshell.conf"]
        verify_candidate_shell(store.root, fragment, commands)
        session = None
        native = native_commands(fragment)
        if native:
            session = session_policy(fragment)
            verify_candidate_shell(store.root, session, [name for name in commands if name == DSSCTL_ENTRY],
                                   denied=sorted(native))
        staged = store.stage(policy)
        candidate = store.verify(staged.generation, expected_digest=staged.manifest_digest)
        manifest = store._read_file(candidate.path / "manifest.json")
        if _digest(manifest) != candidate.manifest_digest:
            raise PolicyError("staged manifest changed after verification")
        artifacts = policy.artifacts()
        if local_override and (binding_serial is None or effective.mode != "managed"):
            raise PolicyError("a managed binding is required for a local override publication")
        extras = {"local_override": True} if local_override else {}
        if keep_paused:
            previous = self.gate.pause_ticket()
            old_ticket = decode_canonical(previous) if previous else {}
            if not local_override or (previous and (old_ticket.get("manual_pause") is not True
                                                    or old_ticket.get("serial") != binding_serial)):
                raise PolicyError("only an existing manual pause can be preserved during publication")
            extras["manual_pause"] = True
        if installation_hold:
            ticket = b""
        elif binding_serial is None:
            ticket = standalone_admission_ticket(candidate.generation, candidate.manifest_digest)
        else:
            ticket = canonical_bytes({"serial": binding_serial, "mode": effective.mode, "generation": candidate.generation,
                                      "manifest_digest": candidate.manifest_digest, **extras})
        self.gate.pause(ticket=ticket)
        revoke_sessions(account)
        with self.gate.drain(timeout=35):
            for name, content in artifacts.items():
                replace_protected_file(self.active / name, content)
            if health_config is not None:
                replace_protected_file(self.health_config, health_config)
            replace_protected_file(self.shell_config, shell_configuration(fragment))
            if session is not None:
                replace_protected_file(self.shell_config.with_name(SESSION_CONFIG_NAME), shell_configuration(session))
                verify_session_configuration(self.shell_config, fragment)
            replace_protected_file(self.active / "manifest.json", manifest)
            replace_protected_file(self.pin, candidate.manifest_digest.encode("ascii") + b"\n")
            self.verify_candidate_active(candidate)
            if approval is not None:
                approval.advance_policy(candidate.generation)
            if on_verified is not None:
                on_verified(candidate)
            if binding_serial is not None:
                expected = (binding_serial, "managed", candidate.generation) if effective.managed else None
                if approval.binding_publication() != expected:
                    raise PolicyError("binding ledger disagrees with the published policy")
            if keep_paused or installation_hold:
                self.gate.pause()
            else:
                self.gate.resume()
        return candidate

    def resume_binding_publication(self):
        """Resume only a committed installation while holding the writer lock."""
        raw = self.gate.pause_ticket()
        if not raw:
            raise PolicyError("client was manually paused")
        ticket = decode_canonical(raw)
        require_fields(ticket, {"serial", "mode", "generation", "manifest_digest"}, {"source_provider"})
        active = self.verify()
        pin = read_protected_file(self.pin, 65).removesuffix(b"\n")
        if (type(ticket["generation"]) is not int or not isinstance(ticket["manifest_digest"], str)
                or (active.mode, active.generation, pin.decode("ascii")) !=
                   (ticket["mode"], ticket["generation"], ticket["manifest_digest"])):
            raise PolicyError("paused publication does not match the installed policy")
        approval = self._approval_store()
        if approval is None or approval.policy_generation() != active.generation:
            raise PolicyError("paused publication does not match the authorization ledger")
        binding = approval.binding_publication()
        if "source_provider" in ticket:
            if (active.mode != "standalone" or binding is not None or ticket["source_provider"] not in ("local", "disabled")
                    or approval.provider() != ticket["source_provider"]):
                raise PolicyError("paused registration no longer matches the verified standalone source")
        elif active.managed:
            if (binding != (ticket["serial"], "managed", active.generation)
                    or active.managed.serial != ticket["serial"] or not active.managed.valid_now()):
                raise PolicyError("paused managed publication lacks a valid committed lease")
        elif binding is not None or approval.provider() != "disabled":
            raise PolicyError("paused standalone publication still has a binding or enabled provider")
        with self.gate.drain(timeout=35):
            self.gate.resume()
        return active

    def emergency_pause(self):
        with self.gate.writer(timeout=35, allow_release_maintenance=True):
            try:
                raw = self.gate.pause_ticket() if self.gate.is_paused() else b""
                ticket = decode_canonical(raw) if raw else {}
            except (OSError, ValueError):
                ticket = {}
            if isinstance(ticket, Mapping) and ticket.get("local_override") is True:
                manual = canonical_bytes({**ticket, "manual_pause": True})
            else:
                manual = b""
            # An existing fence still blocks admission if rewriting its ticket fails.
            try:
                self.gate.pause(ticket=manual)
            finally:
                if self.gate.is_paused():
                    self._revoke_and_drain()

    def quiesce_locked(self, *, ticket=b""):
        self.gate.pause(ticket=ticket)
        self._revoke_and_drain()

    def _revoke_and_drain(self):
        revoke_sessions(controlled_account())
        with self.gate.drain(timeout=35):
            pass
