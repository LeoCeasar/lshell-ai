"""Explicit mode changes through the same publication gate as local policy edits."""

from dataclasses import replace
from pathlib import Path
from time import time

from dss_shared.canonical import canonical_bytes, decode_canonical
from dss_shared.policy import Decision, PolicyError, PolicyTable, require_fields

from dss_client.authorization.bindings import BindingStore
from dss_client.authorization.center import CenterClient, CenterTrust, enroll
from dss_client.authorization.store import LocalStore, local_machine_id
from dss_client.policy.activation import replace_protected_file
from dss_client.policy.compiler import DSSCTL_ENTRY, compile_policy
from dss_client.policy.diagnostics import build_diagnostics
from dss_client.policy.lease import PolicyLease
from dss_client.policy.merge import EffectivePolicy, EffectiveRule, build_effective_policy
from dss_client.policy.publisher import _digest
from dss_client.policy.registry import Implementation
from dss_client.policy.snapshot import ManagedStamp, read_approved_manifest, read_protected_file
from dss_client.shell.sessions import require_executable


_DENY = {"version": 2, "default_action": "deny", "permissions": {}}


def trust_from_files(url, tls_ca, machine_ca, signing_key):
    material = [read_protected_file(Path(path).absolute(), 16384).decode("ascii")
                for path in (tls_ca, machine_ca, signing_key)]
    return CenterTrust(url, *material)


class BindingAdministrator:
    def __init__(self, policy, *, client_factory=CenterClient, local=None):
        self.policy = policy
        self.activation = policy.activation
        self.local = local if local is not None else LocalStore(self.activation.state / "authorization", machine_id=local_machine_id())
        self.bindings = BindingStore(self.local)
        self.client_factory = client_factory
        self._retirement_cursor = 0

    def register(self, trust, machine_id, token, *, actor):
        with self.activation.gate.writer():
            if self.bindings.current() is not None:
                raise PolicyError("a center binding already exists")
            old = self.activation.verify()
            if old.mode != "standalone":
                raise PolicyError("registration requires a verified standalone deployment")
            self.policy._reconcile_current(old.generation)
            sync_sources, source_digests = self._verified_local_sources(old)
            previous = {**self._approved_sources(old), "source_digests": source_digests}
            require_executable(Path(DSSCTL_ENTRY))
            identity = enroll(trust, machine_id, token, client=self.client_factory(trust))
            # Prove both directions at the actual ingress before changing local admission.
            authenticated = self.client_factory(trust, credential=identity.credential).current_policy()
            confirmed = PolicyLease.verify(authenticated, trust.signing_public_key(), machine_id=machine_id,
                                           generation=identity.generation, now=int(time()))
            confirmed.check_successor(identity.lease)
            if confirmed.version != identity.lease.version or confirmed.digest != identity.lease.digest:
                raise PolicyError("initial center policy changed before mTLS verification")
            identity = replace(identity, lease=confirmed)
            # Before persisting a transition, close the gate and remove every
            # controlled shell or in-flight operation using the old policy.
            self.local.advance_policy(old.generation)
            pin = read_protected_file(self.activation.pin, 65).removesuffix(b"\n").decode("ascii")
            ticket = canonical_bytes({"serial": confirmed.digest[:32], "mode": "standalone",
                                      "generation": old.generation, "manifest_digest": pin,
                                      "source_provider": self.local.provider()})
            self.activation.quiesce_locked(ticket=ticket)
            pending = self.bindings.begin(identity, actor=actor, previous_policy=previous, sync_sources=sync_sources)
            self._activate(pending)
            return self._status_with_ack(self.bindings.current())

    def resume(self):
        with self.activation.gate.writer():
            pending = self.bindings.current()
            if pending is not None and pending.phase == "joining":
                self._activate(pending)
            else:
                raw = self.activation.gate.pause_ticket()
                ticket = decode_canonical(raw) if raw else {}
                if ticket.get("local_override") is True:
                    self._recover_local_publication(pending, ticket)
                else:
                    self.activation.resume_binding_publication()
            return self._status_with_ack(self.bindings.current())

    def _recover_local_publication(self, binding, ticket):
        require_fields(ticket, {"serial", "mode", "generation", "manifest_digest", "local_override"}, {"manual_pause"})
        if (binding is None or binding.phase != "managed" or ticket["serial"] != binding.serial
                or ticket["mode"] != "managed" or ("manual_pause" in ticket and ticket["manual_pause"] is not True)):
            raise PolicyError("local publication recovery does not match the managed binding")
        keep_paused = ticket.get("manual_pause") is True
        stamp = self.bindings.applied_stamp(binding.serial)
        if stamp is None or not stamp.matches(binding.serial, binding.lease):
            raise PolicyError("local publication recovery lacks its verified lease stamp")
        try:
            active = self.activation.verify()
        except (OSError, ValueError):
            active = None
        if (active is not None and active.managed == stamp and active.generation == binding.local_generation
                and active.generation == self.local.policy_generation()):
            with self.activation.gate.drain(timeout=35):
                if keep_paused:
                    self.activation.gate.pause()
                else:
                    self.activation.gate.resume()
        else:
            sources = self.bindings.sync_sources(binding.serial)
            if sources is None:
                raise PolicyError("local publication recovery lacks approved policy sources")
            compiled, health = self._compile_managed(binding, binding.lease, self._checked_sync_sources(sources), stamp=stamp)

            def restore(candidate):
                active = self.activation.verify_candidate_active(candidate)
                self.bindings.install_policy(binding.serial, verified=active, reuse_signed_lease=True)

            self.activation.publish_locked(compiled, health_config=health, on_verified=restore, binding_serial=binding.serial,
                                           local_override=True, keep_paused=keep_paused)
        self.policy._reconcile_current()

    def unregister(self, *, actor):
        with self.activation.gate.writer():
            current = self.bindings.current()
            if current is None:
                raise PolicyError("there is no center binding to remove")
            if current.local_generation is not None:
                self.policy._reconcile_current(current.local_generation)
            self.activation.quiesce_locked()
            event = self.bindings.begin_unbind(actor=actor)
            previous = self.bindings.saved_sources(current.serial)
            sources = self.bindings.sync_sources(current.serial)
            compiled, health = self._restore(previous, sources)

            def restore(candidate):
                verified = self.activation.verify_candidate_active(candidate)
                if previous and "source_digests" in previous:
                    digests = list(previous["source_digests"])
                    if sources is not None:
                        digests[-1] = _digest(canonical_bytes(sources[-1]))
                    receipt = {"state": "applied", "generation": candidate.generation,
                               "manifest_digest": candidate.manifest_digest, "source_digests": digests}
                    replace_protected_file(self._restored_source_receipt(), canonical_bytes(receipt), mode=0o600)
                self.bindings.finish_unbind(current.serial, verified=verified)

            self.activation.publish_locked(
                compiled, health_config=health, binding_serial=current.serial, on_verified=restore,
            )
        self._try_retirement(event)
        return self.status()

    def retry_retirements(self):
        for event in self.bindings.retirements():
            self._try_retirement(event)
        return self.status()

    def sync(self, *, confirm_local_sources=None):
        return self._sync(automatic=False, confirm_local_sources=confirm_local_sources)

    def maintain(self):
        try:
            return self._sync(automatic=True)
        finally:
            pending = self.bindings.retirements()
            if pending:
                index = self._retirement_cursor % len(pending)
                self._retirement_cursor += 1
                self._try_retirement(pending[index])

    def _sync(self, *, automatic, confirm_local_sources=None):
        with self.activation.gate.writer():
            current = self.bindings.current()
            if current is None or current.phase != "managed":
                if automatic:
                    return None
                raise PolicyError("policy synchronization requires an active center binding")
            if self.activation.gate.is_paused():
                ticket = self.activation.gate.pause_ticket()
                if not ticket:
                    if automatic:
                        self._rotate_if_due(current)
                        return None
                    raise PolicyError("client was manually paused")
                witnessed = decode_canonical(ticket)
                if witnessed.get("local_override") is True:
                    self._recover_local_publication(current, witnessed)
                    return self._status_with_ack(self.bindings.current())
                require_fields(witnessed, {"serial"}, {"mode", "generation", "manifest_digest"})
                if witnessed["serial"] != current.serial:
                    raise PolicyError("paused publication belongs to a different binding")
            current = self._rotate_if_due(current)
            client = self._machine_client(current)
            envelope = client.current_policy()
            identity = current.identity
            lease = PolicyLease.verify(envelope, identity.trust.signing_public_key(), machine_id=identity.machine_id,
                                       generation=identity.generation, now=max(int(time()), current.observed_at))
            lease.check_successor(current.lease)
            try:
                active = None if self.activation.gate.is_paused() else self.activation.verify()
            except (OSError, ValueError):
                # The binding ledger, last approved sources and newly verified
                # lease are authoritative even if its installed bundle is gone.
                active = None
            sources = self.bindings.sync_sources(current.serial)
            if (active is None or active.generation != current.local_generation or not active.managed
                    or not active.managed.matches(current.serial, lease) or not active.managed.valid_now()
                    or (sources is None and not automatic)):
                if sources is None and automatic:
                    raise PolicyError("legacy binding requires an explicit policy sync to approve its local sources")
                inputs = self._checked_sync_sources(sources)
                if sources is None:
                    confirmation = _digest(canonical_bytes({"binding": current.serial, "generation": current.local_generation,
                                                            "signed_policy": lease.digest, "sources": self.policy._inputs(inputs)[-1]}))
                    if confirm_local_sources is None:
                        return {**self.status(), "requires_local_sources_confirmation": True,
                                "local_sources_confirmation": confirmation}
                    if confirm_local_sources != confirmation:
                        raise PolicyError("confirm the current local policy sources before applying")
                elif confirm_local_sources is not None:
                    raise PolicyError("binding already has approved local policy sources")
                self.policy._reconcile_current(current.local_generation)
                ticket = canonical_bytes({"serial": current.serial})
                extending = (active is not None and active.generation == current.local_generation and active.managed is not None
                             and active.managed.matches(current.serial, current.lease) and active.managed.valid_now()
                             and (lease.version, lease.digest) == (current.lease.version, current.lease.digest)
                             and lease.expires_at > current.lease.expires_at and sources is not None)
                if extending:
                    def idle():
                        return not self.bindings.has_waiting_requests(current.serial)

                    if not idle() or not self.activation.gate.pause_if_idle(idle, ticket=ticket):
                        return {**self.status(), "policy_renewal_pending": True}
                self.activation.quiesce_locked(ticket=ticket)
                lease = self.bindings.stage_policy(current.serial, envelope)
                try:
                    self._publish_managed(current, lease, joining=False, sources=inputs, capture_sources=sources is None)
                except (OSError, ValueError):
                    self._try_report(client, current, lease, state="failed")
                    raise
            return self._status_with_ack(self.bindings.current(), client=client)

    def _verified_local_sources(self, old):
        sources = self.policy._input_documents()
        digests = self.policy._inputs(sources)[-1]
        pin = read_protected_file(self.activation.pin, 65).removesuffix(b"\n").decode("ascii")
        for path in (self.policy.history_path / f"{old.generation}.json", self._restored_source_receipt()):
            try:
                record = self.policy._observed_record(self.policy._record(path))
            except FileNotFoundError:
                continue
            if (record.get("state"), record.get("generation"), record.get("manifest_digest"), record.get("source_digests")) == (
                    "applied", old.generation, pin, digests):
                return sources, digests
        raise PolicyError("registration requires inputs matching the last approved standalone publication")

    def _restored_source_receipt(self):
        return self.activation.state / "restored-policy-sources.json"

    def _rotate_if_due(self, binding):
        identity = binding.identity
        if not identity.credential.renewal_due(binding.observed_at, authority=identity.trust.machine_ca):
            return binding
        rotation = self.bindings.prepare_rotation(binding.serial)
        receipt = self._machine_client(binding).renew(identity.generation, rotation.csr)
        return self.bindings.complete_rotation(binding.serial, rotation.csr, receipt)

    def _checked_sync_sources(self, sources):
        if sources is None:
            return self.policy._input_documents()
        for actual, approved in zip(self.policy._product_inputs(), sources[1:3]):
            if canonical_bytes(actual) != canonical_bytes(approved):
                raise PolicyError("installed product policy sources changed since the binding was approved")
        return sources

    def _machine_client(self, current):
        identity = current.identity
        return self.client_factory(identity.trust, credential=identity.credential)

    def _try_report(self, client, current, lease, *, state):
        try:
            payload = self.bindings.application_ack(current.serial, lease, state=state)
            receipt = client.heartbeat(current.identity.generation, payload)
            require_fields(receipt, {"binding_generation", "policy_version", "policy_digest", "lease_expires_at", "approvals"})
            return (receipt["binding_generation"], receipt["policy_version"], receipt["policy_digest"],
                    receipt["lease_expires_at"]) == (current.identity.generation, lease.version, lease.digest, lease.expires_at)
        except (OSError, ValueError):
            return False

    def _status_with_ack(self, current, *, client=None):
        result = self.status()
        if current is not None and current.phase == "managed" and not result["paused"]:
            try:
                active = self.activation.verify()
                if (active.generation != current.local_generation or not active.managed
                        or not active.managed.matches(current.serial, current.lease) or not active.managed.valid_now()):
                    raise PolicyError("verified local policy does not match the application receipt")
                client = self._machine_client(current) if client is None else client
                result["policy_acknowledged"] = self._try_report(client, current, current.lease, state="applied")
            except (OSError, ValueError):
                result["policy_acknowledged"] = False
        return result

    def _try_retirement(self, event):
        active = self.bindings.current()
        if active and active.serial == event.event_id:
            return
        try:
            receipt = self.client_factory(event.trust).retire(
                event.proof, event.event_id, event.machine_id, event.binding_generation,
            )
        except (OSError, PolicyError):
            return
        self.bindings.ack_retirement(receipt["event_id"], receipt["machine_id"], receipt["binding_generation"])

    def _activate(self, pending):
        sources = self._checked_sync_sources(self.bindings.sync_sources(pending.serial))
        self._publish_managed(pending, pending.lease, joining=True, sources=sources)

    def _compile_managed(self, pending, lease, sources, *, stamp, approved_generation=None):
        registry, defaults, boundary, overrides, _ = self.policy._inputs(sources)
        generation = self.activation.next_generation(approved_generation=approved_generation)
        effective = build_effective_policy(registry, boundary, defaults, mode="managed", managed=lease.policy,
                                           overrides=overrides)
        diagnostics = build_diagnostics(registry, boundary, overrides)
        saved = self.bindings.saved_sources(pending.serial)
        health = self._health_payload(saved, generation)
        require_executable(Path(DSSCTL_ENTRY))
        compiled = compile_policy(effective, generation=generation, cli_enabled=True, managed=stamp,
                                  health_config=health, diagnostics=diagnostics)
        return compiled, health

    def _publish_managed(self, pending, lease, *, joining, sources, capture_sources=False):
        previous_stamp = None if joining else self.bindings.applied_stamp(pending.serial)
        stamp = ManagedStamp.from_lease(pending.serial, lease, observed_at=pending.observed_at, previous=previous_stamp)
        compiled, health = self._compile_managed(pending, lease, sources, stamp=stamp)

        def record(candidate):
            active = self.activation.verify_candidate_active(candidate)
            if active.managed != stamp or not stamp.valid_now():
                raise PolicyError("published managed lease is not the currently verified lease")
            if joining:
                self.bindings.activate(pending.serial, verified=active)
            else:
                self.bindings.install_policy(pending.serial, verified=active, initial_sync_sources=sources if capture_sources else None)

        self.activation.publish_locked(compiled, health_config=health, binding_serial=pending.serial, on_verified=record)

    def _approved_sources(self, active):
        permissions = {name: {"decision": rule.decision.value, "constraints": rule.constraints.as_data(),
                              "requires_online": rule.requires_online}
                       for name, rule in active.rules.items() if rule.route is not None}
        routes = {name: self._rule_proof(active.rules[name]) for name in permissions}
        manifest = read_approved_manifest(self.activation.active, self.activation.pin)
        health = None
        if "health_config" in manifest:
            payload = read_protected_file(self.activation.health_config, 65536)
            if _digest(payload) != manifest["health_config"]:
                raise PolicyError("previous health endpoint proof changed")
            health = decode_canonical(payload)
        return {"policy": {**_DENY, "permissions": permissions}, "health": health, "routes": routes}

    def _restore(self, previous, sources):
        documents = self.policy._input_documents(include_overrides=sources is None)
        if sources is not None:
            documents = (*documents[:-1], sources[-1])
        registry, _defaults, boundary, overrides, _ = self.policy._inputs(documents)
        generation = self.activation.next_generation()
        saved = previous["policy"]["permissions"] if previous else {}
        permissions = {}
        for name, rule in saved.items():
            entry = registry.capabilities.get(name)
            if (entry is not None and entry.implementation is Implementation.AVAILABLE
                    and rule["constraints"].keys() <= entry.constraints):
                permissions[name] = rule
        health = self._health_payload(previous, generation)
        if health is None:
            permissions.pop("api.health", None)
        deny = PolicyTable.from_data(_DENY)
        local = PolicyTable.from_data({**_DENY, "permissions": permissions})
        effective = build_effective_policy(registry, boundary, deny, local=local, overrides=overrides,
                                           deny_unavailable_routes=True)
        routes = previous.get("routes", {}) if previous else {}
        checked = {name: rule if rule.route is None or canonical_bytes(self._rule_proof(rule)) == canonical_bytes(routes.get(name))
                   else EffectiveRule(Decision.DENY, reason="restored_route_changed")
                   for name, rule in effective.items()}
        effective = EffectivePolicy("standalone", checked)
        require_executable(Path(DSSCTL_ENTRY))
        return compile_policy(effective, generation=generation, cli_enabled=True, health_config=health), health

    @staticmethod
    def _health_payload(sources, generation):
        health = sources["health"] if sources else None
        return canonical_bytes({**health, "policy_generation": generation}) if health is not None else None

    @staticmethod
    def _rule_proof(rule):
        return {"route": rule.route.as_data(), "parameters": rule.parameters.as_data()}

    def status(self):
        active = self.bindings.current()
        pending = len(self.bindings.retirements())
        paused = self.activation.gate.is_paused()
        if active is None:
            return {"mode": "standalone", "authorization": self.local.provider(), "paused": paused,
                    "pending_retirements": pending}
        lease = active.lease
        identity = active.identity
        return {"mode": "managed", "phase": active.phase, "paused": paused,
                "machine_id": identity.machine_id, "binding_generation": identity.generation,
                "policy_version": lease.version, "policy_generation": active.local_generation,
                "lease_expires_at": lease.expires_at, "pending_retirements": pending}
