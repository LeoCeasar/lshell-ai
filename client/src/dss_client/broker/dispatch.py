"""Gate registered Broker handlers on validated local policy."""

from collections.abc import Mapping
from contextlib import nullcontext
from dataclasses import dataclass, field
import logging
import os
import sqlite3
from types import MappingProxyType
from typing import Callable

from dss_shared.authorization import identifier, operation_name
from dss_shared.canonical import canonical_bytes
from dss_shared.policy import Backend, Decision, PolicyError, SCOPES
from dss_shared.protocol import MAX_LOCAL_OUTPUT_BYTES, Request, Response

from dss_client.audit.execution_log import ExecutionEvent
from dss_client.authorization.provider import ApprovalProvider
from dss_client.handlers.result import ReadResult
from dss_client.native_guard.lease import usable_locally
from .execution import OperationBusy


_LOG = logging.getLogger(__name__)


def guard_policy_dispatch(policy_reader, remote_provider):
    def confirm(_peer, request):
        params = request.parameters
        if (request.operation != "policy.confirm_online" or params.keys() != {"operation", "generation", "serial", "digest"}
                or not operation_name(params["operation"]) or type(params["generation"]) is not int):
            return Response("error", "INVALID_PARAMETERS")
        try:
            policy = policy_reader()
        except (OSError, PolicyError):
            return Response("error", "POLICY_UNAVAILABLE")
        stamp = policy.managed
        rule = policy.rules.get(params["operation"])
        if (stamp is None or policy.generation != params["generation"] or stamp.serial != params["serial"]
                or stamp.policy_digest != params["digest"] or not stamp.valid_now() or rule is None
                or not rule.requires_online or rule.decision not in (Decision.ALLOW, Decision.RESTRICT)
                or rule.route is None or rule.route.backend is not Backend.LOCAL_GUARD or remote_provider is None
                or not remote_provider.confirms_online(policy) or not stamp.valid_now()):
            return Response("error", "POLICY_UNAVAILABLE")
        return Response("ok", "POLICY_CONFIRMED")

    return confirm


@dataclass(frozen=True)
class Handler:
    run: Callable | None
    enforced_constraints: frozenset[str] = frozenset()
    scope_parameters: Mapping = field(default_factory=dict)
    resolve_for_approval: Callable | None = None
    bind_generation: bool = False
    apply_approved: Callable | None = None

    def __post_init__(self):
        implemented = frozenset(self.enforced_constraints)
        scopes = dict(self.scope_parameters)
        if scopes.keys() - (SCOPES & implemented):
            raise ValueError("handler selectors must match implemented policy scopes")
        object.__setattr__(self, "enforced_constraints", implemented)
        object.__setattr__(self, "scope_parameters", MappingProxyType(scopes))


class UserDispatcher:
    def __init__(self, policy_reader, provider: ApprovalProvider, handlers: Mapping[str, Handler],
                 *, slots=None, audit=None, remote_provider=None):
        self.policy_reader = policy_reader
        self.provider = provider
        self.remote_provider = remote_provider
        if any(name.startswith(("admin.", "client.", "approval.")) for name in handlers):
            raise ValueError("reserved operation namespace")
        self.handlers = MappingProxyType(dict(handlers))
        self.slots = slots
        self.audit = audit

    def __call__(self, peer, request: Request) -> Response:
        name = request.operation
        if name.startswith("admin."):
            denied = getattr(self.provider, "access_denied", None)
            if denied is not None:
                denied(peer.uid)
            return Response("error", "UNKNOWN_OPERATION")
        if name == "client.status":
            return self._status(request)
        if name in ("approval.status", "approval.result"):
            if request.parameters.keys() != {"request_id"} or not identifier(request.parameters["request_id"]):
                return Response("error", "INVALID_PARAMETERS")
            request_id = request.parameters["request_id"]
            previous = self.provider.lookup(request_id, uid=peer.uid)
            if self.remote_provider is not None and previous.status == "ok":
                view = self.remote_provider.refresh(request_id, previous.result)
                return Response("ok", "OK", request_id=request_id, result=view)
            return previous
        authorized = self.authorize(request)
        if isinstance(authorized, Response):
            return authorized
        policy, rule, handler, params = authorized
        try:
            with self.slots(peer.uid).hold() if self.slots is not None else nullcontext():
                if policy.managed is not None and not policy.managed.valid_now():
                    return Response("error", "POLICY_UNAVAILABLE")
                if rule.decision is Decision.APPROVAL:
                    return self._request_approval(peer, request, policy, handler, params, rule)
                extra = {"generation": policy.generation} if handler.bind_generation else {}
                try:
                    result = handler.run(peer, params, rule.constraints, **extra)
                except (OSError, PolicyError) as error:
                    if self.audit is None:
                        raise
                    timed_out = isinstance(error, TimeoutError)
                    result = ReadResult(
                        (name,), exit_code=None, timed_out=timed_out,
                        error_code="COMMAND_TIMEOUT" if timed_out else "OPERATION_UNAVAILABLE",
                    )
                if isinstance(result, ReadResult):
                    return self._finish_read(peer, name, params, policy.generation, result, rule.constraints.values)
                if self.audit is not None:
                    return Response("error", "RESULT_NOT_AUDITABLE")
                return Response("ok", "OK", result=result)
        except OperationBusy:
            return Response("error", "OPERATION_BUSY")
        except (OSError, PolicyError):
            return Response("error", "OPERATION_UNAVAILABLE")

    def authorize(self, request: Request):
        """Validate the same live policy before creating or executing an approval."""
        name = request.operation
        try:
            policy = self.policy_reader()
        except (OSError, PolicyError):
            return Response("error", "POLICY_UNAVAILABLE")
        rule = policy.rules.get(name)
        if rule is None:
            return Response("error", "UNKNOWN_OPERATION")
        if rule.route is None:
            return Response("error", "POLICY_DENIED")
        managed_online = policy.mode == "managed" and rule.requires_online and self.remote_provider is not None
        if managed_online:
            online = (self.remote_provider.available_for(policy) if rule.decision is Decision.APPROVAL
                      else self.remote_provider.confirms_online(policy))
            if not online:
                return Response("error", "POLICY_UNAVAILABLE")
        elif not usable_locally(policy, rule):
            return Response("error", "POLICY_UNAVAILABLE")
        if rule.route.backend is not Backend.BROKER:
            return Response("error", "WRONG_BACKEND")
        try:
            params = rule.parameters.validate(request.parameters)
        except PolicyError:
            return Response("error", "INVALID_PARAMETERS")
        if rule.decision is Decision.APPROVAL:
            available = self.provider.available if policy.mode == "standalone" else (
                self.remote_provider is not None and self.remote_provider.available_for(policy)
            )
            if not available:
                return Response("error", "AUTHORIZATION_UNAVAILABLE")
        handler = self.handlers.get(rule.route.handler)
        if handler is None:
            return Response("error", "OPERATION_UNAVAILABLE")
        if rule.decision is not Decision.APPROVAL and (handler.run is None or handler.apply_approved is not None):
            return Response("error", "POLICY_DENIED")
        constraints = rule.constraints.values
        if constraints.keys() - handler.enforced_constraints:
            return Response("error", "POLICY_CONSTRAINT_UNSUPPORTED")
        for scope, field_name in handler.scope_parameters.items():
            if scope in constraints and params.get(field_name) not in constraints[scope]:
                return Response("error", "POLICY_DENIED")
        return policy, rule, handler, params

    def _finish_read(self, peer, operation, params, generation, result, constraints):
        if self.audit is None:
            return Response("error", "AUDIT_UNAVAILABLE")
        budget = min(MAX_LOCAL_OUTPUT_BYTES, constraints.get("max_output_bytes", MAX_LOCAL_OUTPUT_BYTES))
        fields = self.audit.redactor.value(result.fields)
        redacted_bytes = len(canonical_bytes(fields)) if fields else 0
        fields_clipped = redacted_bytes > budget
        stdout, stderr, streams_clipped = self.audit.redactor.streams(
            result.stdout, result.stderr, limit=max(0, budget - redacted_bytes),
        )
        try:
            saved = self.audit.append(ExecutionEvent(
                uid=peer.uid, pid=peer.pid, generation=generation, backend="broker",
                operation=operation, parameters=params, argv=result.argv,
                executor_uid=os.geteuid() if result.executor_uid is None else result.executor_uid,
                exit_code=result.exit_code, stdout=stdout, stderr=stderr,
                truncated=result.truncated or streams_clipped or fields_clipped,
                timed_out=result.timed_out, fields=fields if not fields_clipped else {},
                error_code=result.error_code,
            ))
        except (OSError, ValueError):
            _LOG.error("local audit failed while completing a read operation")
            return Response("error", "AUDIT_UNAVAILABLE")
        payload = {key: saved[key] for key in ("stdout", "stderr", "exit_code", "truncated", "timed_out")}
        if fields and not fields_clipped:
            payload["data"] = fields
        if result.error_code is not None:
            return Response("error", result.error_code, result=payload)
        if payload["timed_out"]:
            return Response("error", "COMMAND_TIMEOUT", result=payload)
        if payload["exit_code"] != 0:
            return Response("error", "COMMAND_FAILED", result=payload)
        return Response("ok", "OK", result=payload)

    def _request_approval(self, peer, request, policy, handler, params, rule):
        if handler.resolve_for_approval is None:
            return Response("error", "OPERATION_UNAVAILABLE")
        resource_id = handler.resolve_for_approval(peer, params, rule.constraints)
        if not identifier(resource_id):
            return Response("error", "POLICY_DENIED")
        if policy.mode == "managed":
            return self.remote_provider.request(
                peer.uid, Request(request.operation, params), policy=policy, resource_id=resource_id, pid=peer.pid,
            )
        return self.provider.request(
            peer.uid, Request(request.operation, params), generation=policy.generation,
            resource_id=resource_id, pid=peer.pid,
        )

    def _status(self, request):
        if request.parameters:
            return Response("error", "INVALID_PARAMETERS")
        try:
            policy = self.policy_reader()
        except (OSError, PolicyError):
            result = {"broker": True, "policy_available": False}
            if self.remote_provider is not None:
                try:
                    binding = self.remote_provider.bindings.current()
                except (OSError, ValueError, sqlite3.Error):
                    binding = None
                if binding is not None:
                    result.update({"mode": "managed", "phase": binding.phase,
                                   "binding_generation": binding.identity.generation, "authorization": "unavailable"})
            return Response("ok", "OK", result=result)
        standalone = policy.mode == "standalone"
        managed = policy.managed if policy.mode == "managed" else None
        result = {
            "broker": True, "mode": policy.mode, "policy_generation": policy.generation,
            "policy_available": standalone or bool(managed and managed.valid_now()),
            "authorization": getattr(self.provider, "name", "disabled") if standalone else "unavailable",
        }
        if managed is not None:
            result.update({"binding_generation": managed.binding_generation, "policy_version": managed.policy_version,
                           "lease_expires_at": managed.expires_at})
            if self.remote_provider is not None and self.remote_provider.available_for(policy):
                result["authorization"] = "remote"
        return Response("ok", "OK", result=result)
