"""Non-root HTTP worker with a Broker-only Unix socket."""

from collections.abc import Mapping
import hashlib
import os
from pathlib import Path
import pwd
import signal
from threading import Event

from dss_shared.canonical import CanonicalError, decode_canonical
from dss_shared.policy import Backend, Decision, PolicyError, require_fields
from dss_shared.protocol import Request, Response

from dss_client.broker.socket_server import Endpoint, serve
from dss_client.broker.transport import request_once
from dss_client.native_guard.runner import _linux_no_new_privileges
from dss_client.native_guard.service import _socket_from_supervisor
from dss_client.policy.gate import PublicationGate
from dss_client.policy.snapshot import (
    ACTIVATED_POLICY, load_activated_snapshot, read_approved_manifest, read_protected_file,
)
from .http import HealthEndpoint, HealthReads
from .inputs import limit, require_scope
from .result import ReadResult


HEALTH_SOCKET = Path("/run/dss/health.sock")
HEALTH_CONFIG = Path("/etc/dss/health.json")
_CONSTRAINTS = {"services", "timeout_seconds", "max_output_bytes", "allow_redirects"}


def endpoints_from_bytes(data, *, generation):
    try:
        value = decode_canonical(data)
    except CanonicalError as exc:
        raise PolicyError("invalid health configuration") from exc
    require_fields(value, {"version", "policy_generation", "services"})
    if (type(value["version"]) is not int or value["version"] != 1
            or type(value["policy_generation"]) is not int or value["policy_generation"] != generation
            or not isinstance(value["services"], Mapping)):
        raise PolicyError("invalid health configuration schema")
    configured = {}
    for key, item in value["services"].items():
        require_fields(item, {"address", "port", "path"}, {"tls"})
        if not key or len(key) > 128:
            raise PolicyError("invalid health service name")
        configured[key] = HealthEndpoint(**item)
    return configured


def dispatcher(policy_reader, probes):
    def dispatch(_peer, request):
        if request.operation != "api.health":
            return Response("error", "UNKNOWN_OPERATION")
        try:
            snapshot = policy_reader()
            forwarded = dict(request.parameters)
            expected = forwarded.pop("policy_generation", None)
            if type(expected) is not int or expected != snapshot.generation:
                return Response("error", "POLICY_UNAVAILABLE")
            rule = snapshot.rules.get(request.operation)
            if (snapshot.mode != "standalone" or rule is None or rule.route is None
                    or rule.route.backend is not Backend.BROKER or rule.requires_online
                    or rule.decision not in (Decision.ALLOW, Decision.RESTRICT)
                    or rule.constraints.values.keys() - _CONSTRAINTS):
                return Response("error", "POLICY_DENIED")
            params = rule.parameters.validate(forwarded)
            return Response("ok", "OK", result=probes(expected).check(None, params, rule.constraints).fields)
        except (OSError, PolicyError):
            return Response("error", "OPERATION_UNAVAILABLE")
    return dispatch


def broker_check(_peer, params, constraints, *, generation, send=request_once):
    service = params.get("service")
    require_scope(constraints, "services", service)
    try:
        worker_uid = pwd.getpwnam("dss-http").pw_uid
    except KeyError as error:
        raise PolicyError("HTTP worker identity is unavailable") from error
    if worker_uid == 0:
        raise PolicyError("HTTP worker must have an unprivileged identity")
    reply = send(HEALTH_SOCKET, Request("api.health", {"service": service, "policy_generation": generation}),
                 timeout=limit(constraints, "timeout_seconds", 30))
    if reply.status != "ok":
        raise PolicyError("health worker rejected the operation")
    data = reply.result
    require_fields(data, {"service", "status", "healthy"})
    status = data["status"]
    if (data["service"] != service or type(status) is not int or not 100 <= status <= 599
            or type(data["healthy"]) is not bool or data["healthy"] != (200 <= status < 300)):
        raise PolicyError("invalid response from health worker")
    return ReadResult(("api.health", service), fields=data, executor_uid=worker_uid)


def main():
    http_user = pwd.getpwnam("dss-http")
    account = pwd.getpwnam("devops")
    if (os.geteuid() in (0, account.pw_uid) or os.geteuid() != http_user.pw_uid
            or os.getuid() != http_user.pw_uid or not _linux_no_new_privileges()):
        raise SystemExit("HTTP worker requires its dedicated unprivileged service account")
    def probes(generation):
        manifest = read_approved_manifest(ACTIVATED_POLICY.parent)
        data = read_protected_file(HEALTH_CONFIG, 64 * 1024)
        if (type(manifest["generation"]) is not int or manifest["generation"] != generation
                or hashlib.sha256(data).hexdigest() != manifest.get("health_config")):
            raise PolicyError("active health configuration drift")
        return HealthReads(endpoints_from_bytes(data, generation=generation))
    dispatch = dispatcher(
        lambda: load_activated_snapshot(ACTIVATED_POLICY), probes,
    )
    endpoint = Endpoint(frozenset({0}), PublicationGate().protect(dispatch))
    stop = Event()
    signal.signal(signal.SIGTERM, lambda _sig, _frame: stop.set())
    signal.signal(signal.SIGINT, lambda _sig, _frame: stop.set())
    with _socket_from_supervisor(HEALTH_SOCKET) as listener:
        serve(listener, endpoint, stop)
    return 0
