"""Capabilities the center can describe and the reviewed rules it can accept."""

import re

from dss_shared.policy import PRODUCT_HARD_DENY, Rule

from dss_server.errors import ServiceError


_CANDIDATE = {
    "system.uptime": ("local_guard", "dssctl system uptime", ()),
    "system.cpu": ("local_guard", "dssctl system cpu", ()),
    "system.memory": ("local_guard", "dssctl system memory", ()),
    "system.disk_usage": ("local_guard", "dssctl system disk-usage", ()),
    "gpu.status": ("local_guard", "dssctl gpu status", ()),
    "system.dmesg.read": ("broker", "dssctl system dmesg", ("max_lines",)),
    "system.journalctl.read": ("broker", "dssctl system journalctl", ("max_lines",)),
    "docker.ps": ("broker", "dssctl docker ps", ("containers",)),
    "docker.inspect": ("broker", "dssctl docker inspect <container>", ("containers",)),
    "docker.logs": ("broker", "dssctl docker logs <container>", ("containers", "max_lines")),
    "docker.restart": ("broker", "dssctl docker restart <container>", ("containers", "cooldown_seconds")),
    "api.health": ("broker", "dssctl api health <service>", ("services",)),
}

# Display-only V1.2 capability identifiers. The tests compare these with the client inventory.
_PLANNED = frozenset("""
    api.benchmark api.custom api.flush_cache api.inference api.loads api.metrics api.models api.server_info api.test api.weights.update
    compose.down compose.logs compose.ps compose.up deployment.modify deployment.read
    docker.container.delete docker.copy docker.exec.diagnostic docker.image.delete docker.images docker.networks docker.pull
    docker.run.template docker.start docker.stats docker.stop docker.volume.delete docker.volumes
    filesystem.model.read filesystem.navigate filesystem.production.delete filesystem.read filesystem.workspace.write
    gpu.benchmark gpu.configure gpu.monitor gpu.nvlink.read gpu.processes gpu.query gpu.reset gpu.topology
    hardware.detail hardware.pcie network.modify network.status rdma.benchmark rdma.status
    system.block_devices system.info system.kernel.modify system.logs.clear system.performance system.process.signal
    system.processes.read system.reboot system.service.restart system.service.start system.service.status system.service.stop system.shutdown
""".split())
_UNSUPPORTED = frozenset({"docker.prune"})
_LIMITS = {"max_output_bytes": 2 * 1024 * 1024, "timeout_seconds": 30, "cooldown_seconds": 7 * 24 * 3600}
_TARGET = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")


def _decisions(capability):
    if capability == "docker.restart":
        return ["deny", "approval"]
    if "containers" in _CANDIDATE[capability][2] or "services" in _CANDIDATE[capability][2]:
        return ["deny", "restrict"]
    return ["deny", "restrict", "allow"]


def _constraints(capability):
    _, _, fields = _CANDIDATE[capability]
    ceilings = {name: value for name, value in _LIMITS.items() if name != "cooldown_seconds" or name in fields}
    if "max_lines" in fields:
        ceilings["max_lines"] = 2000 if capability == "docker.logs" else 500
    for scope in ("containers", "services"):
        if scope in fields:
            ceilings[scope] = 64
    return ceilings


def capabilities():
    result = []
    for operation in sorted(set(_CANDIDATE) | _PLANNED | _UNSUPPORTED | PRODUCT_HARD_DENY):
        editable = operation in _CANDIDATE
        status = "reviewed" if editable else ("hard_deny" if operation in PRODUCT_HARD_DENY else
                                              "unsupported" if operation in _UNSUPPORTED else "planned")
        backend, example, _ = _CANDIDATE.get(operation, (None, None, ()))
        result.append({"id": operation, "category": operation.split(".")[0], "editable": editable,
                       "status": status, "backend": backend, "example": example,
                       "default_decision": "hard_deny" if status == "hard_deny" else "deny",
                       "minimum_decision": "approval" if operation == "docker.restart" else None,
                       "decisions": _decisions(operation) if editable else [],
                       "limits": _constraints(operation) if editable else {}})
    return result


def check_rule(capability, data):
    if capability not in _CANDIDATE:
        raise ServiceError("INVALID_CAPABILITY_RULE")
    if data is None:
        return None
    rule = Rule.from_data(data)
    constraints = rule.constraints.as_data()
    limits = _constraints(capability)
    if rule.decision.value not in _decisions(capability) or constraints.keys() - limits.keys():
        raise ServiceError("INVALID_CAPABILITY_RULE")
    for name, value in constraints.items():
        if name in ("services", "containers"):
            if len(value) > limits[name] or any(not _TARGET.fullmatch(target) for target in value):
                raise ServiceError("INVALID_CAPABILITY_RULE")
        elif value > limits[name] or (name == "cooldown_seconds" and value < 1800):
            raise ServiceError("INVALID_CAPABILITY_RULE")
    if rule.decision.value != "deny" and any(not constraints.get(scope) for scope in ("containers", "services") if scope in limits):
        raise ServiceError("INVALID_CAPABILITY_RULE")
    return {"decision": rule.decision.value, "constraints": constraints, "requires_online": rule.requires_online}
