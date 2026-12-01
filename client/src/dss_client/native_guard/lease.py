"""Admission for local policy and an isolated confirmation of online rules."""

from dss_shared.protocol import ProtocolError, Request

from dss_client.broker.socket_server import GUARD_POLICY_SOCKET
from dss_client.broker.transport import request_once


def usable_locally(snapshot, rule) -> bool:
    if rule.requires_online:
        return False
    if snapshot.mode == "standalone":
        return True
    stamp = getattr(snapshot, "managed", None)
    return snapshot.mode == "managed" and bool(stamp and stamp.valid_now())


def confirm_online(snapshot, operation):
    stamp = snapshot.managed
    if snapshot.mode != "managed" or stamp is None or not stamp.valid_now():
        return False
    try:
        reply = request_once(GUARD_POLICY_SOCKET, Request("policy.confirm_online", {
            "operation": operation, "generation": snapshot.generation, "serial": stamp.serial, "digest": stamp.policy_digest,
        }), timeout=3)
    except (OSError, ProtocolError):
        return False
    return reply.status == "ok" and reply.code == "POLICY_CONFIRMED" and stamp.valid_now()
