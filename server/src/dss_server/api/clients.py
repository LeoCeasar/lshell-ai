"""Bootstrap and authenticated machine heartbeat lanes."""

from fastapi import APIRouter, Request

from dss_shared.canonical import MAX_EXACT_INTEGER
from dss_shared.policy import require_fields

from dss_server.clients.registry import Machine
from dss_server.errors import ServiceError


def router(center):
    routes = APIRouter()

    @routes.post("/clients/register")
    async def register(request: Request):
        def handle(db, token, data):
            require_fields(data, {"csr"})
            identity = center.registry.register(db, token, data["csr"])
            lease = center.policies.initial(db, Machine(identity["machine_id"], identity["binding_generation"]))
            return {**identity, "policy": lease}
        return await center.call(request, "enrollment", handle, json=True, status=201)

    @routes.post("/clients/heartbeat")
    async def heartbeat(request: Request):
        def handle(db, principal, data):
            credential, retirement_token = principal
            ack_fields = {"applied_version", "application_state", "policy_digest", "ack_sequence", "lease_expires_at"}
            require_fields(data, {"kind", "binding_generation"}, {"csr", "event_id", "machine_id"} | ack_fields)
            kind, generation = data["kind"], data["binding_generation"]
            if kind == "unbind":
                expected = {"kind", "binding_generation", "event_id"}
                if credential is None:
                    expected.add("machine_id")
                require_fields(data, expected)
                return center.registry.unbind(db, credential, data["event_id"], generation,
                                              machine_id=data.get("machine_id"), retirement_token=retirement_token)
            if credential is None:
                raise ServiceError("ROLE_DENIED", 403)
            if kind == "renew":
                require_fields(data, {"kind", "binding_generation", "csr"})
                renewed = center.registry.rotate(db, credential, data["csr"])
                if type(generation) is not int or generation != renewed["binding_generation"]:
                    raise ServiceError("STALE_BINDING", 409)
                return renewed
            if kind != "heartbeat":
                raise ServiceError("INVALID_HEARTBEAT_KIND")
            require_fields(data, {"kind", "binding_generation"}, ack_fields)
            machine = center.registry.authenticate(db, credential)
            if type(generation) is not int or generation != machine.generation:
                raise ServiceError("STALE_BINDING", 409)
            current = center.policies.current(db, machine, require_fresh=False)["document"]
            now = int(center.registry.clock())
            if data.keys() & ack_fields:
                require_fields(data, {"kind", "binding_generation"} | ack_fields)
                version, state, digest, seq, lease = (data[field] for field in (
                    "applied_version", "application_state", "policy_digest", "ack_sequence", "lease_expires_at",
                ))
                if (type(version) is not int or version != current["policy_version"] or digest != current["policy_digest"]
                        or type(seq) is not int or not 1 <= seq <= MAX_EXACT_INTEGER or state not in ("applied", "failed")
                        or type(lease) is not int or lease != current["expires_at"] or (state == "applied" and lease <= now)):
                    raise ServiceError("INVALID_POLICY_ACKNOWLEDGEMENT", 409)
                old = db.execute("SELECT applied_version,application_state,applied_digest,ack_sequence,applied_lease_expires FROM clients "
                                 "WHERE machine_id=? AND generation=?", (machine.machine_id, generation)).fetchone()
                new = (version, state, digest, seq, lease)
                if seq < old["ack_sequence"] or (seq == old["ack_sequence"] and tuple(old) != new):
                    raise ServiceError("STALE_POLICY_ACKNOWLEDGEMENT", 409)
                if seq > old["ack_sequence"]:
                    db.execute("UPDATE clients SET applied_version=?,application_state=?,applied_digest=?,ack_sequence=?, "
                               "applied_lease_expires=? WHERE machine_id=? AND generation=?",
                               (*new, machine.machine_id, generation))
                    if state == "applied":
                        db.execute("UPDATE clients SET confirmed_version=?,confirmed_lease_expires=? WHERE machine_id=? AND generation=?",
                                   (version, lease, machine.machine_id, generation))
            db.execute("UPDATE clients SET last_seen=? WHERE machine_id=? AND generation=?", (now, machine.machine_id, generation))
            return {"binding_generation": generation, "policy_version": current["policy_version"],
                    "policy_digest": current["policy_digest"], "lease_expires_at": current["expires_at"],
                    "approvals": center.approvals.notices(db, machine)}
        return await center.call(request, "heartbeat", handle, json=True)

    return routes
