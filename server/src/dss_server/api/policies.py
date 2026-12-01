"""Policy retrieval and authenticated publication."""

from fastapi import APIRouter, Request

from dss_shared.authorization import identifier
from dss_shared.policy import require_fields

from dss_server.errors import ServiceError


def router(center):
    routes = APIRouter()

    @routes.get("/policies/current")
    async def current(request: Request):
        return await center.call(request, "machine", lambda db, machine, _: center.policies.current(db, machine, renew=True))

    @routes.put("/policies")
    async def publish(request: Request):
        def handle(db, admin, data):
            require_fields(data, {"machine_id", "expected_binding_generation", "expected_version", "policy"}, {"confirmation_digest"})
            if not identifier(data["machine_id"]):
                raise ServiceError("INVALID_MACHINE_ID")
            machine = center.registry.active(db, data["machine_id"])
            if type(data["expected_binding_generation"]) is not int or data["expected_binding_generation"] != machine.generation:
                raise ServiceError("STALE_BINDING", 409)
            grouped = db.execute("SELECT 1 FROM console_policy_sources WHERE machine_id=? AND generation=? AND group_name IS NOT NULL",
                                 (machine.machine_id, machine.generation)).fetchone()
            if grouped:
                raise ServiceError("POLICY_MANAGED_BY_CONSOLE", 409)
            return center.policies.publish(db, machine, data["policy"], expected=data["expected_version"],
                                           confirmation=data.get("confirmation_digest"), actor=admin)
        return await center.call(request, "admin", handle, json=True)

    return routes
