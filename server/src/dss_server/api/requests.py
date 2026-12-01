"""Operation request and authorization routes."""

from fastapi import APIRouter, Request

from dss_shared.policy import require_fields

from dss_server.clients.registry import Machine


def router(center):
    routes = APIRouter()
    approvals = center.approvals

    @routes.post("/requests")
    async def create(request: Request):
        return await center.call(request, "machine", approvals.create, json=True, status=201)

    @routes.get("/requests")
    async def listing(request: Request):
        return await center.call(request, "admin", lambda db, _, _data: {"requests": approvals.recent(db)})

    @routes.get("/requests/{request_id}")
    async def detail(request: Request, request_id: str):
        def handle(db, principal, _data):
            machine = principal if isinstance(principal, Machine) else None
            return approvals.detail(db, request_id, machine)
        return await center.call(request, "either", handle)

    def admin_action(verb):
        async def invoke(request: Request, request_id: str):
            def handle(db, administrator, data):
                require_fields(data, set())
                return approvals.administrator_action(db, request_id, verb, administrator)
            return await center.call(request, "admin", handle, json=True)
        return invoke

    for verb in ("approve", "generate-code", "reject", "revoke"):
        routes.add_api_route("/requests/{request_id}/" + verb, admin_action(verb), methods=["POST"], name=verb)

    @routes.post("/requests/{request_id}/redeem")
    async def redeem(request: Request, request_id: str):
        return await center.call(request, "machine", lambda db, machine, data: approvals.redeem(db, machine, request_id, data), json=True)

    @routes.post("/requests/{request_id}/consume")
    async def consume(request: Request, request_id: str):
        return await center.call(request, "machine", lambda db, machine, data: approvals.consume(db, machine, request_id, data), json=True)

    @routes.post("/requests/{request_id}/result")
    async def result(request: Request, request_id: str):
        return await center.call(request, "machine", lambda db, machine, data:
                                 approvals.submit_summary(db, machine, data, request_id=request_id), json=True)

    return routes
