"""Approved execution summary ingestion and administrator audit queries."""

from fastapi import APIRouter, Request

from dss_shared.policy import require_fields

from dss_server.audit.records import recent
from dss_server.errors import ServiceError


def router(center):
    routes = APIRouter()

    @routes.post("/audit/batch")
    async def batch(request: Request):
        def handle(db, machine, data):
            require_fields(data, {"events"})
            events = data["events"]
            if not isinstance(events, tuple) or not 1 <= len(events) <= 32:
                raise ServiceError("INVALID_SUMMARY_BATCH")
            return {"acknowledgements": [center.approvals.submit_summary(db, machine, item) for item in events]}
        return await center.call(request, "machine", handle, json=True)

    @routes.get("/audit")
    async def events(request: Request):
        def handle(db, _admin, _data):
            fields = request.query_params.multi_items()
            before = None
            if fields:
                if (len(fields) != 1 or fields[0][0] != "before" or len(fields[0][1]) > 16
                        or not fields[0][1].isascii() or not fields[0][1].isdecimal()):
                    raise ServiceError("INVALID_AUDIT_CURSOR")
                before = int(fields[0][1])
            return {"events": recent(db, before=before)}
        return await center.call(request, "admin", handle)

    return routes
