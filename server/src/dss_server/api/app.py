"""Bounded FastAPI surface for the private TLS ingress socket."""

from dataclasses import dataclass
import re
import sqlite3
from urllib.parse import unquote

from fastapi import FastAPI, Request, Response
from starlette.concurrency import run_in_threadpool

from dss_shared.canonical import canonical_bytes, decode_canonical
from dss_shared.protocol import (
    CENTER_API_OFFER_HEADER, CENTER_API_VERSIONS, CENTER_API_VERSION_HEADER, CENTER_COMPATIBILITY_PATH, MAX_FRAME_BYTES,
)

from dss_server.audit.records import record
from dss_server.authentication.certificates import fingerprint
from dss_server.errors import ServiceError


_VERSION_OFFER = re.compile(r"[1-9][0-9]{0,2}(?:,[1-9][0-9]{0,2}){0,7}")


def response(payload, status=200):
    return Response(canonical_bytes(payload), status_code=status, media_type="application/json",
                    headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})


def _credential(request):
    # Only the TLS ingress can connect to the private Unix listener. It replaces
    # both projection headers unconditionally after certificate verification.
    state = request.headers.getlist("x-dss-tls-verified")
    certs = request.headers.getlist("x-dss-client-certificate")
    if state == ["SUCCESS"] and len(certs) == 1 and len(certs[0]) <= 8192:
        try:
            return fingerprint(unquote(certs[0], errors="strict"))
        except (ValueError, TypeError) as error:
            raise ServiceError("MACHINE_IDENTITY_DENIED", 401) from error
    if state == ["NONE"] and not certs:
        return None
    raise ServiceError("TLS_IDENTITY_UNAVAILABLE", 401)


def _token(request, scheme):
    fields = request.headers.getlist("authorization")
    if len(fields) != 1:
        raise ServiceError("AUTHENTICATION_REQUIRED", 401)
    parts = fields[0].split(" ")
    if len(parts) != 2 or parts[0] != scheme:
        raise ServiceError("AUTHENTICATION_REQUIRED", 401)
    return parts[1]


async def _body(request):
    media = request.headers.get("content-type", "").split(";", 1)[0].lower()
    if media != "application/json":
        raise ServiceError("JSON_REQUIRED", 415)
    data = bytearray()
    async for chunk in request.stream():
        if len(chunk) > MAX_FRAME_BYTES - len(data):
            raise ServiceError("REQUEST_BODY_TOO_LARGE", 413)
        data.extend(chunk)
    return decode_canonical(data)


@dataclass(frozen=True)
class Center:
    database: object
    registry: object
    policies: object
    approvals: object
    administrators: object

    def _handle(self, request, role, fn, data):
        with self.database.write() as db:
            credential = _credential(request)
            if credential is not None and role in ("admin", "enrollment"):
                identity = self.registry.authenticate(db, credential)
                record(db, int(self.registry.clock()), "role_denied", "machine",
                       machine_id=identity.machine_id, generation=identity.generation)
                raise ServiceError("ROLE_DENIED", 403, commit=True)
            if role == "machine" and credential is None:
                raise ServiceError("ROLE_DENIED", 403)
            if role == "enrollment":
                principal = _token(request, "Enrollment")
            elif role == "heartbeat":
                principal = (credential, _token(request, "Retirement") if credential is None else None)
            elif credential is not None:
                principal = self.registry.authenticate(db, credential)
            else:
                principal = self.administrators.authenticate(db, _token(request, "Bearer"))
            return fn(db, principal, data)

    async def call(self, request, role, fn, *, json=False, status=200):
        versions = request.headers.getlist(CENTER_API_VERSION_HEADER)
        # Existing callers of the versioned v1 route can continue to omit the header.
        if versions and versions != ["1"]:
            raise ServiceError("CENTER_PROTOCOL_INCOMPATIBLE", 426)
        data = await _body(request) if json else None
        value = await run_in_threadpool(self._handle, request, role, fn, data)
        return response(value, status)


def create_app(center, *, web_origin=None):
    from . import audit, clients, policies, requests

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False)

    @app.exception_handler(ServiceError)
    async def expected(_request, error):
        payload = {"code": error.code}
        if error.details is not None:
            payload["details"] = error.details
        return response(payload, error.status)

    @app.exception_handler(ValueError)
    async def invalid(_request, _error):
        return response({"code": "INVALID_INPUT"}, 400)

    @app.exception_handler(sqlite3.OperationalError)
    async def unavailable(_request, _error):
        return response({"code": "CENTER_STORAGE_UNAVAILABLE"}, 503)

    @app.get(CENTER_COMPATIBILITY_PATH)
    async def compatibility(request: Request):
        fields = request.headers.getlist(CENTER_API_OFFER_HEADER)
        if len(fields) == 1 and _VERSION_OFFER.fullmatch(fields[0]):
            common = set(CENTER_API_VERSIONS).intersection(map(int, fields[0].split(",")))
            if common:
                return response({"version": max(common)})
        raise ServiceError("CENTER_PROTOCOL_INCOMPATIBLE", 426)

    for module in (clients, policies, requests, audit):
        app.include_router(module.router(center), prefix="/api/v1")
    if web_origin is not None:
        from . import browser

        app.include_router(browser.router(center, web_origin))
    return app
