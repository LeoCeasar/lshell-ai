"""Same-origin management API. All writes run through the established center transactions."""

import hmac
from importlib.resources import files
from urllib.parse import urlsplit

from fastapi import APIRouter, Request, Response
from starlette.concurrency import run_in_threadpool

from dss_shared.policy import require_fields

from dss_server.audit.records import recent
from dss_server.authentication.browser import BrowserAuthentication, COOKIE, SESSION_LIFETIME, csrf_token
from dss_server.errors import ServiceError
from dss_server.policy.catalog import capabilities
from dss_server.policy.console import ConsolePolicies

from .app import _body, _credential, response


_ASSETS = {"index.html": "text/html", "app.js": "text/javascript", "styles.css": "text/css"}
_ASSET_HEADERS = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
                               "base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
}


def _asset(name):
    media = _ASSETS.get(name)
    if media is None:
        raise ServiceError("ASSET_NOT_FOUND", 404)
    return Response(files("dss_server.web").joinpath(name).read_bytes(), media_type=media, headers=_ASSET_HEADERS)


def checked_origin(value):
    parsed = urlsplit(value)
    if (parsed.scheme != "https" or not parsed.hostname or not value.isascii() or parsed.username is not None
            or parsed.path or parsed.query or parsed.fragment or value != f"https://{parsed.netloc}"
            or parsed.hostname != parsed.hostname.strip() or parsed.netloc != parsed.netloc.lower()
            or any(ord(char) <= 32 or char in "\\%," for char in value) or parsed.port in (0, 443)):
        raise ValueError("web origin must be an HTTPS origin without a path or explicit default port")
    return value


def _browser_only(request):
    if _credential(request) is not None:
        raise ServiceError("ROLE_DENIED", 403)


def _matches_csrf(request, token):
    supplied = request.headers.getlist("x-dss-csrf")
    return (len(supplied) == 1 and len(supplied[0]) == 64 and supplied[0].isascii()
            and hmac.compare_digest(supplied[0], csrf_token(token)))


def _presentation(request):
    return {**request, "reason": None, "allowed_uses": 1,
            "source": {"kind": "authenticated_machine", "ssh_source": None}}


def router(center, web_origin):
    web_origin = checked_origin(web_origin)
    routes = APIRouter()
    authentication = BrowserAuthentication(center.administrators)
    policies = ConsolePolicies(center)

    @routes.get("/")
    def index():
        return _asset("index.html")

    @routes.get("/console-assets/{name}")
    def asset(name: str):
        return _asset(name)

    def same_origin(request):
        if request.headers.getlist("origin") != [web_origin]:
            raise ServiceError("ORIGIN_DENIED", 403)

    async def call(request, handle, *, write=False):
        _browser_only(request)
        if write:
            same_origin(request)
        token = request.cookies.get(COOKIE)
        data = await _body(request) if write else None

        def transact():
            with center.database.write() as db:
                admin = authentication.authenticate(db, token)
                if write and not _matches_csrf(request, token):
                    raise ServiceError("CSRF_DENIED", 403)
                return handle(db, admin, token, data)

        return response(await run_in_threadpool(transact))

    @routes.post("/management/login")
    async def login(request: Request):
        _browser_only(request)
        same_origin(request)
        data = await _body(request)
        require_fields(data, {"username", "password", "otp"})

        def authenticate():
            with center.database.write() as db:
                return authentication.login(db, data["username"], data["password"], data["otp"])

        token = await run_in_threadpool(authenticate)
        result = response({"username": data["username"], "csrf": csrf_token(token)})
        result.set_cookie(COOKIE, token, max_age=SESSION_LIFETIME, secure=True, httponly=True, samesite="strict")
        return result

    @routes.get("/management/session")
    async def session(request: Request):
        return await call(request, lambda _db, admin, token, _data: {"username": admin.username, "csrf": csrf_token(token)})

    @routes.post("/management/logout")
    async def logout(request: Request):
        def handle(db, admin, token, data):
            require_fields(data, set())
            authentication.logout(db, admin.actor, token)
            return {"signed_out": True}

        result = await call(request, handle, write=True)
        result.delete_cookie(COOKIE, secure=True, httponly=True, samesite="strict")
        return result

    @routes.get("/management/requests")
    async def requests(request: Request):
        subset = request.query_params.get("scope", "pending")
        return await call(request, lambda db, _admin, _token, _data: {
            "requests": center.approvals.recent(db, pending=subset != "all"),
        })

    @routes.get("/management/requests/{request_id}")
    async def request_detail(request: Request, request_id: str):
        return await call(request, lambda db, _admin, _token, _data: _presentation(center.approvals.detail(db, request_id)))

    @routes.post("/management/requests/{request_id}/{verb}")
    async def request_action(request: Request, request_id: str, verb: str):
        def handle(db, admin, _token, data):
            require_fields(data, {"confirmed", "expected_state", "expected_digest", "expected_issue_revision"}, {"otp"})
            if verb not in ("approve", "generate-code", "reject", "revoke"):
                raise ServiceError("ACTION_NOT_FOUND", 404)
            if data["confirmed"] is not True:
                raise ServiceError("CONFIRMATION_REQUIRED", 403)
            current = center.approvals.detail(db, request_id)
            revision = data["expected_issue_revision"]
            if (type(revision) is not int or (data["expected_state"], data["expected_digest"], revision)
                    != (current["state"], current["digest"], current["issue_revision"])):
                raise ServiceError("REQUEST_CHANGED", 409, commit=True)
            if verb in ("approve", "generate-code"):
                authentication.step_up(db, admin.actor, data.get("otp"))
            return center.approvals.administrator_action(db, request_id, verb, admin.actor)

        return await call(request, handle, write=True)

    @routes.get("/management/audit")
    async def audit(request: Request):
        def handle(db, _admin, _token, _data):
            query = request.query_params.multi_items()
            if query and (len(query) != 1 or query[0][0] != "before" or not query[0][1].isascii()
                          or not query[0][1].isdecimal() or len(query[0][1]) > 16):
                raise ServiceError("INVALID_AUDIT_CURSOR")
            return {"events": recent(db, before=int(query[0][1]) if query else None)}

        return await call(request, handle)

    @routes.get("/management/machines")
    async def machines(request: Request):
        return await call(request, lambda db, _admin, _token, _data: {
            "machines": policies.machines(db), "groups": policies.groups(db),
        })

    @routes.get("/management/policy/catalog")
    async def catalog(request: Request):
        return await call(request, lambda _db, _admin, _token, _data: {"capabilities": capabilities()})

    @routes.get("/management/policy/{scope}/{target}")
    async def policy_detail(request: Request, scope: str, target: str):
        return await call(request, lambda db, _admin, _token, _data: policies.details(db, scope, target))

    @routes.post("/management/policy/preview")
    async def preview(request: Request):
        def handle(db, _admin, _token, data):
            require_fields(data, {"candidate"})
            return policies.plan(db, data["candidate"]).view()

        return await call(request, handle, write=True)

    @routes.post("/management/policy/publish")
    async def publish(request: Request):
        def handle(db, admin, _token, data):
            require_fields(data, {"candidate", "confirmation"}, {"otp"})
            plan = policies.plan(db, data["candidate"])
            policies.verify_confirmation(plan, data["confirmation"])
            if plan.requires_otp:
                authentication.step_up(db, admin.actor, data.get("otp"))
            return policies.publish(db, plan, admin.actor)

        return await call(request, handle, write=True)

    return routes
