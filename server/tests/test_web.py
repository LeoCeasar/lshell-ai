"""Browser management contracts using the same SQLite center and machine API."""

import hashlib
import hmac
from pathlib import Path
import re

from fastapi.testclient import TestClient
import pytest

from test_api_contract import OPERATION, PUBLIC, ROOT, _heartbeat, _publication, _register, center


ORIGIN = "https://dss.test"
WEB = "/management"
SEED = b"12345678901234567890"
PASSWORD = "correct fixture password"


def otp(now):
    value = hmac.digest(SEED, (now // 30).to_bytes(8, "big"), hashlib.sha1)
    offset = value[-1] & 15
    return f"{(int.from_bytes(value[offset:offset + 4], 'big') & 0x7fffffff) % 1_000_000:06d}"


@pytest.fixture
def web(center):
    from dss_server.api.app import create_app

    api, admin, tokens, _key, db = center
    service = api.app.state.fixture_center
    clock = api.app.state.fixture_clock
    with db.write() as conn:
        service.administrators.configure_totp(conn, "admin", PASSWORD, SEED)
    with TestClient(create_app(service, web_origin=ORIGIN), base_url=ORIGIN, headers=PUBLIC) as browser:
        yield browser, api, admin, tokens, clock


def login(browser, clock, *, headers=None):
    return browser.post(WEB + "/login", headers={"Origin": ORIGIN} if headers is None else headers,
                        json={"username": "admin", "password": PASSWORD, "otp": otp(clock[0])})


def csrf(browser, clock):
    result = login(browser, clock)
    assert result.status_code == 200, result.text
    return {"Origin": ORIGIN, "X-DSS-CSRF": result.json()["csrf"]}


def test_https_session_is_bound_to_browser_origin_and_expires(web):
    browser, _, admin, _, clock = web
    assert browser.get(WEB + "/session", headers=admin).status_code == 401
    assert login(browser, clock, headers={"Origin": "https://elsewhere.test"}).status_code == 403
    result = login(browser, clock)
    assert result.status_code == 200
    cookie = result.headers["set-cookie"]
    assert "__Host-dss-session=" in cookie and all(term in cookie for term in ("Secure", "HttpOnly", "SameSite=strict", "Path=/"))
    assert browser.get(WEB + "/session").json()["csrf"] == result.json()["csrf"]
    assert login(browser, clock).status_code == 401
    assert browser.post(WEB + "/logout", headers={"Origin": ORIGIN}, json={}).status_code == 403
    assert browser.post(WEB + "/logout", headers={"Origin": ORIGIN, "X-DSS-CSRF": result.json()["csrf"]}, json={}).status_code == 200
    assert browser.get(WEB + "/session").status_code == 401
    clock[0] += 30
    assert login(browser, clock).status_code == 200
    clock[0] += 900
    assert browser.get(WEB + "/session").status_code == 401


def test_authenticator_errors_are_bounded_and_reused_codes_stay_denied(web):
    browser, _, _, _, clock = web
    for _ in range(8):
        reply = browser.post(WEB + "/login", headers={"Origin": ORIGIN},
                             json={"username": "admin", "password": "wrong password", "otp": otp(clock[0])})
        assert reply.status_code == 401
    assert login(browser, clock).status_code == 429
    clock[0] += 300
    assert login(browser, clock).status_code == 200
    assert login(browser, clock).status_code == 401


def test_approval_actions_bind_confirmation_to_request_and_hide_short_code(web):
    browser, api, admin, tokens, clock = web
    machine, _ = _register(api, tokens[0])
    _publication(api, admin)
    assert _heartbeat(api, machine).status_code == 200
    for name in ("first", "second", "reject-me"):
        assert api.post(ROOT + "/requests", headers=machine, json={**OPERATION, "request_id": name}).status_code == 201
    headers = csrf(browser, clock)
    path = WEB + "/requests/first"
    details = browser.get(path).json()
    assert details["binding"]["resource_id"] == OPERATION["resource_id"]
    assert details["reason"] is None and details["allowed_uses"] == 1
    assert browser.get(path, headers=machine).status_code == 403
    data = {"confirmed": True, "expected_state": "PENDING", "expected_digest": details["digest"], "expected_issue_revision": 0}
    clock[0] += 30
    assert browser.post(path + "/generate-code", headers=headers,
                        json={**data, "confirmed": False, "otp": otp(clock[0])}).status_code == 403
    assert browser.post(path + "/generate-code", headers=headers, json=data).status_code == 403
    assert browser.post(path + "/generate-code", headers={"Origin": ORIGIN}, json={**data, "otp": otp(clock[0])}).status_code == 403
    issued = browser.post(path + "/generate-code", headers=headers, json={**data, "otp": otp(clock[0])})
    assert issued.status_code == 200 and issued.json()["state"] == "CODE_ISSUED"
    assert issued.headers["cache-control"] == "no-store"
    code = issued.json()["code"]
    assert len(code) == 8 and code.isascii() and code.isdecimal()
    assert browser.get(path).json()["grant_expires_at"] == issued.json()["expires_at"]
    assert browser.post(path + "/generate-code", headers=headers, json={**data, "otp": otp(clock[0])}).status_code == 409
    for destination in (path, WEB + "/requests", WEB + "/audit"):
        assert '"code":"' + code + '"' not in browser.get(destination).text
    second = browser.get(WEB + "/requests/second").json()
    approved = {**data, "expected_digest": second["digest"]}
    assert browser.post(WEB + "/requests/second/approve", headers=headers,
                        json={**approved, "otp": otp(clock[0])}).status_code == 403
    clock[0] += 30
    assert browser.post(WEB + "/requests/second/approve", headers=headers,
                        json={**approved, "otp": otp(clock[0])}).json()["state"] == "APPROVED"
    assert browser.post(WEB + "/requests/second/revoke", headers=headers,
                        json={**approved, "expected_state": "APPROVED"}).json()["state"] == "REVOKED"
    rejected = browser.get(WEB + "/requests/reject-me").json()
    assert browser.post(WEB + "/requests/reject-me/reject", headers=headers,
                        json={**data, "expected_digest": rejected["digest"]}).json()["state"] == "REJECTED"
    audit = browser.get(WEB + "/audit").json()["events"]
    assert any(event["request_id"] == "first" and event.get("request_context", {}).get("requester_uid") == 1024 for event in audit)


def test_reissue_requires_the_current_code_revision_even_with_a_fresh_factor(web):
    browser, api, admin, tokens, clock = web
    machine, _ = _register(api, tokens[0])
    _publication(api, admin)
    assert _heartbeat(api, machine).status_code == 200
    api_path = ROOT + "/requests/rotate-code"
    assert api.post(ROOT + "/requests", headers=machine, json={**OPERATION, "request_id": "rotate-code"}).status_code == 201
    assert api.post(api_path + "/generate-code", headers=admin, json={}).status_code == 200
    headers = csrf(browser, clock)
    browser_path = WEB + "/requests/rotate-code"
    view = browser.get(browser_path).json()
    data = {"confirmed": True, "expected_state": "CODE_ISSUED", "expected_digest": view["digest"], "expected_issue_revision": 1}
    clock[0] += 30
    result = browser.post(browser_path + "/generate-code", headers=headers, json={**data, "otp": otp(clock[0])})
    assert result.status_code == 200, result.text
    clock[0] += 30
    stale = browser.post(browser_path + "/generate-code", headers=headers, json={**data, "otp": otp(clock[0])})
    assert stale.status_code == 409 and stale.json()["code"] == "REQUEST_CHANGED"
    assert api.post(api_path + "/redeem", headers=machine, json={"code": result.json()["code"], "redeemer_uid": 1042}).status_code == 200


def preview(browser, headers, candidate, *, status=200):
    result = browser.post(WEB + "/policy/preview", headers=headers, json={"candidate": candidate})
    assert result.status_code == status, result.text
    return result.json()


def publish(browser, headers, candidate, digest, *, otp_code=None, status=200):
    data = {"candidate": candidate, "confirmation": digest}
    if otp_code is not None:
        data["otp"] = otp_code
    reply = browser.post(WEB + "/policy/publish", headers=headers, json=data)
    assert reply.status_code == status, reply.text
    return reply.json()


def test_group_preview_atomicity_local_status_and_rollback(web):
    browser, api, admin, tokens, clock = web
    machine_a, _ = _register(api, tokens[0])
    machine_b, _ = _register(api, tokens[1])
    headers = csrf(browser, clock)
    create = {"scope": "group", "target": "linux-test", "action": "edit", "changes": {}}
    assert publish(browser, headers, create, preview(browser, headers, create)["digest"])["versions"] == {}

    def join(name):
        candidate = {"scope": "machine", "target": name, "action": "edit", "group": "linux-test", "changes": {}}
        return publish(browser, headers, candidate, preview(browser, headers, candidate)["digest"])

    assert join("fixture-a")["versions"] == {"fixture-a": 2}
    group_edit = {**create, "changes": {
        "docker.restart": {"decision": "approval", "constraints": {"containers": ["fixture"]}},
        "api.health": {"decision": "restrict", "constraints": {"services": ["health-demo"], "timeout_seconds": 5}},
    }}
    proposed = preview(browser, headers, group_edit)
    assert proposed["requires_otp"] and [target["machine_id"] for target in proposed["machines"]] == ["fixture-a"]
    assert publish(browser, headers, group_edit, proposed["digest"], status=403)["code"] == "SECOND_FACTOR_REQUIRED"
    assert join("fixture-b")["versions"] == {"fixture-b": 2}
    refused_legacy = api.put(ROOT + "/policies", headers=admin, json={
        "machine_id": "fixture-b", "expected_version": 2, "expected_binding_generation": 1,
        "policy": {"version": 2, "default_action": "deny", "permissions": {}},
    })
    assert refused_legacy.status_code == 409 and refused_legacy.json()["code"] == "POLICY_MANAGED_BY_CONSOLE"
    clock[0] += 30
    assert publish(browser, headers, group_edit, proposed["digest"], otp_code=otp(clock[0]), status=409)["code"] == "POLICY_PREVIEW_CHANGED"
    proposed = preview(browser, headers, group_edit)
    updates = publish(browser, headers, group_edit, proposed["digest"], otp_code=otp(clock[0]))
    assert updates["versions"] == {"fixture-a": 3, "fixture-b": 3}
    assert api.get(ROOT + "/policies/current", headers=machine_a).json()["document"]["policy"]["permissions"]["api.health"]["constraints"] == {
        "services": ["health-demo"], "timeout_seconds": 5,
    }
    machine_view = {entry["machine_id"]: entry for entry in browser.get(WEB + "/machines").json()["machines"]}
    assert machine_view["fixture-a"]["published_version"] == 3
    assert machine_view["fixture-a"]["confirmed_version"] is None
    assert machine_view["fixture-a"]["application_state"] == "pending"
    lease = api.get(ROOT + "/policies/current", headers=machine_a).json()["document"]
    ack = {"kind": "heartbeat", "binding_generation": 1, "applied_version": 3, "application_state": "applied",
           "policy_digest": lease["policy_digest"], "lease_expires_at": lease["expires_at"], "ack_sequence": 1}
    assert _heartbeat(api, machine_a, ack).status_code == 200
    assert browser.get(WEB + "/machines").json()["machines"][0]["application_state"] == "applied"

    override = {"scope": "machine", "target": "fixture-a", "action": "edit", "changes": {
        "docker.restart": {"decision": "deny"},
    }}
    decision = preview(browser, headers, override)
    assert not decision["requires_otp"]
    assert publish(browser, headers, override, decision["digest"])["versions"] == {"fixture-a": 4}
    failed = api.get(ROOT + "/policies/current", headers=machine_a).json()["document"]
    assert _heartbeat(api, machine_a, {**ack, "applied_version": 4, "application_state": "failed", "ack_sequence": 2,
                                       "policy_digest": failed["policy_digest"], "lease_expires_at": failed["expires_at"]}).status_code == 200
    details = browser.get(WEB + "/machines").json()["machines"][0]
    assert details["application_state"] == "failed" and details["confirmed_version"] == 3
    rollback = {"scope": "group", "target": "linux-test", "action": "rollback", "version": 1}
    assert publish(browser, headers, rollback, preview(browser, headers, rollback)["digest"])["versions"] == {"fixture-a": 5, "fixture-b": 4}
    assert api.get(ROOT + "/policies/current", headers=machine_b).json()["document"]["policy"]["permissions"] == {}
    reset = {"scope": "machine", "target": "fixture-a", "action": "reset"}
    assert publish(browser, headers, reset, preview(browser, headers, reset)["digest"])["versions"] == {"fixture-a": 6}
    assert api.get(ROOT + "/policies/current", headers=machine_a).json()["document"]["policy"]["permissions"] == {}
    clock[0] += 60
    offline = browser.get(WEB + "/machines").json()["machines"][0]
    assert offline["application_state"] == "offline" and not offline["lease_expired"]
    clock[0] = lease["expires_at"]
    assert login(browser, clock).status_code == 200
    expired = browser.get(WEB + "/machines").json()["machines"][0]
    assert expired["application_state"] == "offline" and expired["lease_expired"] and expired["confirmed_version"] == 3


def test_console_rejects_unsupported_rules_and_incompatible_backend(web):
    browser, api, _, tokens, clock = web
    _register(api, tokens[0])
    headers = csrf(browser, clock)
    catalog = browser.get(WEB + "/policy/catalog").json()["capabilities"]
    inventory = Path(__file__).resolve().parents[2] / "client/configs/capabilities.yaml"
    matches = re.findall(r"^  (?:- ([a-z_.]+)|([a-z_.]+):)$", inventory.read_text(encoding="utf-8"), re.M)
    ids = {listed or mapped for listed, mapped in matches}
    assert len(catalog) == 80 and {item["id"] for item in catalog} == ids
    by_id = {item["id"]: item for item in catalog}
    assert by_id["shell.root"]["editable"] is False and by_id["docker.restart"]["decisions"] == ["deny", "approval"]
    candidate = {"scope": "machine", "target": "fixture-a", "action": "edit"}
    for cap, rule in (("shell.root", {"decision": "allow"}), ("rdma.benchmark", {"decision": "allow"}),
                      ("system.uptime", {"decision": "approval"}), ("api.health", {"decision": "allow"})):
        assert preview(browser, headers, {**candidate, "changes": {cap: rule}}, status=400)["code"] == "INVALID_CAPABILITY_RULE"
    assert browser.get(WEB + "/machines").json()["machines"][0]["published_version"] == 1


def test_group_publish_failure_rolls_back_first_signed_member_and_group_history(web, monkeypatch):
    from dss_server.errors import ServiceError

    browser, api, _, tokens, clock = web
    _register(api, tokens[0])
    _register(api, tokens[1])
    headers = csrf(browser, clock)
    group = {"scope": "group", "target": "linux-test", "action": "edit", "changes": {}}
    publish(browser, headers, group, preview(browser, headers, group)["digest"])
    for name in ("fixture-a", "fixture-b"):
        join = {"scope": "machine", "target": name, "action": "edit", "group": "linux-test", "changes": {}}
        publish(browser, headers, join, preview(browser, headers, join)["digest"])

    policies = api.app.state.fixture_center.policies
    original = policies.publish
    reached = []

    def publish_or_fail(db, machine, document, **options):
        reached.append(machine.machine_id)
        if machine.machine_id == "fixture-b":
            raise ServiceError("FIXTURE_PUBLICATION_FAILED", 503)
        return original(db, machine, document, **options)

    monkeypatch.setattr(policies, "publish", publish_or_fail)
    group["changes"] = {"system.memory": {"decision": "deny"}}
    assert publish(browser, headers, group, preview(browser, headers, group)["digest"], status=503)["code"] == "FIXTURE_PUBLICATION_FAILED"
    assert reached == ["fixture-a", "fixture-b"]
    machine_state = browser.get(WEB + "/machines").json()
    assert {entry["machine_id"]: entry["published_version"] for entry in machine_state["machines"]} == {"fixture-a": 2, "fixture-b": 2}
    assert machine_state["groups"] == [{"name": "linux-test", "version": 1}]
    assert browser.get(WEB + "/policy/group/linux-test").json()["history"] == [1]


def test_console_assets_are_local_and_management_content_is_never_cached(web):
    browser, _, _, _, _ = web
    shell = browser.get("/")
    assert shell.status_code == 200
    assert shell.headers["cache-control"] == "no-store"
    assert "script-src 'self'" in shell.headers["content-security-policy"]
    assert "frame-ancestors 'none'" in shell.headers["content-security-policy"]
    assert "/console-assets/app.js" in shell.text and 'name="otp"' in shell.text
    assert browser.get("/console-assets/app.js").headers["content-type"].startswith("text/javascript")
    assert browser.get("/console-assets/other.js").status_code == 404
