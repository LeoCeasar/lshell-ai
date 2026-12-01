"""Center API authorization, transaction boundaries, and signed policy contracts."""

import base64
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from time import time
from urllib.parse import quote

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
import pytest

from dss_shared.canonical import canonical_bytes
from test_machine_identity import authority_material, make_csr


ROOT = "/api/v1"
PUBLIC = {"X-DSS-TLS-Verified": "NONE"}
RESTART = {"version": 2, "default_action": "deny", "permissions": {
    "docker.restart": {"decision": "approval", "constraints": {"containers": ["fixture"]}},
}}
OPERATION = {"requester_uid": 1024, "operation": "docker.restart", "parameters": {"container": "fixture"},
             "resource_id": "a" * 64, "policy_version": 2}


@pytest.fixture
def center(tmp_path):
    from dss_server.api.app import Center, create_app
    from dss_server.authentication.administrators import Administrators
    from dss_server.authentication.certificates import CertificateAuthority
    from dss_server.authorization.requests import Approvals
    from dss_server.clients.registry import Registry
    from dss_server.database.storage import Database
    from dss_server.policy.signed import Policies

    db = Database(tmp_path.resolve() / "center" / "center.sqlite3")
    ca, ca_key = authority_material()
    clock = [int(time())]
    now = lambda: clock[0]
    registry = Registry(CertificateAuthority(ca, ca_key), secret=b"r" * 32, clock=now)
    policies = Policies(Ed25519PrivateKey.generate(), clock=now)
    administrators = Administrators(clock=now)
    service = Center(db, registry, policies, Approvals(policies, key=b"a" * 32, clock=now), administrators)
    with db.write() as connection:
        administrators.create(connection, "admin", "correct fixture password")
        admin = {**PUBLIC, "Authorization": "Bearer " + administrators.sign_in(connection, "admin", "correct fixture password")}
        tokens = [registry.enroll(connection, name, 120) for name in ("fixture-a", "fixture-b")]
    app = create_app(service)
    app.state.fixture_clock = clock
    app.state.fixture_center = service
    with TestClient(app) as client:
        yield client, admin, tokens, policies.key.public_key(), db


def _register(client, token):
    reply = client.post(ROOT + "/clients/register", headers={**PUBLIC, "Authorization": "Enrollment " + token},
                        json={"csr": make_csr()})
    assert reply.status_code == 201, reply.json()
    data = reply.json()
    return {"X-DSS-TLS-Verified": "SUCCESS", "X-DSS-Client-Certificate": quote(data["certificate"], safe="")}, data


def _publication(client, admin, machine_name="fixture-a"):
    target = {"machine_id": machine_name, "expected_binding_generation": 1, "expected_version": 1, "policy": RESTART}
    preview = client.put(ROOT + "/policies", headers=admin, json=target)
    assert preview.status_code == 409 and preview.json()["code"] == "POLICY_CONFIRMATION_REQUIRED"
    result = client.put(ROOT + "/policies", headers=admin,
                        json={**target, "confirmation_digest": preview.json()["details"]["confirmation_digest"]})
    assert result.status_code == 200, result.json()
    return result.json()


def _heartbeat(client, machine, data=None):
    if data is None:
        lease = client.get(ROOT + "/policies/current", headers=machine).json()["document"]
        data = {"kind": "heartbeat", "binding_generation": 1, "applied_version": 2, "application_state": "applied",
                "policy_digest": lease["policy_digest"], "lease_expires_at": lease["expires_at"], "ack_sequence": 1}
    return client.post(ROOT + "/clients/heartbeat", headers=machine,
                       json=data)


def test_center_negotiates_a_common_version_and_rejects_incompatible_write(center):
    client, _, tokens, _, db = center
    endpoint = "/api/compatibility"
    offer = "X-DSS-API-Versions"
    selected = "X-DSS-API-Version"
    reply = client.get(endpoint, headers={offer: "8,1,3"})
    assert reply.status_code == 200 and reply.json() == {"version": 1}
    for fields in ([], [(offer, "9")], [(offer, "01")], [(offer, "1"), (offer, "9")]):
        reply = client.get(endpoint, headers=fields)
        assert reply.status_code == 426 and reply.json()["code"] == "CENTER_PROTOCOL_INCOMPATIBLE"

    path = ROOT + "/clients/register"
    headers = {**PUBLIC, "Authorization": "Enrollment " + tokens[0]}
    csr = {"csr": make_csr()}
    reply = client.post(path, headers={**headers, selected: "9"}, json=csr)
    assert reply.status_code == 426 and reply.json()["code"] == "CENTER_PROTOCOL_INCOMPATIBLE"
    with db.write() as tx:
        assert tx.execute("SELECT count(*) FROM clients").fetchone()[0] == 0
    assert client.post(path, headers={**headers, selected: "1"}, json=csr).status_code == 201


def test_full_direct_approval_concurrent_consumption_and_summary_contract(center):
    from dss_server.policy.signed import DOMAIN

    client, admin, tokens, public_key, _db = center
    machine, first = _register(client, tokens[0])
    other, _ = _register(client, tokens[1])
    published = _publication(client, admin)
    public_key.verify(base64.b64decode(published["signature"]), DOMAIN + canonical_bytes(published["document"]))
    with pytest.raises(InvalidSignature):
        public_key.verify(base64.b64decode(published["signature"]),
                          DOMAIN + canonical_bytes({**published["document"], "machine_id": "fixture-b"}))
    assert published["document"]["machine_id"] == first["machine_id"] == "fixture-a"
    current = client.get(ROOT + "/policies/current", headers=machine)
    assert current.json() == published
    assert _heartbeat(client, machine).status_code == 200
    request_path = ROOT + "/requests/fixture-request"
    request = client.post(ROOT + "/requests", headers=machine, json={**OPERATION, "request_id": "fixture-request"})
    assert request.status_code == 201
    assert client.get(request_path, headers=other).status_code == 404
    assert client.post(request_path + "/approve", headers={**machine, "Authorization": admin["Authorization"]}, json={}).status_code == 403
    assert client.post(request_path + "/approve", headers=admin, json={}).json()["state"] == "APPROVED"
    notice = _heartbeat(client, machine).json()["approvals"][0]
    assert notice["request_id"] == "fixture-request" and notice["digest"] == request.json()["digest"]
    assert not _heartbeat(client, other, {"kind": "heartbeat", "binding_generation": 1}).json()["approvals"]
    assert client.post(request_path + "/consume", headers=other, json=OPERATION).status_code == 404
    barrier = Barrier(2)

    def consume(_):
        barrier.wait(2)
        return client.post(request_path + "/consume", headers=machine, json=OPERATION).status_code

    with ThreadPoolExecutor(2) as executor:
        assert sorted(executor.map(consume, range(2))) == [200, 409]
    summary = {"event_id": "execution-1", "request_id": "fixture-request", "state": "SUCCESS", "elapsed_ms": 8,
               "error_code": None, "log_missing": False}
    unsubmitted = {**summary, "state": "FAILED", "elapsed_ms": None, "error_code": "CENTER_PROTOCOL_INCOMPATIBLE"}
    denied = client.post(request_path + "/result", headers=machine, json=unsubmitted)
    assert denied.status_code == 409 and denied.json()["code"] == "INVALID_REQUEST_STATE"
    assert client.get(request_path, headers=admin).json()["state"] == "CONSUMED"
    assert client.post(request_path + "/result", headers=machine, json={**summary, "stdout": "untrusted"}).status_code == 400
    assert client.post(request_path + "/result", headers=other, json=summary).status_code == 404
    assert client.post(request_path + "/result", headers=machine, json=summary).status_code == 200
    retry = client.post(ROOT + "/audit/batch", headers=machine, json={"events": [summary]})
    assert retry.json()["acknowledgements"][0]["duplicate"]
    late = client.post(ROOT + "/audit/batch", headers=machine,
                       json={"events": [{**summary, "event_id": "execution-2", "state": "EXECUTING"}]})
    assert late.json()["acknowledgements"][0]["ignored"]
    assert client.get(request_path, headers=admin).json()["result"]["state"] == "SUCCESS"
    assert client.get(ROOT + "/audit", headers=machine).status_code == 403
    audit = {row["action"]: row for row in client.get(ROOT + "/audit", headers=admin).json()["events"]}
    assert audit["grant_consumed"]["request_context"] == {"requester_uid": 1024, "operation": "docker.restart",
                                                        "parameters": {"container": "fixture"}, "resource_id": "a" * 64,
                                                        "policy_generation": 2}


def test_uncertain_client_consume_seals_an_unconsumed_center_grant(center):
    client, admin, tokens, _, _ = center
    machine, _ = _register(client, tokens[0])
    _publication(client, admin)
    assert _heartbeat(client, machine).status_code == 200
    request_id = "uncertain-consume"
    path = ROOT + "/requests/" + request_id
    assert client.post(ROOT + "/requests", headers=machine, json={**OPERATION, "request_id": request_id}).status_code == 201
    assert client.post(path + "/approve", headers=admin, json={}).json()["state"] == "APPROVED"
    summary = {"event_id": "uncertain-event", "request_id": request_id, "state": "UNKNOWN", "elapsed_ms": None,
               "error_code": "AUTHORIZATION_UNAVAILABLE", "log_missing": False}
    receipt = client.post(path + "/result", headers=machine, json=summary)
    assert receipt.status_code == 200 and receipt.json()["state"] == "FAILED"
    assert client.post(path + "/consume", headers=machine, json=OPERATION).status_code == 409
    retry = client.post(ROOT + "/audit/batch", headers=machine, json={"events": [summary]})
    assert retry.json()["acknowledgements"] == [{"event_id": "uncertain-event", "duplicate": True, "state": "FAILED"}]
    assert client.get(path, headers=admin).json()["result"]["state"] == "UNKNOWN"


def test_code_rotation_redeemer_isolation_and_revocation(center):
    client, admin, tokens, _, _ = center
    machine, _ = _register(client, tokens[0])
    _publication(client, admin)
    assert _heartbeat(client, machine).status_code == 200
    for name in ("redeem-case", "reject-case"):
        assert client.post(ROOT + "/requests", headers=machine, json={**OPERATION, "request_id": name}).status_code == 201
    path = ROOT + "/requests/redeem-case"
    old = client.post(path + "/generate-code", headers=admin, json={}).json()["code"]
    code = client.post(path + "/generate-code", headers=admin, json={}).json()["code"]
    assert old != code
    assert client.post(path + "/redeem", headers=machine, json={"code": code, "redeemer_uid": 1024}).status_code == 403
    assert client.post(path + "/redeem", headers=machine, json={"code": old, "redeemer_uid": 1042}).status_code == 403
    assert client.post(path + "/redeem", headers=machine, json={"code": code, "redeemer_uid": 1042}).json()["state"] == "APPROVED"
    assert client.post(path + "/revoke", headers=admin, json={}).json()["state"] == "REVOKED"
    assert client.post(path + "/consume", headers=machine, json=OPERATION).status_code == 409
    rejected = client.post(ROOT + "/requests/reject-case/reject", headers=admin, json={})
    assert rejected.status_code == 200 and rejected.json()["state"] == "REJECTED"
    assert client.get(ROOT + "/requests", headers=machine).status_code == 403
    assert len(client.get(ROOT + "/requests", headers=admin).json()["requests"]) == 2


def test_all_design_routes_refuse_the_wrong_authenticated_role(center):
    client, admin, tokens, _, _ = center
    machine, _ = _register(client, tokens[0])
    tests = [
        ("POST", "/clients/register", machine), ("POST", "/clients/heartbeat", admin),
        ("GET", "/policies/current", admin), ("PUT", "/policies", machine),
        ("POST", "/requests", admin), ("GET", "/requests", machine), ("GET", "/requests/fixture", PUBLIC),
        *(("POST", f"/requests/fixture/{part}", machine) for part in ("approve", "generate-code", "reject", "revoke")),
        *(("POST", f"/requests/fixture/{part}", admin) for part in ("redeem", "consume", "result")),
        ("POST", "/audit/batch", admin), ("GET", "/audit", machine),
    ]
    assert len(tests) == 16
    for method, path, headers in tests:
        body = {"json": {}} if method != "GET" else {}
        assert client.request(method, ROOT + path, headers=headers, **body).status_code in (401, 403), (method, path)


def test_digest_and_ack_sequence_prevent_late_reopening(center):
    client, admin, tokens, _, _ = center
    machine, _ = _register(client, tokens[0])
    published = _publication(client, admin)
    body = {"kind": "heartbeat", "binding_generation": 1, "applied_version": 2, "lease_expires_at": published["document"]["expires_at"],
            "application_state": "applied", "policy_digest": published["document"]["policy_digest"], "ack_sequence": 1}
    assert _heartbeat(client, machine, {**body, "policy_digest": "0" * 64}).status_code == 409
    assert _heartbeat(client, machine, body).status_code == 200
    assert _heartbeat(client, machine, body).status_code == 200
    failed = {**body, "ack_sequence": 2, "application_state": "failed"}
    assert _heartbeat(client, machine, failed).status_code == 200
    assert _heartbeat(client, machine, body).json()["code"] == "STALE_POLICY_ACKNOWLEDGEMENT"
    attempt = client.post(ROOT + "/requests", headers=machine, json={**OPERATION, "request_id": "late-ack"})
    assert attempt.json()["code"] == "POLICY_NOT_APPLIED"


def test_renewed_lease_requires_ack_after_prior_acknowledged_lease_expires(center):
    client, admin, tokens, _, _ = center
    machine, _ = _register(client, tokens[0])
    published = _publication(client, admin)["document"]
    assert _heartbeat(client, machine).status_code == 200
    clock = client.app.state.fixture_clock
    clock[0] = published["expires_at"]
    renewed = client.get(ROOT + "/policies/current", headers=machine).json()["document"]
    assert renewed["policy_version"] == published["policy_version"] and renewed["expires_at"] > published["expires_at"]
    operation = {**OPERATION, "request_id": "renewal-request"}
    assert client.post(ROOT + "/requests", headers=machine, json=operation).json()["code"] == "POLICY_NOT_APPLIED"
    ack = {"kind": "heartbeat", "binding_generation": 1, "applied_version": 2, "application_state": "applied",
           "policy_digest": renewed["policy_digest"], "lease_expires_at": renewed["expires_at"], "ack_sequence": 2}
    assert _heartbeat(client, machine, ack).status_code == 200
    assert client.post(ROOT + "/requests", headers=machine, json=operation).status_code == 201


def test_heartbeat_rotates_and_retirement_proof_cannot_use_other_machine_routes(center):
    client, admin, tokens, _, _ = center
    machine, registration = _register(client, tokens[0])
    rotation = {"kind": "renew", "binding_generation": 1, "csr": make_csr()}
    new = _heartbeat(client, machine, rotation)
    assert new.status_code == 200 and _heartbeat(client, machine, rotation).json() == new.json()
    assert client.get(ROOT + "/policies/current", headers=machine).status_code == 401
    protected = {**PUBLIC, "Authorization": "Retirement " + registration["retirement_token"]}
    assert client.get(ROOT + "/policies/current", headers=protected).status_code == 403
    assert _heartbeat(client, protected, rotation).status_code == 403
    unbind = {"kind": "unbind", "binding_generation": 1, "machine_id": "fixture-a", "event_id": "retirement-event"}
    receipt = _heartbeat(client, protected, unbind)
    assert receipt.status_code == 200 and _heartbeat(client, protected, unbind).json() == receipt.json()
    assert _heartbeat(client, protected, {**unbind, "binding_generation": 2}).status_code == 401


def test_retired_proof_acknowledges_administrator_revocation_without_touching_new_binding(center):
    client, admin, tokens, _, database = center
    _, old = _register(client, tokens[0])
    registry = client.app.state.fixture_center.registry
    with database.write() as db:
        registry.revoke(db, "fixture-a", 1, actor="fixture-console")
        token = registry.enroll(db, "fixture-a", 120)
    current, _ = _register(client, token)
    proof = {**PUBLIC, "Authorization": "Retirement " + old["retirement_token"]}
    event = {"kind": "unbind", "machine_id": "fixture-a", "binding_generation": 1, "event_id": "late-offline-event"}
    ack = _heartbeat(client, proof, event)
    assert ack.status_code == 200 and _heartbeat(client, proof, event).json() == ack.json()
    assert client.get(ROOT + "/policies/current", headers=current).status_code == 200
    stale = client.put(ROOT + "/policies", headers=admin,
                       json={"machine_id": "fixture-a", "expected_binding_generation": 1, "expected_version": 1,
                             "policy": {"version": 2, "default_action": "deny", "permissions": {}}})
    assert stale.json()["code"] == "STALE_BINDING"
    with database.write() as db:
        assert db.execute("SELECT retired_reason FROM clients WHERE machine_id='fixture-a' AND generation=1").fetchone()[0] == "revoked"


def test_direct_approval_and_code_redemption_share_one_state(center):
    client, admin, tokens, _, _ = center
    machine, _ = _register(client, tokens[0])
    _publication(client, admin)
    assert _heartbeat(client, machine).status_code == 200
    client.post(ROOT + "/requests", headers=machine, json={**OPERATION, "request_id": "race"}).raise_for_status()
    path = ROOT + "/requests/race"
    code = client.post(path + "/generate-code", headers=admin, json={}).json()["code"]
    start = Barrier(2)

    def issue(method):
        start.wait(2)
        headers, body = (admin, {}) if method == "approve" else (machine, {"code": code, "redeemer_uid": 1001})
        return client.post(path + "/" + method, headers=headers, json=body).status_code

    with ThreadPoolExecutor(2) as executor:
        assert sorted(executor.map(issue, ("approve", "redeem"))) == [200, 409]
    assert len(_heartbeat(client, machine).json()["approvals"]) == 1


@pytest.mark.parametrize(("scope", "ceiling", "seconds"), [("user:fixture-a:1024", 8, 60), ("machine:fixture-a", 20, 60),
                                                          ("global", 80, 600)])
def test_throttled_redemption_cannot_be_rescued_by_direct_approve(center, scope, ceiling, seconds):
    client, admin, tokens, _, database = center
    machine, _ = _register(client, tokens[0])
    _publication(client, admin)
    assert _heartbeat(client, machine).status_code == 200
    client.post(ROOT + "/requests", headers=machine, json={**OPERATION, "request_id": "throttle"}).raise_for_status()
    path = ROOT + "/requests/throttle"
    code = client.post(path + "/generate-code", headers=admin, json={}).json()["code"]
    with database.write() as db:
        db.execute("INSERT INTO redemption_limits VALUES(?,?,?)", (scope, client.app.state.fixture_clock[0] // seconds, ceiling))
    assert client.post(path + "/redeem", headers=machine, json={"code": code, "redeemer_uid": 1001}).status_code == 429
    assert client.post(path + "/approve", headers=admin, json={}).status_code == 409
    assert client.get(path, headers=machine).json()["state"] == "REVOKED"


def test_batch_is_atomic_when_conflicting_summary_has_same_event_id(center):
    client, admin, tokens, _, database = center
    machine, _ = _register(client, tokens[0])
    _publication(client, admin)
    assert _heartbeat(client, machine).status_code == 200
    path = ROOT + "/requests/batch-atomic"
    client.post(ROOT + "/requests", headers=machine, json={**OPERATION, "request_id": "batch-atomic"}).raise_for_status()
    client.post(path + "/approve", headers=admin, json={}).raise_for_status()
    client.post(path + "/consume", headers=machine, json=OPERATION).raise_for_status()
    item = {"event_id": "batch-one", "request_id": "batch-atomic", "state": "EXECUTING", "elapsed_ms": None,
            "error_code": None, "log_missing": False}
    batch = client.post(ROOT + "/audit/batch", headers=machine, json={"events": [item, {**item, "state": "SUCCESS"}]})
    assert batch.status_code == 409
    assert client.get(path, headers=machine).json()["state"] == "CONSUMED"
    with database.write() as db:
        assert db.execute("SELECT 1 FROM status_events").fetchone() is None
