"""Verify the whole approval path with persisted state and a counted Docker adapter."""

import json
import os
import sqlite3
from threading import Event
from time import monotonic, sleep
from types import SimpleNamespace

import pytest

from dss_client.audit.execution_log import ExecutionLog
from dss_client.authorization.execute import ApprovalExecutor, ApprovalWorker
from dss_client.authorization.local import LocalApprovalAdmin, LocalProvider
from dss_client.authorization.store import LocalStore
from dss_client.broker.dispatch import UserDispatcher
from dss_client.broker.main import approval_handlers
from dss_client.broker.socket_server import Peer
from dss_client.handlers.docker import DockerReads, DockerRestart
from dss_client.policy.gate import PublicationGate
from dss_client.policy.snapshot import Snapshot
from dss_shared.canonical import canonical_bytes
from dss_shared.protocol import Request


_OPERATION = "docker.restart"
_USER = Peer(69, 1234, 1234)
_OTHER = Peer(70, 2345, 2345)
_ADMIN = Peer(71, 0, 0)


def _snapshot(generation=1, decision="approval"):
    allowed = decision != "deny"
    return Snapshot.from_bytes(canonical_bytes({
        "mode": "standalone", "generation": generation, "rules": {_OPERATION: {
            "decision": decision, "constraints": {"containers": ["first", "second"], "cooldown_seconds": 1800},
            "route": {"backend": "broker", "handler": _OPERATION} if allowed else None,
            "requires_online": False, "reason": "fixture", "parameters": {"container": {"type": "text"}},
        }},
    }))


@pytest.fixture
def runtime(tmp_path):
    context = SimpleNamespace(policy=_snapshot(), now=10_000, ids={"first": "a" * 64, "second": "b" * 64},
                              mutations=[], probes=[], backend_status=204, after_submit=lambda: None)
    gate = PublicationGate(tmp_path.resolve() / "control", owner=os.geteuid(), operation_group=os.getegid())
    gate.initialize()
    context.gate = gate
    context.store = LocalStore(tmp_path.resolve() / "auth", machine_id="fixture", owner=os.geteuid(),
                               clock=lambda: context.now)
    context.audit = ExecutionLog((tmp_path / "audit").resolve())
    context.audit.directory.mkdir(mode=0o700)

    def inspect(path, **_):
        name = path.split("/")[-2]
        context.probes.append(name)
        return json.dumps({"Id": context.ids[name], "Name": f"/{name}",
                           "State": {"Status": "running", "Running": True}}).encode(), False

    def restart(target, _deadline):
        context.mutations.append(target)
        context.after_submit()
        return context.backend_status

    backend = DockerRestart(DockerReads(inspect), post=restart)
    dispatch = UserDispatcher(lambda: context.policy, LocalProvider(context.store), approval_handlers(backend),
                              audit=context.audit)
    execute = ApprovalExecutor(context.store, dispatch, gate, requester_uid=_USER.uid)
    with ApprovalWorker(context.store, execute) as worker:
        context.user = gate.protect(dispatch)
        context.admin = gate.protect(LocalApprovalAdmin(context.store, lambda: context.policy, worker.notify,
                                                        lambda peer: peer.uid, requester_uid=_USER.uid))
        yield context


def _activate(context):
    assert context.admin(_ADMIN, Request("admin.config.authorization", {"provider": "local"})).status == "ok"


def _request(context, container="first"):
    reply = context.user(_USER, Request(_OPERATION, {"container": container}))
    assert reply.status == "pending"
    return reply.request_id


def _command(context, verb, request_id, **extra):
    return context.admin(_ADMIN, Request(f"admin.approval.{verb}", {"request_id": request_id, **extra}))


def _result(context, request_id, expected, *, log_recorded=False):
    deadline = monotonic() + 2
    while True:
        result = context.user(_USER, Request("approval.result", {"request_id": request_id})).result
        if (result["state"] == expected and (not log_recorded or not result["output_log_missing"])) or monotonic() >= deadline:
            break
        sleep(0.01)
    assert result["state"] == expected, result
    if log_recorded:
        assert not result["output_log_missing"], result
    return result


def test_direct_and_manual_approval_execute_without_requester_and_keep_audits_separate(runtime):
    initial = runtime.user(_USER, Request(_OPERATION, {"container": "first"}))
    assert initial.code == "AUTHORIZATION_UNAVAILABLE" and not runtime.probes
    _activate(runtime)
    direct, manual = _request(runtime), _request(runtime, "second")
    assert runtime.user(_OTHER, Request("approval.status", {"request_id": direct})).code == "REQUEST_NOT_FOUND"
    assert runtime.admin(_USER, Request("admin.approval.approve", {"request_id": direct})).code == "ADMIN_IDENTITY_DENIED"
    assert not runtime.mutations

    assert _command(runtime, "approve", direct).status == "ok"
    assert _result(runtime, direct, "SUCCESS", log_recorded=True)["requester_pid"] == _USER.pid
    issued = _command(runtime, "generate_code", manual)
    code = issued.result["code"]
    assert runtime.mutations == [runtime.ids["first"]]
    assert _command(runtime, "redeem", manual, code=code).status == "ok"
    _result(runtime, manual, "SUCCESS", log_recorded=True)
    assert runtime.mutations == [runtime.ids["first"], runtime.ids["second"]]
    assert _command(runtime, "redeem", manual, code=code).code == "INVALID_STATE"
    lines = [json.loads(line) for file in runtime.audit.directory.glob("*.jsonl") for line in file.read_text().splitlines()]
    assert {line["phase"] for line in lines} == {"preflight", "result"}
    assert {line["request_id"] for line in lines} == {direct, manual}
    assert all(code not in line["stdout"] and code not in line["stderr"] for line in lines)
    with sqlite3.connect(runtime.store.path) as db:
        events = {row[0] for row in db.execute("SELECT event FROM audit")}
    assert {"requested", "code_issued", "code_redeemed", "approved", "consumed", "submitted", "execution_result"} <= events


def test_target_replacement_and_explicit_policy_denial_do_not_submit(runtime):
    _activate(runtime)
    old = _request(runtime)
    runtime.ids["first"] = "c" * 64
    assert _command(runtime, "approve", old).status == "ok"
    assert _result(runtime, old, "FAILED")["reason"] == "RESOURCE_CHANGED"
    pending = _request(runtime)
    runtime.policy = _snapshot(2, "deny")
    assert _command(runtime, "approve", pending).code == "BINDING_CHANGED"
    assert _result(runtime, pending, "REVOKED")["reason"] == "POLICY_CHANGED"
    assert runtime.user(_USER, Request(_OPERATION, {"container": "first"})).code == "POLICY_DENIED"
    assert runtime.mutations == []


def test_known_failure_cooldown_never_retries_and_ambiguous_backend_stays_unknown(runtime):
    _activate(runtime)
    first, second = _request(runtime), _request(runtime)
    runtime.backend_status = 500
    assert _command(runtime, "approve", first).status == "ok"
    assert _result(runtime, first, "UNKNOWN")["reason"] == "BACKEND_RESULT_UNKNOWN"
    assert _command(runtime, "approve", second).status == "ok"
    assert _result(runtime, second, "FAILED")["reason"] == "RESOURCE_COOLDOWN"
    runtime.now += 1801
    runtime.store.recover()
    assert _command(runtime, "approve", second).code == "INVALID_STATE"
    assert runtime.mutations == [runtime.ids["first"]]


def test_log_failure_prevents_submission_or_retains_known_result(runtime):
    _activate(runtime)
    first = _request(runtime)
    runtime.audit.directory.chmod(0o755)
    assert _command(runtime, "approve", first).status == "ok"
    assert _result(runtime, first, "FAILED")["reason"] == "AUDIT_UNAVAILABLE"
    assert runtime.mutations == []

    runtime.audit.directory.chmod(0o700)
    runtime.after_submit = lambda: runtime.audit.directory.chmod(0o755)
    second = _request(runtime, "second")
    assert _command(runtime, "approve", second).status == "ok"
    assert _result(runtime, second, "SUCCESS")["output_log_missing"]
    assert runtime.mutations == [runtime.ids["second"]]
    runtime.store.recover()
    assert _result(runtime, second, "SUCCESS")["output_log_missing"]


def test_failed_state_write_is_reconciled_without_submitting_again(runtime, monkeypatch):
    _activate(runtime)
    request = _request(runtime)
    original = runtime.store.complete
    could_not_commit, writable = Event(), Event()

    def complete(*args, **kwargs):
        if not writable.is_set():
            could_not_commit.set()
            raise sqlite3.OperationalError("test disk temporarily unavailable")
        return original(*args, **kwargs)

    monkeypatch.setattr(runtime.store, "complete", complete)
    assert _command(runtime, "approve", request).status == "ok"
    assert could_not_commit.wait(2)
    assert runtime.mutations == [runtime.ids["first"]]
    writable.set()
    assert _result(runtime, request, "SUCCESS")["result"]["status"] == 204
    assert runtime.mutations == [runtime.ids["first"]]


def test_non_admin_request_produces_audit_without_copying_user_fields(runtime):
    denied = runtime.user(_USER, Request("admin.approval.redeem", {"code": "fixture-untrusted"}))
    assert denied.code == "UNKNOWN_OPERATION"
    with sqlite3.connect(runtime.store.path) as db:
        records = db.execute("SELECT actor, reason, details FROM audit WHERE event='admin_access_denied'").fetchall()
    assert records == [(_USER.uid, "ADMIN_IDENTITY_DENIED", None)]


def test_requester_login_cannot_authorize_own_request_through_root_peer(runtime):
    _activate(runtime)
    request_id = _request(runtime)
    dispatch = LocalApprovalAdmin(runtime.store, lambda: runtime.policy, lambda: pytest.fail("unexpected dispatch"),
                                  lambda _peer: _USER.uid, requester_uid=_USER.uid)
    for verb in ("approve", "generate_code"):
        result = dispatch(_ADMIN, Request(f"admin.approval.{verb}", {"request_id": request_id}))
        assert result.code == "ADMIN_IDENTITY_DENIED"
        assert runtime.store.lookup(request_id)["state"] == "PENDING"

    code = _command(runtime, "generate_code", request_id).result["code"]
    result = dispatch(_ADMIN, Request("admin.approval.redeem", {"request_id": request_id, "code": code}))
    assert result.code == "ADMIN_IDENTITY_DENIED"
    assert runtime.store.lookup(request_id)["state"] == "CODE_ISSUED"
    assert not runtime.mutations
    with sqlite3.connect(runtime.store.path) as db:
        records = db.execute("SELECT actor, reason, details FROM audit WHERE event='admin_access_denied'").fetchall()
    assert records == [(_USER.uid, "ADMIN_IDENTITY_DENIED", None)] * 3


def test_rejected_revoked_and_expired_requests_report_terminal_status_without_submission(runtime):
    _activate(runtime)
    rejected, revoked, expired = (_request(runtime) for _ in range(3))
    assert _command(runtime, "reject", rejected).status == "ok"
    assert _command(runtime, "revoke", revoked).status == "ok"
    runtime.now += 300
    for request, state in ((rejected, "REJECTED"), (revoked, "REVOKED"), (expired, "EXPIRED")):
        view = runtime.user(_USER, Request("approval.status", {"request_id": request})).result
        assert view["state"] == state
    assert runtime.mutations == []


def test_concurrent_restart_for_one_resource_is_refused_without_waiting(runtime):
    _activate(runtime)
    first, second = _request(runtime), _request(runtime)
    submitted, release = Event(), Event()

    def block():
        submitted.set()
        assert release.wait(3)

    runtime.after_submit = block
    try:
        assert _command(runtime, "approve", first).status == "ok"
        assert submitted.wait(2)
        assert _command(runtime, "approve", second).status == "ok"
        assert _result(runtime, second, "FAILED")["reason"] == "RESOURCE_BUSY"
        assert runtime.mutations == [runtime.ids["first"]]
    finally:
        release.set()
    _result(runtime, first, "SUCCESS")
