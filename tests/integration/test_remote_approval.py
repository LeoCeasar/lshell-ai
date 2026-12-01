"""Managed approval dispatch uses ordinary Broker gates and a durable one-shot claim."""

from dataclasses import replace
import hashlib
import os
from threading import Event

import pytest

from dss_client.audit.execution_log import ExecutionLog
from dss_client.authorization.bindings import BindingStore
from dss_client.authorization.center import CenterError, enroll
from dss_client.authorization.execute import ApprovalExecutor
from dss_client.authorization.local import LocalApprovalAdmin, LocalProvider
from dss_client.broker.dispatch import Handler, UserDispatcher
from dss_client.policy.gate import PublicationGate
from dss_shared.protocol import Request

from test_approval_execution import _ADMIN, _OPERATION, _OTHER, _USER, _snapshot
from test_managed_mode import MACHINE, managed, trust, verified_snapshot


class ApprovalCenter:
    def __init__(self, clock):
        self.clock = clock
        self.requests = {}
        self.consumptions = []
        self.redeemers = []
        self.drop_consume_reply = False
        self.drop_summary_reply = False
        self.received_summaries = []

    def submit_request(self, binding):
        self.requests[binding.request_id] = (binding, "PENDING")
        return self.view(binding.request_id)

    def view(self, request_id):
        binding, state = self.requests[request_id]
        return {"binding": binding.as_data(), "digest": binding.digest, "state": state,
                "expires_at": self.clock[0] + 60, "risk": "container_restart"}

    def heartbeat(self, generation, _acknowledgement=None):
        assert generation == 1
        return {"binding_generation": generation, "approvals": [
            {"event_id": hashlib.sha256(("dss:approval:" + binding.digest).encode("ascii")).hexdigest(),
             "request_id": identifier, "digest": binding.digest, "grant_expires_at": self.clock[0] + 30}
            for identifier, (binding, state) in self.requests.items() if state == "APPROVED"
        ]}

    def approve(self, request_id):
        self.requests[request_id] = (self.requests[request_id][0], "APPROVED")

    def redeem_request(self, request_id, code, uid):
        assert code == "12345678"
        self.redeemers.append(uid)
        self.approve(request_id)
        return self.view(request_id)

    def consume_request(self, binding):
        if self.requests[binding.request_id] == (binding, "REVOKED"):
            raise CenterError("INVALID_REQUEST_STATE", status=409)
        assert self.requests[binding.request_id] == (binding, "APPROVED")
        self.requests[binding.request_id] = (binding, "CONSUMED")
        self.consumptions.append(binding.request_id)
        if self.drop_consume_reply:
            raise CenterError("CENTER_UNAVAILABLE")
        return self.view(binding.request_id)

    def report_summary(self, summary):
        self.received_summaries.append(summary.as_data())
        if self.drop_summary_reply:
            raise CenterError("CENTER_UNAVAILABLE")
        return {"event_id": summary.event_id, "state": summary.state.value}

    def report_batch(self, summaries):
        return {"acknowledgements": [self.report_summary(summary) for summary in summaries]}


@pytest.fixture
def remote_runtime(managed, tmp_path, monkeypatch):
    from dss_client.authorization.remote import RemoteProvider
    from dss_client.policy.snapshot import ManagedStamp

    issuer, ca, signer, clock, local = managed
    enrollment = enroll(trust(ca, signer), MACHINE, "A" * 43, client=issuer, now=clock[0])
    bindings = BindingStore(local)
    joining = bindings.begin(enrollment, actor=0)
    local.advance_policy(4)
    snapshot = replace(verified_snapshot(joining, 4), rules=_snapshot(4).rules)
    bindings.activate(joining.serial, verified=snapshot)
    monkeypatch.setattr(ManagedStamp, "valid_now", lambda _stamp: True)
    center = ApprovalCenter(clock)
    notified = Event()
    remote = RemoteProvider(local, bindings, client_factory=lambda *_args, **_options: center, notify=notified.set)
    gate = PublicationGate(tmp_path.resolve() / "control", owner=os.geteuid(), operation_group=os.getegid())
    gate.initialize()
    directory = tmp_path.resolve() / "execution"
    directory.mkdir(mode=0o700)
    audit = ExecutionLog(directory)
    calls = []
    handler = Handler(None, frozenset({"containers", "cooldown_seconds"}), {"containers": "container"},
                      resolve_for_approval=lambda _peer, params, _limits: ("a" if params["container"] == "first" else "b") * 64,
                      apply_approved=lambda target, _limits: calls.append(target) or 204)
    policy = lambda: snapshot
    dispatch = UserDispatcher(policy, LocalProvider(local), {_OPERATION: handler}, audit=audit, remote_provider=remote)
    admin = LocalApprovalAdmin(local, policy, lambda: None, lambda peer: peer.uid, requester_uid=_USER.uid, remote_provider=remote)
    execute = ApprovalExecutor(remote.journal, dispatch, gate, requester_uid=_USER.uid)
    return dispatch, admin, execute, remote, center, calls, notified, local


def test_managed_center_approval_and_admin_code_use_same_executor(remote_runtime):
    dispatch, admin, execute, remote, center, calls, notified, _local = remote_runtime
    ids = []
    for container in ("first", "second"):
        result = dispatch(_USER, Request(_OPERATION, {"container": container}))
        assert result.status == "pending" and center.requests[result.request_id][0].policy_generation == 1
        ids.append(result.request_id)
    assert dispatch(_OTHER, Request("approval.result", {"request_id": ids[0]})).code == "REQUEST_NOT_FOUND"
    assert admin(_ADMIN, Request("admin.approval.generate_code", {"request_id": ids[1]})).code == "AUTHORIZATION_UNAVAILABLE"
    center.approve(ids[0])
    remote.poll()
    assert notified.is_set()
    first, = remote.journal.ready()
    assert first.policy_generation == 4
    execute(first)
    assert dispatch(_USER, Request("approval.result", {"request_id": ids[0]})).result["state"] == "SUCCESS"
    code = Request("admin.approval.redeem", {"request_id": ids[1], "code": "12345678"})
    assert admin(_USER, code).code == "ADMIN_IDENTITY_DENIED"
    assert admin(_ADMIN, code).status == "ok"
    second, = remote.journal.ready()
    execute(second)
    assert calls == ["a" * 64, "b" * 64] and center.consumptions == ids
    assert center.redeemers == [0]


def test_lost_center_consumption_response_cannot_submit_before_or_after_recovery(remote_runtime):
    dispatch, _, execute, remote, center, calls, _, local = remote_runtime
    request_id = dispatch(_USER, Request(_OPERATION, {"container": "first"})).request_id
    center.approve(request_id)
    remote.poll()
    binding, = remote.journal.ready()
    center.drop_consume_reply = True
    execute(binding)
    assert local.lookup(request_id)["state"] == "UNKNOWN"
    assert center.consumptions == [request_id] and calls == []
    local.recover()
    remote.poll()
    execute(binding)
    assert local.lookup(request_id)["state"] == "UNKNOWN"
    assert center.consumptions == [request_id] and calls == []


def test_outbox_retries_only_the_same_bounded_status_after_a_lost_response(remote_runtime):
    dispatch, _, execute, remote, center, calls, _, local = remote_runtime
    request_id = dispatch(_USER, Request(_OPERATION, {"container": "first"})).request_id
    center.approve(request_id)
    remote.poll()
    execute(remote.journal.ready()[0])
    center.drop_summary_reply = True
    remote.report_one()
    assert len(center.received_summaries) == 1
    lost = center.received_summaries[0]
    assert lost["state"] == "SUCCESS" and lost["log_missing"] is False
    assert set(lost) == {"event_id", "request_id", "state", "elapsed_ms", "error_code", "log_missing"}
    center.drop_summary_reply = False
    local.recover()
    remote.journal.recover_reports()
    remote.report_one()
    remote.report_one()
    assert calls == ["a" * 64] and center.received_summaries == [lost, lost]


def test_outbox_capacity_refuses_new_remote_requests_before_center_submission(remote_runtime, monkeypatch):
    dispatch, _, execute, remote, center, calls, _, _ = remote_runtime
    monkeypatch.setattr("dss_client.audit.outbox.CAPACITY", 1)
    first = dispatch(_USER, Request(_OPERATION, {"container": "first"})).request_id
    center.approve(first)
    remote.poll()
    execute(remote.journal.ready()[0])
    candidate = Request(_OPERATION, {"container": "second"})
    refused = dispatch(_USER, candidate)
    assert refused.code == "SUMMARY_QUEUE_FULL" and refused.request_id is None
    assert set(center.requests) == {first} and calls == ["a" * 64]
    remote.report_one()
    assert dispatch(_USER, candidate).status == "pending"


def test_remote_cooldown_terminal_stays_failed_after_cooldown_and_notice_replay(remote_runtime):
    dispatch, _, execute, remote, center, calls, _, local = remote_runtime
    operation = Request(_OPERATION, {"container": "first"})

    first = dispatch(_USER, operation).request_id
    center.approve(first)
    remote.poll()
    execute(remote.journal.ready()[0])
    second = dispatch(_USER, operation).request_id
    center.approve(second)
    remote.poll()
    attempt, = remote.journal.ready()
    execute(attempt)
    assert local.lookup(second)["reason"] == "RESOURCE_COOLDOWN"
    assert center.consumptions == [first] and calls == ["a" * 64]

    # Move the prior submission past the cooldown while preserving a current signed lease.
    with local._transaction() as (db, _, now):
        changed = db.execute("UPDATE submitted_resources SET last_submission=? WHERE resource=?", (now - 1801, "a" * 64))
        assert changed.rowcount == 1
    local.recover()
    remote.journal.recover_reports()
    remote.poll()
    assert remote.journal.ready() == []
    execute(attempt)
    assert local.lookup(second)["state"] == "FAILED" and center.consumptions == [first]

    fresh = dispatch(_USER, operation).request_id
    center.approve(fresh)
    remote.poll()
    next_attempt, = remote.journal.ready()
    assert next_attempt.request_id == fresh
    execute(next_attempt)
    assert local.lookup(fresh)["state"] == "SUCCESS" and local.lookup(second)["state"] == "FAILED"
    assert center.consumptions == [first, fresh] and calls == ["a" * 64, "a" * 64]


@pytest.mark.parametrize("lease_expires_before_receipt", (False, True))
@pytest.mark.parametrize("policy_replaced", (False, True))
def test_verified_revocation_wins_before_remote_consumption(remote_runtime, monkeypatch, lease_expires_before_receipt, policy_replaced):
    dispatch, _, execute, remote, center, calls, _, _ = remote_runtime
    request_id = dispatch(_USER, Request(_OPERATION, {"container": "first"})).request_id
    center.approve(request_id)
    remote.poll()
    binding, = remote.journal.ready()
    wire, _ = center.requests[request_id]
    center.requests[request_id] = (wire, "REVOKED")
    if policy_replaced:
        def deny_stale_policy(candidate):
            assert candidate == wire
            raise CenterError("POLICY_DENIED", status=403)

        monkeypatch.setattr(center, "consume_request", deny_stale_policy)
    if lease_expires_before_receipt:
        view = center.view

        def reply_after_expiry(candidate):
            reply = view(candidate)
            center.clock[0] += 61
            return reply

        monkeypatch.setattr(center, "view", reply_after_expiry)
    execute(binding)
    result = dispatch(_USER, Request("approval.result", {"request_id": request_id}))
    assert result.result["state"] == "REVOKED" and calls == [] and center.consumptions == []


def test_policy_denial_without_matching_terminal_evidence_remains_unknown(remote_runtime, monkeypatch):
    dispatch, _, execute, remote, center, calls, _, local = remote_runtime
    request_id = dispatch(_USER, Request(_OPERATION, {"container": "first"})).request_id
    center.approve(request_id)
    remote.poll()
    binding, = remote.journal.ready()
    view = center.view(request_id)

    def denied(_binding):
        raise CenterError("POLICY_DENIED", status=403)

    # A plausible terminal state with another binding's digest cannot resolve this one.
    monkeypatch.setattr(center, "consume_request", denied)
    monkeypatch.setattr(center, "view", lambda _request: {**view, "state": "REVOKED", "digest": "f" * 64})
    execute(binding)
    assert local.lookup(request_id)["state"] == "UNKNOWN"
    assert center.consumptions == [] and calls == []


def test_boot_deadline_is_checked_inside_durable_submission(remote_runtime, monkeypatch):
    from dss_client.policy.snapshot import ManagedStamp

    dispatch, _, execute, remote, center, calls, _, _ = remote_runtime
    request_id = dispatch(_USER, Request(_OPERATION, {"container": "first"})).request_id
    center.approve(request_id)
    remote.poll()
    binding, = remote.journal.ready()
    mark = remote.journal.mark_submitted

    def expire_at_submission(candidate):
        monkeypatch.setattr(ManagedStamp, "valid_now", lambda _stamp: False)
        mark(candidate)

    monkeypatch.setattr(remote.journal, "mark_submitted", expire_at_submission)
    execute(binding)
    assert center.consumptions == [request_id] and calls == []


def test_retirement_closes_transport_payloads_but_keeps_local_results(remote_runtime):
    dispatch, _, execute, remote, center, calls, _, local = remote_runtime
    request_id = dispatch(_USER, Request(_OPERATION, {"container": "first"})).request_id
    center.approve(request_id)
    remote.poll()
    execute(remote.journal.ready()[0])
    remote.bindings.begin_unbind(actor=0)
    remote.report_one()
    with local._transaction() as (db, _, _now):
        assert db.execute("SELECT count(*) FROM remote_outbox").fetchone()[0] == 0
        assert db.execute("SELECT 1 FROM audit WHERE event='remote_summary_retired'").fetchone() is not None
    assert local.lookup(request_id)["state"] == "SUCCESS"
    assert calls == ["a" * 64] and center.received_summaries == []


def test_publication_drains_status_network_work_before_binding_retirement(remote_runtime, monkeypatch):
    from dss_client.authorization.remote import CenterPoller
    from dss_shared.policy import PolicyError

    dispatch, _, execute, remote, center, calls, _, _ = remote_runtime
    request_id = dispatch(_USER, Request(_OPERATION, {"container": "first"})).request_id
    center.approve(request_id)
    remote.poll()
    execute(remote.journal.ready()[0])
    ready, release = Event(), Event()
    report = center.report_summary

    def held_report(summary):
        ready.set()
        assert release.wait(2)
        return report(summary)

    monkeypatch.setattr(center, "report_summary", held_report)
    gate = execute.gate
    with CenterPoller(remote.report_one, name="test-status", gate=gate):
        try:
            assert ready.wait(2)
            gate.pause()
            with pytest.raises(PolicyError, match="did not drain"), gate.drain(timeout=0):
                pytest.fail("retirement became possible while sending a summary")
        finally:
            release.set()
    with gate.drain(timeout=1):
        remote.bindings.begin_unbind(actor=0)
    assert len(center.received_summaries) == 1 and calls == ["a" * 64]


def test_result_log_failure_is_reported_without_hiding_known_success(remote_runtime, monkeypatch):
    dispatch, _, execute, remote, center, calls, _, local = remote_runtime
    append = dispatch.audit.append

    def append_until_submission(event):
        if event.phase == "result":
            raise OSError("fixture output volume is unavailable")
        return append(event)

    monkeypatch.setattr(dispatch.audit, "append", append_until_submission)
    request_id = dispatch(_USER, Request(_OPERATION, {"container": "first"})).request_id
    center.approve(request_id)
    remote.poll()
    execute(remote.journal.ready()[0])
    remote.report_one()
    local.recover()
    remote.journal.recover_reports()
    remote.report_one()
    assert calls == ["a" * 64] and local.lookup(request_id)["output_log_missing"] is True
    summary, = center.received_summaries
    assert summary["state"] == "SUCCESS" and summary["log_missing"] is True
