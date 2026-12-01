"""Verify local approval transitions against an actual on-disk SQLite store."""

from concurrent.futures import ThreadPoolExecutor
import os
from threading import Barrier

import pytest


@pytest.fixture
def local(tmp_path):
    from dss_client.authorization.store import LocalStore

    clock = [10_000]
    store = LocalStore(tmp_path.resolve() / "approval", machine_id="test-machine", clock=lambda: clock[0], owner=os.geteuid())
    store.configure("local", actor=0)
    return store, clock


def _request(store, *, uid=1234, generation=3, resource="a" * 64):
    return store.create(uid, "docker.restart", {"container": "fixture"}, generation=generation, resource_id=resource)


def test_code_is_single_use_and_expiry_is_inclusive(local):
    from dss_client.authorization.store import ApprovalError

    store, clock = local
    first = _request(store)
    code = store.issue(first.request_id, actor=0)
    changed = store.issue(first.request_id, actor=0)
    assert code != changed and len(changed) == 8 and changed.isascii() and changed.isdigit()
    with pytest.raises(ApprovalError, match="INVALID_CODE"):
        store.redeem(first.request_id, code, actor=0)
    assert store.lookup(first.request_id, uid=1234)["state"] == "CODE_ISSUED"
    store.redeem(first.request_id, changed, actor=0)
    assert store.lookup(first.request_id, uid=1234)["state"] == "APPROVED"
    with pytest.raises(ApprovalError, match="INVALID_STATE"):
        store.redeem(first.request_id, changed, actor=0)
    assert store.lookup(first.request_id, uid=789) is None

    second = _request(store)
    clock[0] += 290
    code = store.issue(second.request_id, actor=0)
    clock[0] += 10
    with pytest.raises(ApprovalError, match="REQUEST_EXPIRED"):
        store.redeem(second.request_id, code, actor=0)
    clock[0] -= 15
    assert store.lookup(second.request_id, uid=1234)["state"] == "EXPIRED"
    assert not any(code.encode() in file.read_bytes() for file in store.directory.glob("*.sqlite3"))


def test_concurrent_consume_has_one_winner_and_recovery_never_replays(local):
    from dss_client.authorization.store import ApprovalError

    store, _clock = local
    binding = _request(store)
    store.approve(binding.request_id, actor=0)
    start = Barrier(4)

    def consume():
        start.wait(timeout=3)
        try:
            store.consume(binding, cooldown=1800)
        except ApprovalError as error:
            return error.code
        return "consumed"

    with ThreadPoolExecutor(4) as pool:
        results = list(pool.map(lambda _: consume(), range(4)))
    assert results.count("consumed") == 1 and results.count("INVALID_STATE") == 3
    store.mark_submitted(binding)
    store.recover()
    assert store.lookup(binding.request_id, uid=1234)["state"] == "UNKNOWN"
    with pytest.raises(ApprovalError, match="INVALID_STATE"):
        store.mark_submitted(binding)


def test_revoke_and_provider_generation_make_old_grants_unusable(local):
    from dss_client.authorization.store import ApprovalError

    store, _clock = local
    first, second = _request(store), _request(store)
    for binding in (first, second):
        store.approve(binding.request_id, actor=0)
    store.terminate(first.request_id, "REVOKED", actor=0)
    with pytest.raises(ApprovalError, match="INVALID_STATE"):
        store.consume(first, cooldown=1800)
    store.configure("disabled", actor=0)
    store.configure("local", actor=0)
    assert store.lookup(second.request_id, uid=1234)["state"] == "REVOKED"
    assert _request(store).binding_generation != second.binding_generation


def test_wrong_guesses_are_limited_and_confirmation_is_bound_to_resource(local):
    from dataclasses import replace
    from dss_client.authorization.store import ApprovalError

    store, _clock = local
    binding = _request(store)
    secret = store.issue(binding.request_id, actor=0)
    wrong = ("0" if secret[0] != "0" else "1") + secret[1:]
    for _ in range(2):
        with pytest.raises(ApprovalError, match="INVALID_CODE"):
            store.redeem(binding.request_id, wrong, actor=0)
    with pytest.raises(ApprovalError, match="RATE_LIMITED"):
        store.redeem(binding.request_id, wrong, actor=0)
    assert store.lookup(binding.request_id, uid=1234)["state"] == "REVOKED"

    second = _request(store)
    store.approve(second.request_id, actor=0)
    with pytest.raises(ApprovalError, match="BINDING_CHANGED"):
        store.consume(replace(second, resource_id="b" * 64), cooldown=1800)
    assert store.lookup(second.request_id, uid=1234)["state"] == "APPROVED"


def test_revoke_and_consume_race_cannot_both_win(local):
    from dss_client.authorization.store import ApprovalError

    store, _ = local
    binding = _request(store)
    store.approve(binding.request_id, actor=0)
    start = Barrier(2)

    def race(action):
        start.wait(timeout=2)
        try:
            action()
        except ApprovalError as error:
            return error.code
        return "WIN"

    with ThreadPoolExecutor(2) as pool:
        consume = pool.submit(race, lambda: store.consume(binding, cooldown=1800))
        revoke = pool.submit(race, lambda: store.terminate(binding.request_id, "REVOKED", actor=0))
        results = (consume.result(), revoke.result())
    assert results in (("WIN", "INVALID_STATE"), ("INVALID_STATE", "WIN"))
    expected = "CONSUMED" if results[0] == "WIN" else "REVOKED"
    assert store.lookup(binding.request_id, uid=1234)["state"] == expected


def test_v1_store_migration_preserves_a_pending_request(local):
    import sqlite3
    from dss_client.authorization.store import LocalStore

    store, clock = local
    original = _request(store)
    with sqlite3.connect(store.path) as database:
        database.execute("ALTER TABLE requests DROP COLUMN pid")
        database.execute("ALTER TABLE requests DROP COLUMN approved_at")
        database.execute("ALTER TABLE audit DROP COLUMN details")
        database.execute("PRAGMA user_version=1")
    migrated = LocalStore(store.directory, machine_id=store.machine_id, clock=lambda: clock[0], owner=os.geteuid())
    assert migrated.lookup(original.request_id, uid=1234)["state"] == "PENDING"
    migrated.approve(original.request_id, actor=0)
    assert migrated.observe_dispatch(original, started=True)


def test_an_approval_delayed_past_dispatch_budget_cannot_execute(local):
    store, clock = local
    item = _request(store)
    store.approve(item.request_id, actor=0)
    clock[0] += 2.01
    assert not store.observe_dispatch(item)
    assert store.lookup(item.request_id, uid=1234)["reason"] == "DISPATCH_DEADLINE"


@pytest.mark.parametrize(("threshold", "users", "step"), [(8, 1, 0), (20, 3, 0), (80, 80, 4)])
def test_throttles_fail_closed_for_user_machine_and_global_scopes(local, threshold, users, step):
    from dss_client.authorization.store import ApprovalError

    store, clock = local
    clock[0] = 12_000
    for index in range(threshold + 1):
        clock[0] = 12_000 + index * step
        item = _request(store, uid=2000 + (index % users))
        code = store.issue(item.request_id, actor=0)
        if index == threshold:
            with pytest.raises(ApprovalError, match="RATE_LIMITED"):
                store.redeem(item.request_id, code, actor=0)
            with pytest.raises(ApprovalError, match="INVALID_STATE"):
                store.approve(item.request_id, actor=0)
            assert store.lookup(item.request_id, uid=item.requester_uid)["state"] == "REVOKED"
        else:
            store.redeem(item.request_id, code, actor=0)
