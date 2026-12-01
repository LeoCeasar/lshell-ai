"""Live rule validation rejects additional rules and changes to the owning UID."""

import copy
from pathlib import Path
import subprocess
from types import SimpleNamespace

import pytest


def test_network_check_requires_exact_uid_chain_and_verdict():
    from dss_client.platform.network import _matches_policy

    table = {"family": "inet", "table": "dss_devops"}
    valid = [
        {"table": {"family": "inet", "name": "dss_devops", "handle": 3}},
        {"chain": {**table, "name": "output", "handle": 1, "hook": "output", "type": "filter",
                   "prio": 0, "policy": "accept"}},
        {"rule": {**table, "chain": "output", "handle": 2, "expr": [
            {"match": {"op": "==", "left": {"meta": {"key": "skuid"}}, "right": 1890}},
            {"counter": {"packets": 10, "bytes": 1024}}, {"drop": None},
        ]}},
    ]
    assert _matches_policy(valid, 1890)
    assert not _matches_policy(valid, 1891)
    assert not _matches_policy([*valid, valid[-1]], 1890)
    altered = copy.deepcopy(valid)
    altered[1]["chain"]["hook"] = "input"
    assert not _matches_policy(altered, 1890)
    altered = copy.deepcopy(valid)
    altered[2]["rule"]["expr"][-1] = {"accept": None}
    assert not _matches_policy(altered, 1890)


def test_network_rejects_an_unrelated_operation_before_calling_nft():
    from dss_shared.policy import PolicyError

    from dss_client.platform.network import _render_rules

    template = (Path(__file__).resolve().parents[1] / "security/network/devops.nft").read_bytes()
    assert b"meta skuid 1890 counter drop" in _render_rules(template, 1890)
    with pytest.raises(PolicyError, match="rule template"):
        _render_rules(b"add table inet other_policy\n" + template, 1890)


def test_network_rechecks_a_table_created_between_kernel_reads(monkeypatch):
    from dss_client.platform import network

    loaded = b'{"nftables":[{"table":{"family":"inet","name":"dss_devops"}}]}'
    replies = iter((subprocess.CompletedProcess([], 1, b"", b"not found"),
                    subprocess.CompletedProcess([], 0, loaded, b""),
                    subprocess.CompletedProcess([], 0, loaded, b"")))
    monkeypatch.setattr(network, "_run", lambda *args: next(replies))
    assert network._live_table() == [{"table": {"family": "inet", "name": "dss_devops"}}]


def _table(chain, revision=None):
    table = {"family": "inet", "table": "dss_devops"}
    statement = {
        **table, "chain": chain, "handle": 2, "expr": [
            {"match": {"op": "==", "left": {"meta": {"key": "skuid"}}, "right": 1890}},
            {"counter": {"packets": 10, "bytes": 1024}}, {"drop": None},
        ],
    }
    if revision is not None:
        statement["comment"] = "DSS egress " + revision
    return [
        {"table": {"family": "inet", "name": "dss_devops", "handle": 1}},
        {"chain": {**table, "name": chain, "handle": 1, "hook": "output", "type": "filter",
                   "prio": 0, "policy": "accept"}},
        {"rule": statement},
    ]


@pytest.fixture
def release_network(tmp_path, monkeypatch):
    from dss_client.platform import network

    previous, offered = tmp_path / "old.nft", tmp_path / "new.nft"
    original = (Path(__file__).resolve().parents[1] / "security/network/devops.nft").read_bytes()
    previous.write_bytes(original)
    offered.write_bytes(original.removesuffix(b"\n") + b' comment "DSS egress r2"\n')
    receipt = tmp_path / "nftables-owner"
    receipt.write_text("a" * 32 + "\n", encoding="ascii")
    receipt.chmod(0o600)
    monkeypatch.setattr(network, "OWNERSHIP", receipt, raising=False)
    monkeypatch.setattr(network, "read_protected_file", lambda path, _limit: path.read_bytes())
    monkeypatch.setattr(network, "controlled_account", lambda: SimpleNamespace(pw_uid=1890))
    monkeypatch.setattr(network, "require_dedicated_uid", lambda *_: None)
    monkeypatch.setattr(network, "require_executable", lambda *_: None)
    monkeypatch.setattr(network, "read_generation", lambda: 19, raising=False)
    return network, previous, offered, "output_" + "a" * 32


def test_network_release_rejects_an_identical_unowned_rule(release_network, monkeypatch):
    from dss_shared.policy import PolicyError

    network, previous, offered, _ = release_network
    monkeypatch.setattr(network, "_live_table", lambda: _table("output"))
    monkeypatch.setattr(network, "_run", lambda *_a, **_kw: pytest.fail("mutated site rules"))
    with pytest.raises(PolicyError, match="owned"):
        network.check_network_release(previous, offered)


def test_network_release_replaces_only_the_owned_rule_and_replays(release_network, monkeypatch):
    network, previous, offered, chain = release_network
    active = _table(chain)
    batches = []
    monkeypatch.setattr(network, "_live_table", lambda: active)

    def replace(*args, **options):
        nonlocal active
        assert args == ("dss_devops", chain, 2, 1890)
        assert options == {"generation": 19, "revision": "r2"}
        batches.append(args)
        active = _table(chain, "r2")
        raise InterruptedError("kernel committed before client receipt")

    monkeypatch.setattr(network, "replace_owned_rule", replace, raising=False)
    network.check_network_release(previous, offered)
    with pytest.raises(InterruptedError):
        network.apply_network_release(previous, offered, forward=True)
    network.apply_network_release(previous, offered, forward=True)
    assert len(batches) == 1


def test_network_release_aborts_when_ruleset_changes_during_inspection(release_network, monkeypatch):
    from dss_shared.policy import PolicyError

    network, previous, offered, chain = release_network
    generations = iter((19, 20))
    monkeypatch.setattr(network, "read_generation", lambda: next(generations))
    monkeypatch.setattr(network, "_live_table", lambda: _table(chain))
    monkeypatch.setattr(network, "replace_owned_rule", lambda *_a, **_kw: pytest.fail("stale update"), raising=False)
    with pytest.raises(PolicyError, match="changed during inspection"):
        network.apply_network_release(previous, offered, forward=True)


def test_network_owned_layout_cannot_be_used_with_a_legacy_candidate(release_network, monkeypatch):
    from dss_shared.policy import PolicyError

    network, _, _, chain = release_network
    monkeypatch.setattr(network, "_live_table", lambda: _table("output"))
    network.check_legacy_candidate()
    monkeypatch.setattr(network, "_live_table", lambda: _table(chain))
    with pytest.raises(PolicyError, match="candidate"):
        network.check_legacy_candidate()
    monkeypatch.setattr(network, "_live_table", lambda: None)
    with pytest.raises(PolicyError, match="candidate"):
        network.check_legacy_candidate()


def test_network_restoration_requires_owned_layout_for_an_asset_switch(release_network, monkeypatch):
    from dss_shared.policy import PolicyError

    network, previous, _, chain = release_network
    monkeypatch.setattr(network, "TEMPLATE", previous)
    monkeypatch.setattr(network.os, "getuid", lambda: 0)
    monkeypatch.setattr(network.os, "geteuid", lambda: 0)
    monkeypatch.setattr(network, "_live_table", lambda: _table("output"))
    network.enforce(check_only=True)
    with pytest.raises(PolicyError, match="differs"):
        network.enforce(check_only=True, require_owned=True)
    monkeypatch.setattr(network, "_live_table", lambda: _table(chain))
    network.enforce(check_only=True, require_owned=True)


def test_network_release_restores_the_selected_rule_after_reboot(release_network, monkeypatch):
    network, previous, offered, chain = release_network
    active = None
    monkeypatch.setattr(network, "_live_table", lambda: active)

    def load(*args, input):
        nonlocal active
        assert args == ("-f", "-")
        assert input.startswith(b"create table inet dss_devops\n")
        assert (f"add rule inet dss_devops {chain} meta skuid 1890 counter drop\n").encode() in input
        active = _table(chain)
        return subprocess.CompletedProcess([], 0, b"", b"")

    monkeypatch.setattr(network, "_run", load)
    network.apply_network_release(previous, offered, forward=False)
    assert network._live_table() == _table(chain)
