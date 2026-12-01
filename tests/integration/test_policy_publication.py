"""Generation staging leaves all live policy locations unchanged."""

from dataclasses import replace
import hashlib
import json

import pytest

from dss_client.policy import publisher
from dss_client.policy.compiler import compile_policy
from dss_client.policy.publisher import CandidateStore
from dss_shared.policy import PolicyError


def test_staging_writes_complete_candidate_without_applying_live_policy(tmp_path):
    current = tmp_path / "active"
    current.write_text("generation 1")
    store = CandidateStore(tmp_path)
    bundle = compile_policy({}, generation=2)

    staged = store.stage(bundle)
    assert staged.path == tmp_path / "generation-2"
    assert set(p.name for p in staged.path.iterdir()) == {
        "effective.json", "guard.json", "lshell.conf", "manifest.json",
    }
    assert json.loads((staged.path / "effective.json").read_bytes())["generation"] == 2
    assert store.verify(2, expected_digest=staged.manifest_digest) == staged
    assert current.read_text() == "generation 1"
    with pytest.raises(PolicyError, match="exists"):
        store.stage(bundle)


def test_failed_stage_does_not_leave_a_trusted_candidate(tmp_path, monkeypatch):
    store = CandidateStore(tmp_path)
    bundle = compile_policy({}, generation=2)

    def fail(_path, _content):
        raise OSError("simulated write failure")

    monkeypatch.setattr(store, "_write_file", fail)
    with pytest.raises(OSError, match="simulated write failure"):
        store.stage(bundle)
    assert list(tmp_path.iterdir()) == []


def test_modified_or_symlinked_artifacts_are_not_accepted(tmp_path):
    store = CandidateStore(tmp_path)
    bundle = compile_policy({}, generation=2)
    staged = store.stage(bundle)
    guard = staged.path / "guard.json"
    guard.write_bytes(b"changed")
    with pytest.raises(PolicyError, match="drift"):
        store.verify(2)
    guard.unlink()
    guard.symlink_to(staged.path / "effective.json")
    with pytest.raises(PolicyError, match="unsafe"):
        store.verify(2)


def test_candidate_checks_approved_manifest_even_if_snapshot_is_self_consistent(tmp_path):
    store = CandidateStore(tmp_path)
    staged = store.stage(compile_policy({}, generation=2))
    guard = staged.path / "guard.json"
    edited = b'{"generation":2,"rules":{"other.operation":{}}}'
    guard.write_bytes(edited)
    manifest = staged.path / "manifest.json"
    revised = json.loads(manifest.read_bytes())
    revised["files"]["guard.json"] = hashlib.sha256(edited).hexdigest()
    manifest.write_text(json.dumps(revised), encoding="utf-8")
    with pytest.raises(PolicyError, match="approved"):
        store.verify(2, expected_digest=staged.manifest_digest)


def test_rejects_compiled_artifacts_with_inconsistent_generations(tmp_path):
    store = CandidateStore(tmp_path)
    policy = compile_policy({}, generation=2)
    inconsistent = replace(policy, guard=b'{"mode":"standalone","generation":1,"rules":{}}')
    with pytest.raises(PolicyError, match="generation"):
        store.stage(inconsistent)
    assert list(tmp_path.iterdir()) == []


def test_post_rename_sync_failure_can_reconcile_only_the_same_candidate(tmp_path, monkeypatch):
    store = CandidateStore(tmp_path)
    policy = compile_policy({}, generation=2)
    sync = publisher._sync_dir

    def simulated_failure(path):
        if path == store.root:
            raise OSError("simulated directory sync failure")
        return sync(path)

    with monkeypatch.context() as patch:
        patch.setattr(publisher, "_sync_dir", simulated_failure)
        with pytest.raises(OSError, match="directory sync failure"):
            store.stage(policy)
    assert store.reconcile_stage(policy).generation == 2
    altered = replace(policy, lshell=policy.lshell + "# changed\n")
    with pytest.raises(PolicyError, match="approved"):
        store.reconcile_stage(altered)
    assert not (tmp_path / "active").exists()


def test_store_rejects_a_world_writable_non_sticky_ancestor(tmp_path):
    parent = tmp_path / "insecure"
    parent.mkdir()
    store = parent / "store"
    store.mkdir()
    parent.chmod(0o777)
    with pytest.raises(PolicyError, match="ancestor"):
        CandidateStore(store)
