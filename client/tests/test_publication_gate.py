"""Policy publication must stop new work before draining old operations."""

from concurrent.futures import ThreadPoolExecutor
import os
from threading import Event

import pytest


def test_gate_drains_old_work_and_keeps_new_work_paused(tmp_path):
    from dss_client.policy.gate import PublicationGate, PublicationPaused

    gate = PublicationGate(tmp_path.resolve() / "control", owner=os.geteuid(), operation_group=os.getegid())
    gate.initialize()
    paused, drained = Event(), Event()

    def publish():
        with gate.writer():
            gate.pause()
            paused.set()
            with gate.drain(timeout=3):
                drained.set()

    with ThreadPoolExecutor() as workers:
        with gate.operation():
            worker = workers.submit(publish)
            assert paused.wait(2)
            with pytest.raises(PublicationPaused):
                with gate.operation():
                    pytest.fail("new operation admitted while draining")
            assert not drained.is_set()
        worker.result(3)
    assert drained.is_set()
    with pytest.raises(PublicationPaused):
        with gate.operation():
            pytest.fail("pause must survive exit of the publisher")
    with gate.writer(), gate.drain(timeout=1):
        gate.resume()
    with gate.operation():
        pass


def test_missing_or_unprotected_control_fails_closed(tmp_path):
    from dss_client.policy.gate import PublicationGate, PublicationPaused

    gate = PublicationGate(tmp_path.resolve() / "control", owner=os.geteuid(), operation_group=os.getegid())
    with pytest.raises(PublicationPaused):
        with gate.operation():
            pytest.fail("missing lock allowed an operation")
    gate.initialize()
    (gate.directory / "operation.lock").chmod(0o666)
    with pytest.raises(PublicationPaused):
        with gate.operation():
            pytest.fail("unprotected lock allowed an operation")


def test_gate_can_retry_lock_initialization_interrupted_before_permissions(tmp_path, monkeypatch):
    from dss_client.policy.gate import PublicationGate

    gate = PublicationGate(tmp_path.resolve() / "control", owner=os.geteuid(), operation_group=os.getegid())
    chmod = os.fchmod

    def interrupt(fd, mode):
        if mode == 0o640:
            raise OSError("interrupted while staging the operation lock")
        chmod(fd, mode)

    with monkeypatch.context() as fault:
        fault.setattr(os, "fchmod", interrupt)
        with pytest.raises(OSError, match="interrupted while staging"):
            gate.initialize()
    operation = gate.directory / "operation.lock"
    assert not operation.exists()
    gate.initialize()
    inode = operation.stat().st_ino
    gate.initialize()
    assert operation.stat().st_ino == inode
    assert (gate.directory / ".initialize.lock").stat().st_mode & 0o777 == 0o600


def test_interrupted_ticket_replacement_keeps_previous_pause_proof(tmp_path, monkeypatch):
    from dss_client.policy.gate import PublicationGate, PublicationPaused

    gate = PublicationGate(tmp_path.resolve() / "control", owner=os.geteuid(), operation_group=os.getegid())
    gate.initialize()
    with gate.writer():
        gate.pause(ticket=b"previous proof")
        with monkeypatch.context() as patch:
            def fail_replace(_source, _target):
                raise OSError("fixture publication interruption")

            patch.setattr(os, "replace", fail_replace)
            with pytest.raises(OSError, match="fixture publication interruption"):
                gate.pause(ticket=b"new proof")
        assert gate.pause_ticket() == b"previous proof"
        assert list(gate.directory.glob(".pause-*")) == []
    with pytest.raises(PublicationPaused):
        with gate.operation():
            pytest.fail("the previous pause was lost during replacement")


def test_release_proof_survives_repause_but_failed_release_restores_pause(tmp_path, monkeypatch):
    from dss_client.policy import gate as publication

    gate = publication.PublicationGate(tmp_path.resolve() / "control", owner=os.geteuid(), operation_group=os.getegid())
    gate.initialize()
    first = publication.standalone_admission_ticket(1, "a" * 64)
    second = publication.standalone_admission_ticket(2, "b" * 64)
    with gate.writer():
        gate.pause(ticket=first)
        with gate.drain(timeout=1):
            gate.resume()
        with gate.operation():
            assert gate.release_ticket() == first
        gate.pause(ticket=second)
        assert gate.release_ticket() == first and gate.pause_ticket() == second

        sync = publication._sync_dir
        original_error = OSError("fixture interrupted admission directory sync")
        fail = True

        def failed_once(path):
            nonlocal fail
            if fail:
                fail = False
                raise original_error
            return sync(path)

        with monkeypatch.context() as fault:
            fault.setattr(publication, "_sync_dir", failed_once)
            with gate.drain(timeout=1), pytest.raises(OSError, match="interrupted admission directory sync"):
                gate.resume()
        assert gate.pause_ticket() == second
        with pytest.raises(FileNotFoundError):
            gate.release_ticket()
    with pytest.raises(publication.PublicationPaused):
        with gate.operation():
            pytest.fail("failed directory sync left the operation admitted")


def test_release_fence_keeps_ssh_and_operations_closed_during_fsync_and_failed_revert(tmp_path, monkeypatch):
    from dss_client.policy import gate as publication

    location = tmp_path.resolve() / "control"
    ownership = {"owner": os.geteuid(), "operation_group": os.getegid()}
    gate = publication.PublicationGate(location, **ownership)
    gate.initialize()
    ticket = publication.standalone_admission_ticket(1, "a" * 64)
    original_sync, original_replace = publication._sync_dir, os.replace
    gate.pause(ticket=ticket)

    def fail_after_moving_pause(path):
        if gate.receipt.exists() and not gate.marker.exists():
            with pytest.raises(publication.PublicationPaused):
                gate.admit_shell()
            raise OSError("fixture failed syncing the release")
        return original_sync(path)

    def fail_revert(source, target):
        if source == gate.receipt:
            raise OSError("fixture failed restoring the pause")
        return original_replace(source, target)

    with monkeypatch.context() as fault:
        fault.setattr(publication, "_sync_dir", fail_after_moving_pause)
        fault.setattr(os, "replace", fail_revert)
        with gate.writer(), gate.drain(timeout=1), pytest.raises(OSError, match="fixture failed"):
            gate.resume()
    reopened = publication.PublicationGate(location, **ownership)
    assert reopened.is_paused()
    with pytest.raises(publication.PublicationPaused):
        reopened.admit_shell()
    with pytest.raises(publication.PublicationPaused), reopened.operation():
        pytest.fail("publication failure admitted an ordinary operation")
    with reopened.writer(), reopened.drain(timeout=1):
        reopened.resume()
    reopened.admit_shell()
    assert reopened.release_ticket() == ticket and not reopened.is_paused()
