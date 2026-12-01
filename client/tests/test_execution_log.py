"""Authoritative logging, UTC retention, redaction, and file safety."""

from dataclasses import replace
from datetime import datetime, timedelta, timezone
import fcntl
import json
import os

import pytest

from dss_client.audit.execution_log import ExecutionEvent, ExecutionLog
from dss_client.audit.redaction import Redactor
from dss_shared.policy import PolicyError


def record():
    return ExecutionEvent(
        uid=1001, pid=917, generation=7, backend="broker", operation="docker.logs",
        parameters={"container": "demo", "password": "dummy-config-sensitive"},
        argv=("docker.logs", "demo"), exit_code=0,
        stdout="ready\nAuthorization: Bearer dummy-line-sensitive\n", stderr="",
    )


def test_logs_only_redacted_results_and_uses_private_utc_daily_file(tmp_path):
    when = datetime(2026, 12, 1, 7, 30, tzinfo=timezone(timedelta(hours=8)))
    log = ExecutionLog(tmp_path, clock=lambda: when)
    log.append(record())
    path = tmp_path / "2026-11-30.jsonl"
    assert path.stat().st_mode & 0o777 == 0o600
    row = json.loads(path.read_text())
    assert row["uid"] == 1001 and row["source"]["pid"] == 917
    assert row["time"] == "2026-11-30T23:30:00Z"
    assert row["argv"] == ["docker.logs", "demo"] and row["exit_code"] == 0
    assert row["parameters"]["password"] == "[REDACTED]"
    assert "ready\n" in row["stdout"]
    assert "dummy-line-sensitive" not in path.read_text()


def test_30_utc_partitions_include_today_and_keep_unrelated_files(tmp_path):
    day = datetime(2026, 11, 30, tzinfo=timezone.utc)
    log = ExecutionLog(tmp_path, clock=lambda: day)
    for age in range(32):
        path = tmp_path / f"{(day - timedelta(days=age)).date()}.jsonl"
        path.touch(mode=0o600)
    (tmp_path / "unrelated.jsonl").write_text("unrelated")
    log.append(record())
    assert len(list(tmp_path.glob("2026-*.jsonl"))) == 30
    assert (tmp_path / f"{(day - timedelta(days=29)).date()}.jsonl").exists()
    assert (tmp_path / "unrelated.jsonl").read_text() == "unrelated"


def test_logger_rejects_unprotected_directory_symlinks_and_shared_file(tmp_path):
    day = datetime(2026, 11, 30, tzinfo=timezone.utc)
    log = ExecutionLog(tmp_path, clock=lambda: day)
    by_day = tmp_path / "2026-11-30.jsonl"
    unrelated = tmp_path / "other"
    unrelated.write_text("keep")
    by_day.symlink_to(unrelated)
    with pytest.raises((OSError, PolicyError)):
        log.append(record())
    assert unrelated.read_text() == "keep"
    by_day.unlink()
    by_day.touch(mode=0o644)
    with pytest.raises(PolicyError):
        log.append(record())
    tmp_path.chmod(0o755)
    try:
        with pytest.raises(PolicyError):
            log.append(record())
    finally:
        tmp_path.chmod(0o700)


def test_redacts_before_clipping_multi_byte_output(tmp_path):
    redactor = Redactor(literals=("known-fake-value",), max_output_bytes=20)
    log = ExecutionLog(tmp_path, redactor=redactor)
    saved = log.append(replace(record(), stdout="known-fake-value 明明明明"))
    assert len(saved["stdout"].encode("utf-8")) <= 20
    assert saved["truncated"]
    assert "known-fake-value" not in saved["stdout"]


def test_partial_write_does_not_leave_an_incomplete_execution_record(tmp_path, monkeypatch):
    from dss_client.audit import execution_log

    day = datetime(2026, 11, 30, tzinfo=timezone.utc)
    log = ExecutionLog(tmp_path, clock=lambda: day)
    log.append(record())
    path = tmp_path / "2026-11-30.jsonl"
    previous = path.read_bytes()
    write = os.write
    calls = 0

    def fail(fd, data):
        nonlocal calls
        calls += 1
        if calls == 1:
            return write(fd, data[:12])
        raise OSError("simulated disk error")

    with monkeypatch.context() as patch:
        patch.setattr(execution_log.os, "write", fail)
        with pytest.raises(OSError):
            log.append(record())
    assert path.read_bytes() == previous


def test_log_write_cannot_wait_indefinitely_for_another_writer(tmp_path):
    log = ExecutionLog(tmp_path, lock_timeout=0.025)
    with log._locked() as directory:
        with log._file(directory, ".writer.lock") as fd:
            with pytest.raises(BlockingIOError):
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(TimeoutError, match="busy"):
            log.append(record())
