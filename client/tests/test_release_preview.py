"""Check release compatibility without opening or restoring a live authorization ledger."""

from contextlib import closing
import importlib
import hashlib
import os
from pathlib import Path
import select
import sqlite3
import subprocess
import sys

import pytest


@pytest.fixture
def preview(monkeypatch):
    deploy = Path(__file__).resolve().parents[1] / "deploy"
    monkeypatch.syspath_prepend(str(deploy))
    return deploy


def test_sqlite_backup_includes_committed_wal_and_excludes_uncommitted_changes(tmp_path, preview):
    assert importlib.util.find_spec("release_preview"), "Client release preview is missing"
    module = importlib.import_module("release_preview")
    live, copied = tmp_path / "local.sqlite3", tmp_path / "local-copy.sqlite3"
    program = """
import os, sqlite3, sys
database = sqlite3.connect(sys.argv[1])
os.chmod(sys.argv[1], 0o600)
assert database.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",)
database.execute("CREATE TABLE requests (id INTEGER PRIMARY KEY, state TEXT)")
database.execute("INSERT INTO requests VALUES (1, 'REVOKED')")
database.commit()
database.execute("INSERT INTO requests VALUES (2, 'PENDING')")
os._exit(71)
"""
    run = subprocess.run((sys.executable, "-I", "-B", "-c", program, str(live)), timeout=8, check=False)
    assert run.returncode == 71
    wal = live.with_name(live.name + "-wal")
    before = wal.read_bytes()
    assert before
    module.copy_sqlite(live, copied)
    with closing(sqlite3.connect(copied)) as checked:
        assert checked.execute("SELECT * FROM requests").fetchall() == [(1, "REVOKED")]
    assert wal.read_bytes() == before


def test_sqlite_backup_leaves_stopped_source_without_wal_sidecars(tmp_path, preview):
    module = importlib.import_module("release_preview")
    live = tmp_path / "local.sqlite3"
    private = tmp_path / "private"
    private.mkdir(mode=0o700)
    with closing(sqlite3.connect(live)) as writer:
        assert writer.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",)
        writer.execute("CREATE TABLE requests (state TEXT)")
        writer.execute("INSERT INTO requests VALUES ('REVOKED')")
        writer.commit()
    live.chmod(0o600)
    assert sorted(path.name for path in tmp_path.iterdir()) == ["local.sqlite3", "private"]

    module.copy_sqlite(live, private / "copied.sqlite3")

    assert sorted(path.name for path in tmp_path.iterdir()) == ["local.sqlite3", "private"]
    with closing(sqlite3.connect(private / "copied.sqlite3")) as checked:
        assert checked.execute("SELECT state FROM requests").fetchone() == ("REVOKED",)


def test_sqlite_backup_refuses_a_live_sqlite_writer_until_the_unix_lock_is_available(tmp_path, preview, monkeypatch):
    module = importlib.import_module("release_preview")
    live, copied = tmp_path / "local.sqlite3", tmp_path / "copied.sqlite3"
    program = """
import os, sqlite3, sys
with sqlite3.connect(sys.argv[1]) as database:
    os.chmod(sys.argv[1], 0o600)
    assert database.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",)
    database.execute("CREATE TABLE requests (state TEXT)")
    database.execute("INSERT INTO requests VALUES ('PENDING')")
    print("ready", flush=True)
    sys.stdin.readline()
"""
    with subprocess.Popen((sys.executable, "-I", "-B", "-c", program, str(live)), text=True,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as writer:
        try:
            assert select.select([writer.stdout], [], [], 8)[0]
            assert writer.stdout.readline() == "ready\n"
            monkeypatch.setattr(module, "_SQLITE_COPY_TIMEOUT", 0.2)
            with pytest.raises(TimeoutError, match="authorization database backup"):
                module.copy_sqlite(live, copied)
            assert not copied.exists()
        finally:
            _, error = writer.communicate(input="finish\n", timeout=8)
            assert writer.returncode == 0, error
    monkeypatch.setattr(module, "_SQLITE_COPY_TIMEOUT", 20)
    module.copy_sqlite(live, copied)
    with closing(sqlite3.connect(copied)) as checked:
        assert checked.execute("SELECT state FROM requests").fetchone() == ("PENDING",)


def test_state_proof_rejects_a_candidate_that_changes_format_or_known_authorizations(tmp_path, preview):
    assert importlib.util.find_spec("release_preview"), "Client release preview is missing"
    module = importlib.import_module("release_preview")
    database = tmp_path / "state.sqlite3"
    with closing(sqlite3.connect(database)) as db:
        db.execute("PRAGMA user_version=4")
        db.execute("CREATE TABLE requests (id INTEGER PRIMARY KEY, state TEXT)")
        db.execute("INSERT INTO requests VALUES (1, 'REVOKED')")
        db.commit()
        expected = module.database_fingerprint(database)
        db.execute("UPDATE requests SET state='APPROVED' WHERE id=1")
        db.commit()
        with pytest.raises(ValueError, match="changed the authorization"):
            module.verify_database_fingerprint(database, expected)
        db.execute("UPDATE requests SET state='REVOKED' WHERE id=1")
        db.execute("PRAGMA user_version=5")
        db.commit()
        with pytest.raises(ValueError, match="changed the authorization"):
            module.verify_database_fingerprint(database, expected)


def test_release_report_rejects_a_managed_candidate_that_drops_a_center_version(preview):
    module = importlib.import_module("release_preview")
    current = {"generation": 6, "mode": "managed", "center_versions": [1, 2], "protocol": 1, "manifest": "a" * 64}
    module.verify_release_report(current, {**current, "center_versions": [1, 2, 3]})
    with pytest.raises(ValueError, match="installed center protocol support"):
        module.verify_release_report(current, {**current, "center_versions": [2]})


def test_install_inputs_keep_the_verified_wheel_bytes_if_the_source_is_replaced(tmp_path, preview):
    module = importlib.import_module("release_preview")
    source, staged = tmp_path / "wheelhouse", tmp_path / "staged"
    source.mkdir()
    names = ("dss_client-0.1.1-py3-none-any.whl", "dss_shared-0.1.0-py3-none-any.whl",
             "limited_shell-0.12.0rc1-py3-none-any.whl")
    for name in names:
        (source / name).write_bytes(name.encode())
    manifest = "".join(f"{hashlib.sha256(name.encode()).hexdigest()}  {name}\n" for name in names)
    (source / "SHA256SUMS").write_text(manifest)
    wheels = module.stage_wheelhouse(source, staged, owner=os.geteuid())
    (source / names[0]).write_bytes(b"changed after verification")
    assert [wheel.read_bytes() for wheel in wheels] == [name.encode() for name in sorted(names)]
    assert (staged / "SHA256SUMS").read_text() == manifest
