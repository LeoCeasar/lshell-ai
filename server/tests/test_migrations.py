"""The center database must migrate independently and enforce its durable constraints."""

import os
import sqlite3
from importlib.resources import files

import pytest


def test_first_migration_is_atomic_and_reopens_existing_data(tmp_path):
    from dss_server.database.storage import Database

    path = tmp_path.resolve() / "state" / "center.sqlite3"
    database = Database(path)
    with database.write() as db:
        tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert {"administrators", "clients", "policy_versions", "operation_requests", "authorization_grants",
                "execution_records", "audit_logs"} <= tables
        db.execute("INSERT INTO administrators (id, username, password_hash) VALUES ('admin', 'operator', 'fixture')")
    with Database(path).write() as db:
        assert db.execute("SELECT username FROM administrators").fetchone()[0] == "operator"
        assert db.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        with pytest.raises(sqlite3.IntegrityError):
            db.execute("INSERT INTO administrators (id, username, password_hash) VALUES ('other', 'operator', 'fixture')")
    assert os.stat(path).st_mode & 0o077 == 0


def test_unowned_writable_or_unknown_version_database_refused(tmp_path):
    from dss_server.database.storage import Database

    path = tmp_path.resolve() / "state" / "center.sqlite3"
    database = Database(path)
    with database.write() as db:
        db.execute("PRAGMA user_version=100")
    with pytest.raises(ValueError, match="version"):
        Database(path)
    path.chmod(0o666)
    with pytest.raises(OSError, match="protected"):
        Database(path)


def test_existing_t07_database_migrates_without_discarding_acknowledged_version(tmp_path):
    from dss_server.database.storage import Database

    path = tmp_path.resolve() / "state" / "center.sqlite3"
    path.parent.mkdir(mode=0o700)
    with sqlite3.connect(path) as connection:
        schema = files("dss_server.database").joinpath("migrations", "001_initial.sql").read_text(encoding="utf-8")
        connection.executescript(schema)
        connection.execute("PRAGMA user_version=1")
        connection.execute("INSERT INTO administrators(id,username,password_hash) VALUES ('tester','operator','fixture')")
        connection.execute("INSERT INTO clients(machine_id,generation,created,applied_version,application_state,"
                           "applied_lease_expires,retirement_digest) VALUES ('machine',1,10,3,'applied',100,?)", (b"fixture",))
    path.chmod(0o600)
    with Database(path).write() as db:
        assert db.execute("PRAGMA user_version").fetchone()[0] >= 3
        assert db.execute("SELECT username FROM administrators").fetchone()[0] == "operator"
        assert tuple(db.execute("SELECT confirmed_version,confirmed_lease_expires FROM clients").fetchone()) == (3, 100)
        assert db.execute("PRAGMA foreign_key_check").fetchall() == []
