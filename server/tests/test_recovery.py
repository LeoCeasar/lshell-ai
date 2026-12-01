"""Offline center recovery preserves history and cannot resurrect a capability."""

import sqlite3
from time import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
import pytest

from test_api_contract import OPERATION, PUBLIC, ROOT, _heartbeat, _publication, _register, center
from test_machine_identity import authority_material, make_csr


def _private(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def _keys():
    cert, key = authority_material()
    return {"client-ca.pem": cert.public_bytes(serialization.Encoding.PEM), "client-ca.key": _private(key),
            "policy-signing.key": _private(Ed25519PrivateKey.generate()), "enrollment.key": b"r" * 32,
            "short-code.key": b"a" * 32}


def _private_dir(path):
    path.mkdir(mode=0o700)
    path.chmod(0o700)
    return path


def _pki(path, materials):
    _private_dir(path)
    for name, data in materials.items():
        file = path / name
        file.write_bytes(data)
        file.chmod(0o600)
    return path


def test_center_backup_recovers_history_with_replaced_authority(center, tmp_path):
    from dss_server.api.app import create_app
    from dss_server.audit.records import recent
    from dss_server.database.recovery import backup, restore
    from dss_server.main import _center
    from dss_server.authentication.browser import BrowserAuthentication, authenticator_code
    from dss_server.errors import ServiceError

    client, admin, tokens, _, original = center
    machine, identity = _register(client, tokens[0])
    _publication(client, admin)
    assert _heartbeat(client, machine).status_code == 200
    for request in ("old-consumed", "old-revoked", "old-inflight", "old-known", "old-code"):
        path = ROOT + "/requests/" + request
        assert client.post(ROOT + "/requests", headers=machine, json={**OPERATION, "request_id": request}).status_code == 201
        if request == "old-code":
            assert client.post(path + "/generate-code", headers=admin, json={}).status_code == 200
            continue
        assert client.post(path + "/approve", headers=admin, json={}).status_code == 200
        if request in ("old-inflight", "old-known"):
            assert client.post(path + "/consume", headers=machine, json=OPERATION).status_code == 200
        if request == "old-known":
            body = {"event_id": "known-event", "request_id": request, "state": "SUCCESS", "elapsed_ms": 4,
                    "error_code": None, "log_missing": False}
            assert client.post(path + "/result", headers=machine, json=body).status_code == 200

    service = client.app.state.fixture_center
    browser = BrowserAuthentication(service.administrators)
    secret = b"b" * 20
    with original.write() as db:
        service.administrators.configure_totp(db, "admin", "correct fixture password", secret)
        old_session = browser.login(db, "admin", "correct fixture password", authenticator_code(secret, client.app.state.fixture_clock[0] // 30))
    source_keys = {**_keys(), "policy-signing.key": _private(service.policies.key),
                   "client-ca.pem": service.registry.authority.certificate.public_bytes(serialization.Encoding.PEM),
                   "client-ca.key": _private(service.registry.authority.key)}
    bundle = _private_dir(tmp_path / "backups") / "before-terminal"
    backup(original.path, bundle, source_keys)
    assert bundle.stat().st_mode & 0o777 == 0o700
    assert all(path.is_file() and path.stat().st_mode & 0o777 == 0o600 for path in bundle.iterdir())
    assert client.post(ROOT + "/requests/old-consumed/consume", headers=machine, json=OPERATION).status_code == 200
    assert client.post(ROOT + "/requests/old-revoked/revoke", headers=admin, json={}).status_code == 200

    destination = _private_dir(tmp_path / "recovered") / "center.sqlite3"
    with pytest.raises(ValueError, match="replacement"):
        restore(bundle, destination, source_keys)
    assert not destination.exists()
    replacement = _keys()
    recovered = restore(bundle, destination, replacement)
    with pytest.raises(FileExistsError):
        restore(bundle, destination, replacement)
    with pytest.raises(ValueError, match="recovery identity"):
        _center(recovered, _pki(tmp_path / "old-pki", source_keys))
    restored_service = _center(recovered, _pki(tmp_path / "new-pki", replacement))
    with recovered.write() as db:
        assert dict(db.execute("SELECT id,state FROM operation_requests").fetchall()) == {
            "old-consumed": "UNKNOWN", "old-revoked": "UNKNOWN", "old-inflight": "UNKNOWN", "old-known": "SUCCESS",
            "old-code": "UNKNOWN",
        }
        assert db.execute("SELECT code_digest,expires FROM authorization_grants WHERE request_id='old-code'").fetchone()[:] == (None, None)
        with pytest.raises(ServiceError, match="ADMIN_IDENTITY_DENIED"):
            BrowserAuthentication(restored_service.administrators).authenticate(db, old_session)
        assert db.execute("SELECT count(*) FROM clients WHERE active=1").fetchone()[0] == 0
        assert db.execute("SELECT state FROM execution_records WHERE request_id='old-known'").fetchone()[0] == "SUCCESS"
        assert any(event["action"] == "center_restored" for event in recent(db))
        actor = restored_service.administrators.create(db, "recover", "correct recovery password")
        authority = restored_service.administrators.sign_in(db, "recover", "correct recovery password")
        next_enrollment = restored_service.registry.enroll(db, "fixture-a", 120, actor=actor)

    with TestClient(create_app(restored_service)) as standby:
        assert standby.get(ROOT + "/audit", headers=admin).status_code == 401
        assert standby.post(ROOT + "/requests/old-consumed/consume", headers=machine, json=OPERATION).status_code == 401
        assert standby.post(ROOT + "/clients/register", headers={**PUBLIC, "Authorization": "Enrollment " + tokens[1]},
                            json={"csr": make_csr()}).status_code == 401
        local, new = _register(standby, next_enrollment)
        assert new["binding_generation"] == 2
        assert standby.get(ROOT + "/policies/current", headers=local).json()["document"]["policy"]["permissions"] == {}
        assert standby.get(ROOT + "/requests/old-known", headers=local).status_code == 404
        assert standby.post(ROOT + "/clients/heartbeat", headers={**PUBLIC, "Authorization": "Retirement " + identity["retirement_token"]},
                            json={"kind": "unbind", "machine_id": "fixture-a", "binding_generation": 1,
                                  "event_id": "late-unbind"}).status_code == 401
        new_admin = {**PUBLIC, "Authorization": "Bearer " + authority}
        assert standby.get(ROOT + "/requests/old-known", headers=new_admin).json()["result"]["state"] == "SUCCESS"
    assert client.get(ROOT + "/requests/old-consumed", headers=admin).json()["state"] == "CONSUMED"


def test_recovery_rejects_tampering_and_unsafe_backup_paths(center, tmp_path):
    from dss_server.database.recovery import backup, restore

    client, _, _, _, original = center
    service = client.app.state.fixture_center
    keys = {**_keys(), "policy-signing.key": _private(service.policies.key),
            "client-ca.pem": service.registry.authority.certificate.public_bytes(serialization.Encoding.PEM),
            "client-ca.key": _private(service.registry.authority.key)}
    bundle = _private_dir(tmp_path / "backups") / "archive"
    backup(original.path, bundle, keys)
    with pytest.raises(FileExistsError):
        backup(original.path, bundle, keys)
    path = bundle / "center.sqlite3"
    qualified = _private_dir(tmp_path / "state") / "center.sqlite3"
    new_keys = _keys()
    path.chmod(0o644)
    with pytest.raises(OSError, match="protected"):
        restore(bundle, qualified, new_keys)
    path.chmod(0o600)
    with sqlite3.connect(path) as db:
        db.execute("UPDATE administrators SET enabled=0")
    with pytest.raises(ValueError, match="checksum"):
        restore(bundle, qualified, new_keys)
    assert not qualified.exists()


def test_backup_reads_legacy_schema_and_atomic_publication_stays_no_overwrite(center, tmp_path, monkeypatch):
    from dss_server.database import recovery
    from dss_server.database.storage import Database
    from dss_server.main import _center

    client, _, tokens, _, source = center
    _register(client, tokens[0])
    service = client.app.state.fixture_center
    keys = {**_keys(), "policy-signing.key": _private(service.policies.key),
            "client-ca.pem": service.registry.authority.certificate.public_bytes(serialization.Encoding.PEM),
            "client-ca.key": _private(service.registry.authority.key)}
    with source.write() as db:
        db.execute("DROP TABLE recovery_identity")
        db.execute("PRAGMA user_version=3")
    memento = source.path.read_bytes()
    directory = _private_dir(tmp_path / "backups")
    assert recovery.check_state(source.path, keys) == 3
    with pytest.raises(ValueError, match="legacy center history"):
        recovery.backup(source.path, directory / "mismatched", _keys())
    bundle = recovery.backup(source.path, directory / "previous", keys)
    assert source.path.read_bytes() == memento
    with sqlite3.connect(bundle / "center.sqlite3") as db:
        assert db.execute("PRAGMA user_version").fetchone()[0] == 3

    replacement = _keys()
    with pytest.raises(ValueError, match="outside"):
        recovery.restore(bundle, bundle / "extra.sqlite3", replacement)
    destination = _private_dir(tmp_path / "recover") / "center.sqlite3"
    journal = destination.with_name("center.sqlite3-wal")
    journal.touch()
    with pytest.raises(FileExistsError, match="journal"):
        recovery.restore(bundle, destination, replacement)
    journal.unlink()

    publish = recovery._publish

    def contender(staged, target):
        target.write_bytes(b"existing owner data")
        publish(staged, target)

    with monkeypatch.context() as fault:
        fault.setattr(recovery, "_publish", contender)
        with pytest.raises(FileExistsError):
            recovery.restore(bundle, destination, replacement)
    assert destination.read_bytes() == b"existing owner data"
    destination.unlink()
    synchronize = recovery._sync

    def interrupt_after_rename(path):
        if path == destination.parent and destination.exists():
            raise OSError("fixture interrupted final sync")
        synchronize(path)

    with monkeypatch.context() as fault:
        fault.setattr(recovery, "_sync", interrupt_after_rename)
        with pytest.raises(OSError, match="final sync"):
            recovery.restore(bundle, destination, replacement)
    assert destination.stat().st_nlink == 1
    recovered = Database(destination)
    _center(recovered, _pki(tmp_path / "new-pki", replacement))
    with recovered.write() as db:
        assert db.execute("SELECT count(*) FROM clients WHERE active=1").fetchone()[0] == 0
    assert source.path.read_bytes() == memento


def test_prune_keeps_exact_cutoff_and_non_audit_state(center):
    from dss_server.audit.records import prune, record

    client, admin, tokens, _, database = center
    machine, _ = _register(client, tokens[0])
    _publication(client, admin)
    assert _heartbeat(client, machine).status_code == 200
    name = "keep-request"
    assert client.post(ROOT + "/requests", headers=machine, json={**OPERATION, "request_id": name}).status_code == 201
    now = int(time())
    cutoff = now - 2 * 86400
    with database.write() as db:
        for stamp, kind in ((cutoff - 1, "before"), (cutoff, "exact"), (cutoff + 1, "after")):
            record(db, stamp, kind, "system")
        assert prune(db, now, 2) == 1
        assert [row[0] for row in db.execute("SELECT action FROM audit_logs WHERE action IN ('before','exact','after') ORDER BY id")] == [
            "exact", "after",
        ]
        assert db.execute("SELECT state FROM operation_requests WHERE id=?", (name,)).fetchone()[0] == "PENDING"
        assert prune(db, now, 2) == 0
