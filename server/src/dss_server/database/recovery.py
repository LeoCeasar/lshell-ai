"""Protected SQLite backup bundles and recovery into a new authority."""

import base64
from contextlib import closing, contextmanager
import ctypes
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import stat
import sys
from tempfile import TemporaryDirectory
from time import time

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dss_server.audit.records import record
from dss_server.authentication.certificates import CertificateAuthority
from dss_server.database.storage import Database, SCHEMA_VERSION, require_directory
from dss_shared.policy_lease import POLICY_LEASE_DOMAIN


PKI_FILES = ("client-ca.pem", "client-ca.key", "policy-signing.key", "enrollment.key", "short-code.key")
SNAPSHOT = "center.sqlite3"
MANIFEST = "manifest.json"


def _path(value):
    path = Path(value)
    if not path.is_absolute() or ".." in path.parts or not path.name:
        raise ValueError("recovery paths must be absolute and normalized")
    return path


def _protected_file(path):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1
            or info.st_mode & 0o177):
        raise OSError("center recovery file is not protected")


def _digest(path):
    with path.open("rb") as stream:
        digest = hashlib.sha256()
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
        return digest.hexdigest()


def _read(path, limit):
    with path.open("rb") as stream:
        value = stream.read(limit + 1)
    if len(value) > limit:
        raise ValueError("center recovery metadata exceeds its size limit")
    return value


def _sync(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _new_file(path, data=b""):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def _check_sqlite(connection):
    connection.execute("PRAGMA trusted_schema=OFF")
    if connection.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
        raise ValueError("center backup SQLite integrity check failed")
    if connection.execute("PRAGMA foreign_key_check").fetchone() is not None:
        raise ValueError("center backup SQLite foreign keys are invalid")


def _copy_sqlite(source, path):
    _new_file(path)
    with closing(sqlite3.connect(path, timeout=3, isolation_level=None)) as target:
        source.backup(target)
        if target.execute("PRAGMA journal_mode=DELETE").fetchone() != ("delete",):
            raise ValueError("center backup could not be made self-contained")
        _check_sqlite(target)
    _sync(path)


def public_identity(certificate, signing_key):
    def digest(public):
        data = public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        return hashlib.sha256(data).hexdigest()

    return digest(certificate.public_key()), digest(signing_key.public_key())


def _material_identity(material, *, now=None):
    if set(material) != set(PKI_FILES) or any(not isinstance(value, bytes) or len(value) > 16384 for value in material.values()):
        raise ValueError("invalid center recovery key material")
    certificate = x509.load_pem_x509_certificate(material["client-ca.pem"])
    issuer = serialization.load_pem_private_key(material["client-ca.key"], password=None)
    signer = serialization.load_pem_private_key(material["policy-signing.key"], password=None)
    try:
        CertificateAuthority(certificate, issuer)
    except x509.ExtensionNotFound as error:
        raise ValueError("invalid center recovery certificate authority") from error
    enrollment, short_code = material["enrollment.key"], material["short-code.key"]
    if (not isinstance(signer, Ed25519PrivateKey) or signer.public_key() == issuer.public_key()
            or len(enrollment) != 32 or len(short_code) != 32 or enrollment == short_code):
        raise ValueError("invalid independent center recovery keys")
    if now is not None and not certificate.not_valid_before_utc.timestamp() <= now <= certificate.not_valid_after_utc.timestamp() - 60:
        raise ValueError("replacement machine CA is outside its usable lifetime")
    return certificate, signer


def verify_identity(db, certificate, signing_key, *, pin=False):
    identity = public_identity(certificate, signing_key)
    schema = db.execute("PRAGMA user_version").fetchone()[0]
    if not 1 <= schema <= SCHEMA_VERSION:
        raise ValueError("unsupported center backup database version")
    if schema >= 4:
        saved = db.execute("SELECT machine_key,policy_key FROM recovery_identity WHERE singleton=1").fetchone()
        if saved is not None:
            if tuple(saved) != identity:
                raise ValueError("center recovery identity does not match the configured authority")
            return

    # A database from before the authority pin can prove its configured keys via signed history.
    try:
        for row in db.execute("SELECT document,signature FROM policy_versions p WHERE version=(SELECT max(version) "
                              "FROM policy_versions WHERE machine_id=p.machine_id AND generation=p.generation)"):
            signing_key.public_key().verify(base64.b64decode(row[1], validate=True), POLICY_LEASE_DOMAIN + row[0])
        for row in db.execute("SELECT certificate FROM client_certificates"):
            leaf = x509.load_pem_x509_certificate(row[0].encode("ascii"))
            leaf.verify_directly_issued_by(certificate)
    except (InvalidSignature, ValueError, TypeError) as error:
        raise ValueError("configured authority does not match legacy center history") from error
    if pin:
        db.execute("INSERT INTO recovery_identity VALUES(1,?,?)", identity)


@contextmanager
def _source(path):
    database = _path(path)
    require_directory(database.parent, private=database.parent)
    _protected_file(database)
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True, timeout=3)) as connection:
        connection.execute("PRAGMA trusted_schema=OFF")
        yield connection


def check_state(path, material):
    certificate, signer = _material_identity(material)
    with _source(path) as database:
        database.execute("BEGIN")
        verify_identity(database, certificate, signer)
        return database.execute("PRAGMA user_version").fetchone()[0]


def backup(source, output, material):
    certificate, signer = _material_identity(material)
    output = _path(output)
    require_directory(output.parent, private=output.parent)
    output.mkdir(mode=0o700)
    try:
        started_at = int(time())
        with _source(source) as connection:
            _copy_sqlite(connection, output / SNAPSHOT)
        completed_at = int(time())
        if completed_at < started_at:
            raise ValueError("backup timestamps are inconsistent")
        with closing(sqlite3.connect((output / SNAPSHOT).as_uri() + "?mode=ro&immutable=1", uri=True)) as snapshot:
            verify_identity(snapshot, certificate, signer)
        for name, data in material.items():
            _new_file(output / name, data)
        checksums = {name: _digest(output / name) for name in (SNAPSHOT, *PKI_FILES)}
        manifest = {"format": 1, "started_at": started_at, "completed_at": completed_at, "sha256": checksums}
        _new_file(output / MANIFEST, json.dumps(manifest, sort_keys=True).encode("ascii"))
        _sync(output)
        _sync(output.parent)
    except (OSError, ValueError, sqlite3.Error):
        shutil.rmtree(output)
        raise
    return output


def _verify_bundle(folder):
    require_directory(folder, private=folder)
    manifest_file = folder / MANIFEST
    _protected_file(manifest_file)
    manifest = json.loads(_read(manifest_file, 8192))
    names = {SNAPSHOT, *PKI_FILES}
    if (not isinstance(manifest, dict) or set(manifest) != {"format", "started_at", "completed_at", "sha256"}
            or type(manifest["format"]) is not int
            or manifest["format"] != 1 or not isinstance(manifest["sha256"], dict) or set(manifest["sha256"]) != names
            or any(type(manifest[key]) is not int for key in ("started_at", "completed_at"))
            or not 1 <= manifest["started_at"] <= manifest["completed_at"]
            or {path.name for path in folder.iterdir()} != names | {MANIFEST}):
        raise ValueError("invalid center backup manifest")
    for name in names:
        path = folder / name
        _protected_file(path)
        if _digest(path) != manifest["sha256"][name]:
            raise ValueError("center backup checksum mismatch")
    old = _material_identity({name: _read(folder / name, 16384) for name in PKI_FILES})
    return old, manifest


def _invalidate(db, now, identity, manifest):
    for table in ("admin_sessions", "browser_sessions", "administrator_totp", "enrollments"):
        db.execute(f"DELETE FROM {table}")
    db.execute("UPDATE administrators SET enabled=0")
    retired = db.execute("UPDATE clients SET active=0,retired_at=?,retired_reason='restore' WHERE active=1", (now,)).rowcount
    db.execute("UPDATE clients SET retirement_digest=randomblob(32)")
    db.execute("UPDATE client_certificates SET status='revoked',rotated_to=NULL,rotation_csr=NULL,rotation_time=NULL")
    db.execute("UPDATE authorization_grants SET code_digest=NULL,expires=NULL")
    incomplete = "state IN ('PENDING','CODE_ISSUED','APPROVED','CONSUMED','EXECUTING')"
    # A task that was pending at the backup point could have run before the original center stopped.
    unknown = db.execute("""INSERT INTO execution_records(request_id,state,elapsed_ms,error_code,log_missing,recorded_at)
                            SELECT id,'UNKNOWN',NULL,NULL,1,? FROM operation_requests WHERE """ + incomplete + """
                            ON CONFLICT(request_id) DO UPDATE SET state='UNKNOWN',elapsed_ms=NULL,error_code=NULL,
                                log_missing=1,recorded_at=excluded.recorded_at""", (now,)).rowcount
    db.execute("UPDATE operation_requests SET state='UNKNOWN' WHERE " + incomplete)
    db.execute("INSERT OR REPLACE INTO recovery_identity VALUES(1,?,?)", identity)
    record(db, now, "center_restored", "system", details={"retired_machines": retired, "unknown_results": unknown,
           "backup_started_at": manifest["started_at"], "backup_completed_at": manifest["completed_at"],
           "backup_sha256": manifest["sha256"][SNAPSHOT]})


def _require_new(path):
    if any(os.path.lexists(str(path) + suffix) for suffix in ("", "-journal", "-wal", "-shm")):
        raise FileExistsError("center recovery requires a new database and clean journal paths")


def _publish(source, destination):
    libc = ctypes.CDLL(None, use_errno=True)
    if sys.platform.startswith("linux") and hasattr(libc, "renameat2"):
        at_fdcwd, rename_noreplace = -100, 1
        rename = libc.renameat2
        rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
        result = rename(at_fdcwd, os.fsencode(source), at_fdcwd, os.fsencode(destination), rename_noreplace)
    elif sys.platform == "darwin":
        rename_excl = 4
        rename = libc.renamex_np
        rename.argtypes = (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint)
        result = rename(os.fsencode(source), os.fsencode(destination), rename_excl)
    else:
        raise OSError("this platform has no supported atomic no-overwrite rename")
    if result != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), destination)


def restore(bundle, destination, material):
    bundle, destination = _path(bundle), _path(destination)
    if destination.is_relative_to(bundle):
        raise ValueError("recovery destination must be outside the backup bundle")
    require_directory(destination.parent, private=destination.parent)
    _require_new(destination)
    old, manifest = _verify_bundle(bundle)
    old_identity = public_identity(*old)
    identity = public_identity(*_material_identity(material, now=int(time())))
    if any(previous == next_key for previous, next_key in zip(old_identity, identity)):
        raise ValueError("center recovery requires replacement machine CA and policy signing keys")
    with TemporaryDirectory(prefix=".dss-restore-", dir=destination.parent) as area:
        staged = Path(area) / SNAPSHOT
        with closing(sqlite3.connect((bundle / SNAPSHOT).as_uri() + "?mode=ro&immutable=1", uri=True)) as snapshot:
            _copy_sqlite(snapshot, staged)
        database = Database(staged)
        with database.write() as db:
            verify_identity(db, *old)
            _invalidate(db, int(time()), identity, manifest)
        _sync(staged)
        _require_new(destination)
        _publish(staged, destination)
        _sync(destination.parent)
    return Database(destination)
