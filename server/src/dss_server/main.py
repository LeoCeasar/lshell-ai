"""Run the center only behind its protected Unix-socket TLS ingress."""

import argparse
import base64
from contextlib import contextmanager
import errno
import fcntl
import getpass
import hmac
import os
from pathlib import Path
import socket
import secrets
import sqlite3
import stat
import sys
import warnings
from time import time

from cryptography import x509
from cryptography.hazmat.primitives import serialization
import uvicorn

from .api.app import Center, create_app
from .audit.records import prune
from .authentication.administrators import Administrators
from .authentication.browser import authenticator_code
from .authentication.certificates import CertificateAuthority
from .authorization.requests import Approvals
from .clients.registry import Registry
from .database.storage import Database, require_directory
from .database.recovery import PKI_FILES, backup, check_state, restore, verify_identity
from .policy.signed import Policies


def _read_material(path, *, private):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        modes = 0o077 if private else 0o022
        owners = (os.geteuid(),) if private else (0, os.geteuid())
        if not stat.S_ISREG(info.st_mode) or info.st_mode & modes or info.st_uid not in owners or info.st_nlink != 1:
            raise ValueError("unprotected center key or certificate")
        data = stream.read(16385)
        if len(data) > 16384:
            raise ValueError("center key or certificate exceeds size limit")
        return data


def _private_key(path):
    return serialization.load_pem_private_key(_read_material(path, private=True), password=None)


def _center(database, pki):
    pki = Path(pki)
    database._check_directory(pki)
    cert = x509.load_pem_x509_certificate(_read_material(pki / "client-ca.pem", private=False))
    authority = CertificateAuthority(cert, _private_key(pki / "client-ca.key"))
    policies = Policies(_private_key(pki / "policy-signing.key"))
    enrollment = _read_material(pki / "enrollment.key", private=True)
    code = _read_material(pki / "short-code.key", private=True)
    if len(enrollment) != 32 or len(code) != 32 or enrollment == code or policies.key.public_key() == authority.key.public_key():
        raise ValueError("invalid independent enrollment or short-code keys")
    with database.write() as db:
        verify_identity(db, cert, policies.key, pin=True)
    return Center(database, Registry(authority, secret=enrollment), policies, Approvals(policies, key=code), Administrators())


@contextmanager
def private_listener(path):
    uid = os.geteuid()
    path = Path(path)
    if not path.is_absolute() or ".." in path.parts or path.name != "center.sock":
        raise ValueError("invalid fixed center socket path")
    for current in (path.parent, *path.parent.parents):
        info = current.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, uid) or
                (info.st_mode & 0o022 and not (info.st_uid == 0 and info.st_mode & stat.S_ISVTX))):
            raise ValueError("unprotected center runtime path")
    info = path.parent.lstat()
    if info.st_uid != uid or info.st_mode & 0o077:
        raise ValueError("center runtime directory must be private to its owner")
    lock = os.open(path.parent / "center.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(lock)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_mode & 0o177 or info.st_nlink != 1:
            raise ValueError("unprotected center listener lock")
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if os.path.lexists(path):
            stale = path.lstat()
            if not stat.S_ISSOCK(stale.st_mode) or stale.st_uid != uid or stale.st_nlink != 1:
                raise ValueError("unknown entry at the center listener path")
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
                probe.settimeout(0.25)
                try:
                    probe.connect(str(path))
                except OSError as error:
                    if error.errno != errno.ECONNREFUSED:
                        raise
                else:
                    raise ValueError("center listener is already active")
            path.unlink()
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            listener.bind(str(path))
            try:
                path.chmod(0o600)
                listener.listen(32)
                yield listener
            finally:
                path.unlink(missing_ok=True)
    finally:
        os.close(lock)


def _parser():
    parser = argparse.ArgumentParser(prog="dss-server", allow_abbrev=False)
    parser.add_argument("--database", default="/var/lib/dss-center/center.sqlite3")
    parser.add_argument("--pki", default="/etc/dss-center/pki")
    command = parser.add_subparsers(dest="command", required=True)
    serve = command.add_parser("serve")
    serve.add_argument("--socket", default="/run/dss-center/center.sock")
    serve.add_argument("--web-origin", default=os.environ.get("DSS_WEB_ORIGIN"))
    command.add_parser("create-admin").add_argument("username")
    command.add_parser("session").add_argument("username")
    command.add_parser("setup-totp").add_argument("username")
    enroll = command.add_parser("enroll")
    enroll.add_argument("machine_id")
    enroll.add_argument("--lifetime", type=int, default=300)
    revoke = command.add_parser("revoke")
    revoke.add_argument("machine_id")
    revoke.add_argument("binding_generation", type=int)
    command.add_parser("backup").add_argument("directory")
    command.add_parser("restore").add_argument("directory")
    command.add_parser("check-state")
    command.add_parser("prune-audit").add_argument("--retention-days", type=int, required=True)
    return parser


def main(argv=None):
    args = _parser().parse_args(argv)
    try:
        if args.command in ("backup", "restore", "check-state"):
            pki = Path(args.pki)
            if not pki.is_absolute() or ".." in pki.parts:
                raise ValueError("center PKI path must be absolute and normalized")
            require_directory(pki, private=pki)
            material = {name: _read_material(pki / name, private=name != "client-ca.pem") for name in PKI_FILES}
            if args.command == "restore":
                restore(args.directory, args.database, material)
            elif args.command == "backup":
                backup(args.database, args.directory, material)
            else:
                print(check_state(args.database, material))
            return 0
        if args.command == "prune-audit":
            Path(args.database).lstat()
            with Database(args.database).write() as db:
                print(prune(db, int(time()), args.retention_days))
            return 0
        database = Database(args.database)
        if args.command in ("create-admin", "session", "setup-totp"):
            admin = Administrators()
            with open("/dev/tty", "w", encoding="utf-8") as tty:
                with warnings.catch_warnings():
                    warnings.simplefilter("error", getpass.GetPassWarning)
                    password = getpass.getpass("Administrator password: ", stream=tty)
                    if args.command == "setup-totp":
                        with database.write() as db:
                            admin.verify_password(db, args.username, password)
                        secret = secrets.token_bytes(20)
                        tty.write("Authenticator setup key (time based, 6 digits): " + base64.b32encode(secret).decode("ascii") + "\n")
                        tty.flush()
                        code = getpass.getpass("Enter a code from the new authenticator: ", stream=tty)
                        counter = int(time()) // 30
                        if not code.isascii() or not any(hmac.compare_digest(code, authenticator_code(secret, step))
                                                        for step in (counter, counter - 1)):
                            raise ValueError("authenticator confirmation failed")
                with database.write() as db:
                    if args.command == "create-admin":
                        admin.create(db, args.username, password)
                    elif args.command == "setup-totp":
                        admin.configure_totp(db, args.username, password, secret)
                    else:
                        token = admin.sign_in(db, args.username, password)
                if args.command == "session":
                    tty.write(token + "\n")
            return 0
        service = _center(database, args.pki)
        if args.command == "serve":
            with private_listener(args.socket) as listener:
                config = uvicorn.Config(create_app(service, web_origin=args.web_origin), uds=args.socket, access_log=False, proxy_headers=False,
                                        limit_concurrency=64, timeout_keep_alive=5, server_header=False)
                uvicorn.Server(config).run(sockets=[listener])
        elif args.command == "enroll":
            with open("/dev/tty", "w", encoding="utf-8") as tty:
                with database.write() as db:
                    token = service.registry.enroll(db, args.machine_id, args.lifetime, actor="local-console")
                tty.write(token + "\n")
        else:
            with database.write() as db:
                service.registry.revoke(db, args.machine_id, args.binding_generation, actor="local-console")
        return 0
    except (OSError, ValueError, EOFError, sqlite3.Error, getpass.GetPassWarning) as error:
        print(f"dss-server: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
