"""Private migration-managed storage and serialized center transactions."""

from contextlib import contextmanager
from importlib.resources import files
import os
from pathlib import Path
import sqlite3
import stat

from dss_server.errors import ServiceError


_MIGRATIONS = ("001_initial.sql", "002_browser.sql", "003_console_policy.sql", "004_recovery_identity.sql")
SCHEMA_VERSION = len(_MIGRATIONS)


def require_directory(directory, *, private):
    owner = os.geteuid()
    for entry in (directory, *directory.parents):
        info = entry.lstat()
        sticky_system = info.st_uid == 0 and info.st_mode & stat.S_ISVTX
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, owner)
                or (info.st_mode & 0o022 and not sticky_system)
                or (entry == private and (info.st_uid != owner or info.st_mode & 0o077))):
            raise OSError("center database directory is not protected")


class Database:
    def __init__(self, path):
        self.path = Path(path)
        if not self.path.is_absolute() or ".." in self.path.parts:
            raise ValueError("database path must be absolute and normalized")
        parent = self.path.parent
        self._check_directory(parent.parent)
        parent.mkdir(mode=0o700, exist_ok=True)
        self._check_directory(parent)
        try:
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            pass
        else:
            os.close(fd)
        self._migrate()

    def _check_directory(self, directory):
        require_directory(directory, private=self.path.parent)

    def _connect(self):
        self._check_directory(self.path.parent)
        info = self.path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1 or info.st_mode & 0o177:
            raise OSError("center database file is not protected")
        db = sqlite3.connect(self.path.as_uri() + "?mode=rw", timeout=3, uri=True, isolation_level=None)
        try:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("PRAGMA trusted_schema=OFF")
        except sqlite3.Error:
            db.close()
            raise
        return db

    def _migrate(self):
        migrations = files(__package__).joinpath("migrations")
        with self.write() as db:
            current = db.execute("PRAGMA user_version").fetchone()[0]
            if not 0 <= current <= SCHEMA_VERSION:
                raise ValueError("unsupported center database version")
            for version, name in enumerate(_MIGRATIONS[current:], current + 1):
                script = migrations.joinpath(name).read_text(encoding="utf-8")
                for statement in script.split(";"):
                    if statement.strip():
                        db.execute(statement)
                db.execute(f"PRAGMA user_version={version}")

    @contextmanager
    def write(self):
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            try:
                yield db
            except ServiceError as error:
                if error.commit:
                    db.commit()
                raise
            else:
                db.commit()
        finally:
            db.close()
