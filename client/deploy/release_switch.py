"""Prepare and exchange Client program trees under the installation and admission locks."""

import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import stat

import preflight
from install import PRODUCT, _command
from ssh_cutover import _sync_directory, install_lock, new_file


MAINTENANCE_RECORD = "release-maintenance.json"
RELEASE_HOLD = "platform-release-hold"
_RELEASE = re.compile(r"[a-f0-9]{64}")
_BUILD = """
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from release_preview import install_candidate
install_candidate(Path("/opt/dss"), tuple(map(Path, sys.argv[2:])))
"""


def build_canonical_candidate(candidate, wheels):
    """Build console scripts at their final path in an isolated mount namespace."""
    preflight._protected_directories(candidate, 0)
    if (candidate.is_relative_to(PRODUCT) or any(ch.isspace() or ch == ":" for ch in str(candidate))
            or any(candidate.iterdir())):
        raise ValueError("canonical release staging requires an empty, protected directory")
    deploy = Path(__file__).resolve().parent
    preflight._protected_directories(deploy, 0)
    _command(
        "/usr/bin/systemd-run", "--quiet", "--pipe", "--wait", "--collect",
        f"--property=BindPaths={candidate}:{PRODUCT}", f"--property=ReadWritePaths={PRODUCT}",
        "--property=ProtectSystem=strict", "--property=PrivateTmp=yes", "--property=PrivateNetwork=yes",
        "--property=NoNewPrivileges=yes", "--property=CapabilityBoundingSet=", "--property=RuntimeMaxSec=160s",
        "--property=InaccessiblePaths=-/run/dss -/var/lib/dss -/etc/dss -/var/log/dss",
        "/usr/bin/python3", "-I", "-B", "-c", _BUILD, deploy, *wheels, timeout=170,
    )


def _rename(first, second, flag):
    rename = ctypes.CDLL(None, use_errno=True).renameat2
    rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    rename.restype = ctypes.c_int
    at_fdcwd = -100
    if rename(at_fdcwd, os.fsencode(first), at_fdcwd, os.fsencode(second), flag):
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), second)


def _exchange(first, second):
    """Exchange two directory entries in one Linux filesystem operation."""
    _rename(first, second, 2)


def _move_without_replace(first, second):
    """Move an owned path without overwriting an occupied name."""
    _rename(first, second, 1)


def _sync_filesystem(path):
    """Make the complete pip-installed tree durable before publishing its journal."""
    syncfs = ctypes.CDLL(None, use_errno=True).syncfs
    syncfs.argtypes = (ctypes.c_int,)
    syncfs.restype = ctypes.c_int
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if syncfs(descriptor):
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error), path)
    finally:
        os.close(descriptor)


def _private_contents(path, limit):
    with preflight._protected_file(path, 0) as stream:
        info = os.fstat(stream.fileno())
        if info.st_uid or info.st_gid or stat.S_IMODE(info.st_mode) != 0o600:
            raise ValueError(f"unprotected Client release record: {path}")
        contents = stream.read(limit + 1)
    if len(contents) > limit:
        raise ValueError(f"oversized Client release record: {path}")
    return contents


def _tree_identity(path):
    preflight._protected_directories(path, 0)
    info = path.lstat()
    if info.st_uid or info.st_gid or stat.S_IMODE(info.st_mode) != 0o755:
        raise ValueError(f"invalid Client release tree: {path}")
    payload = _private_contents(path / ".dss-release", 65)
    if not re.fullmatch(rb"[a-f0-9]{64}\n", payload):
        raise ValueError(f"invalid Client release identifier: {path}")
    return payload[:-1].decode("ascii"), info.st_ino


def program_fingerprint(root):
    """Hash program bytes, permissions, symlink targets and extended attributes."""
    preflight._protected_directories(root, 0)
    device = root.lstat().st_dev
    digest = hashlib.sha256()

    def visit(path):
        info = path.lstat()
        relative = str(path.relative_to(root))
        if info.st_uid or info.st_gid or info.st_dev != device:
            raise ValueError(f"unprotected entry in Client release tree: {relative}")
        if stat.S_ISLNK(info.st_mode):
            payload = os.readlink(path)
        elif stat.S_ISREG(info.st_mode):
            with preflight._protected_file(path, 0) as stream:
                opened = os.fstat(stream.fileno())
                payload = hashlib.file_digest(stream, "sha256").hexdigest()
                finished = os.fstat(stream.fileno())
                fields = ("st_ino", "st_dev", "st_size", "st_mtime_ns", "st_ctime_ns", "st_mode")
                if any(getattr(info, field) != getattr(opened, field) or getattr(opened, field) != getattr(finished, field)
                       for field in fields):
                    raise ValueError(f"Client release file changed during verification: {relative}")
        elif stat.S_ISDIR(info.st_mode) and not info.st_mode & 0o022:
            payload = None
        else:
            raise ValueError(f"unsupported entry in Client release tree: {relative}")
        attributes = [
            [name, hashlib.sha256(os.getxattr(path, name, follow_symlinks=False)).hexdigest()]
            for name in sorted(os.listxattr(path, follow_symlinks=False))
        ]
        record = (relative, info.st_mode, payload, attributes)
        digest.update(json.dumps(record, ensure_ascii=True, separators=(",", ":")).encode("ascii") + b"\n")

    def propagate(error):
        raise error

    visit(root)
    for folder, directories, files in os.walk(root, onerror=propagate):
        directories.sort()
        for name in sorted(directories + files):
            path = Path(folder) / name
            if path != root / ".dss-release":  # The exact pin is verified with the tree's inode.
                visit(path)
    return digest.hexdigest()


class ReleaseExchange:
    """Program-tree exchange used after service stop, with a durable source and destination pair."""

    def __init__(self, product, directory):
        self.product = product
        self.directory = directory
        self.candidate = directory / "candidate"
        self.journal = directory / "release-exchange.json"

    def _locations(self):
        for path in (self.product, self.candidate, self.directory):
            preflight._protected_directories(path, 0)
        private = self.directory.lstat()
        if private.st_uid or private.st_gid or stat.S_IMODE(private.st_mode) != 0o700:
            raise ValueError("Client release transaction directory must be private")
        if (self.directory == self.product or self.directory.is_relative_to(self.product)
                or private.st_dev != self.product.lstat().st_dev or private.st_dev != self.candidate.lstat().st_dev):
            raise ValueError("Client release exchange requires separate trees on one filesystem")

    def record_verified_candidate(self, source, target, *, checked_source, checked_target):
        """Pin a completed compatibility check before either tree can be selected."""
        with install_lock(self.directory):
            self._record_verified(source, target, checked_source, checked_target)

    def _record_verified(self, source, target, checked_source, checked_target):
        self._locations()
        if not _RELEASE.fullmatch(source) or not _RELEASE.fullmatch(target) or source == target:
            raise ValueError("invalid Client release exchange identifiers")
        if not _RELEASE.fullmatch(checked_source) or not _RELEASE.fullmatch(checked_target):
            raise ValueError("invalid Client release compatibility fingerprints")
        if os.path.lexists(self.journal):
            previous, following = self._record()
            if (previous[0], previous[2], following[0], following[2]) != (source, checked_source, target, checked_target):
                raise ValueError("pending Client release exchange belongs to different releases")
            self.position()
            self._sync_parents()
            return
        installed = _tree_identity(self.product)
        if installed[0] != source or program_fingerprint(self.product) != checked_source:
            raise ValueError("installed Client release changed after compatibility verification")
        pin = self.candidate / ".dss-release"
        if not os.path.lexists(pin):
            new_file(pin, (target + "\n").encode("ascii"), mode=0o600)
        offered = _tree_identity(self.candidate)
        if (offered[0] != target or offered[1] == installed[1]
                or program_fingerprint(self.candidate) != checked_target):
            raise ValueError("candidate Client release changed after compatibility verification")
        _sync_filesystem(self.candidate)
        receipt = {"version": 1, "source": (*installed, checked_source), "target": (*offered, checked_target)}
        new_file(self.journal, json.dumps(receipt, sort_keys=True).encode("ascii"), mode=0o600)

    def _record(self):
        record = json.loads(_private_contents(self.journal, 1024))
        if (not isinstance(record, dict) or set(record) != {"version", "source", "target"}
                or type(record["version"]) is not int or record["version"] != 1):
            raise ValueError("invalid Client release exchange record")
        source, target = record["source"], record["target"]
        for entry in (source, target):
            if (not isinstance(entry, list) or len(entry) != 3 or not isinstance(entry[0], str)
                    or not _RELEASE.fullmatch(entry[0]) or type(entry[1]) is not int or entry[1] <= 0
                    or not isinstance(entry[2], str) or not _RELEASE.fullmatch(entry[2])):
                raise ValueError("invalid Client release exchange tree identity")
        if source[0] == target[0] or source[1] == target[1]:
            raise ValueError("Client release exchange tree identities must be distinct")
        return tuple(source), tuple(target)

    def position(self):
        """Recover the selected side from the directory entries after any interruption."""
        self._locations()
        expected = self._record()
        actual = tuple((*_tree_identity(path), program_fingerprint(path)) for path in (self.product, self.candidate))
        if actual == expected:
            return "staged"
        if actual == expected[::-1]:
            return "published"
        raise ValueError("Client release trees differ from the verified exchange record")

    def _sync_parents(self):
        _sync_directory(self.product.parent)
        _sync_directory(self.directory)

    def _select(self, destination):
        with install_lock(self.directory):
            changed = self.position() != destination
            self._sync_parents()
            if changed:
                _exchange(self.product, self.candidate)
                self._sync_parents()
                if self.position() != destination:
                    raise ValueError("could not verify Client release exchange")
            return changed

    def publish(self):
        return self._select("published")

    def restore(self):
        return self._select("staged")
