"""Stage and verify complete policy generations without activating them."""

from collections.abc import Mapping
from dataclasses import dataclass
import errno
import hashlib
import os
from pathlib import Path
import re
import shutil
import stat
import tempfile

from dss_shared.canonical import CanonicalError, MAX_EXACT_INTEGER, canonical_bytes, decode_canonical
from dss_shared.policy import PolicyError, require_fields

from .compiler import CompiledPolicy
from .diagnostics import DiagnosticPolicy
from .snapshot import ACTIVATED_DIAGNOSTICS


_ARTIFACTS = ("effective.json", "guard.json", "lshell.conf")
_OPTIONAL_ARTIFACTS = {ACTIVATED_DIAGNOSTICS.name}
_MANIFEST = "manifest.json"
_MAX_ARTIFACT_BYTES = 2 * 1024 * 1024


@dataclass(frozen=True)
class Candidate:
    generation: int
    path: Path
    manifest_digest: str


def _digest(payload):
    return hashlib.sha256(payload).hexdigest()


def _check_generation(artifacts, generation):
    modes = set()
    stamps = []
    for name in ("effective.json", "guard.json"):
        try:
            data = decode_canonical(artifacts[name])
        except CanonicalError as exc:
            raise PolicyError("invalid candidate policy document") from exc
        require_fields(data, {"mode", "generation", "rules"}, {"managed"})
        if type(data["generation"]) is not int or data["generation"] != generation:
            raise PolicyError("candidate policy generation mismatch")
        if not isinstance(data["rules"], Mapping):
            raise PolicyError("invalid candidate policy rules")
        if data["mode"] not in ("standalone", "managed"):
            raise PolicyError("invalid candidate policy mode")
        if (data["mode"] == "managed") != ("managed" in data):
            raise PolicyError("candidate mode and managed lease do not match")
        modes.add(data["mode"])
        stamps.append(data.get("managed"))
    if len(modes) != 1 or stamps[0] != stamps[1]:
        raise PolicyError("candidate policy mode or lease mismatch")
    if ACTIVATED_DIAGNOSTICS.name in artifacts:
        if modes != {"managed"}:
            raise PolicyError("independent diagnostics cannot be staged outside Managed mode")
        DiagnosticPolicy.from_bytes(artifacts[ACTIVATED_DIAGNOSTICS.name], generation)
    first_line, _, _ = artifacts["lshell.conf"].partition(b"\n")
    if first_line != f"# DSS generation {generation}".encode("ascii"):
        raise PolicyError("candidate lshell generation mismatch")


def _require_private_dir(path):
    try:
        info = path.lstat()
    except FileNotFoundError as exc:
        raise PolicyError("policy directory does not exist") from exc
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise PolicyError("unsafe policy directory")


def _require_trusted_ancestors(path):
    for parent in path.parents:
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, os.geteuid()):
            raise PolicyError("unsafe policy directory ancestor")
        # A system-owned sticky temp directory cannot replace a child owned by us.
        sticky_system_dir = info.st_uid == 0 and info.st_mode & stat.S_ISVTX
        if info.st_mode & 0o022 and not sticky_system_dir:
            raise PolicyError("writable policy directory ancestor")


def _sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class CandidateStore:
    """Caller supplies a protected local store. No method touches active entries."""

    def __init__(self, root: Path):
        raw = Path(root).absolute()
        _require_private_dir(raw)
        # Resolve system aliases such as /var or /tmp and retain the protected path.
        self.root = raw.resolve(strict=True)
        _require_trusted_ancestors(self.root)

    def _target(self, generation):
        if type(generation) is not int or not 1 <= generation <= MAX_EXACT_INTEGER:
            raise PolicyError("invalid policy generation")
        _require_trusted_ancestors(self.root)
        _require_private_dir(self.root)
        return self.root / f"generation-{generation}"

    @staticmethod
    def _write_file(path, content):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())

    @staticmethod
    def _read_file(path):
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError as exc:
            raise PolicyError("unsafe or missing staged policy file") from exc
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o022 or info.st_nlink != 1
            ):
                raise PolicyError("unsafe staged policy file")
            payload = stream.read(_MAX_ARTIFACT_BYTES + 1)
            if len(payload) > _MAX_ARTIFACT_BYTES:
                raise PolicyError("staged policy file exceeds size limit")
            return payload

    @staticmethod
    def _manifest(policy):
        artifacts = policy.artifacts()
        require_fields(artifacts, set(_ARTIFACTS), _OPTIONAL_ARTIFACTS)
        if any(
            not isinstance(item, bytes) or len(item) > _MAX_ARTIFACT_BYTES
            for item in artifacts.values()
        ):
            raise PolicyError("invalid policy artifacts")
        _check_generation(artifacts, policy.generation)
        data = {
            "generation": policy.generation,
            "files": {name: _digest(data) for name, data in artifacts.items()},
        }
        if policy.health_config_digest is not None:
            digest = policy.health_config_digest
            if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
                raise PolicyError("invalid candidate health configuration digest")
            data["health_config"] = digest
        manifest = canonical_bytes(data)
        return artifacts, manifest

    def stage(self, policy: CompiledPolicy) -> Candidate:
        target = self._target(policy.generation)
        if os.path.lexists(target):
            raise PolicyError("policy generation already exists")
        artifacts, manifest = self._manifest(policy)
        draft = Path(tempfile.mkdtemp(prefix=".staging-", dir=self.root))
        try:
            for name, data in {**artifacts, _MANIFEST: manifest}.items():
                self._write_file(draft / name, data)
            _sync_dir(draft)
            try:
                os.rename(draft, target)
            except OSError as exc:
                if exc.errno in (errno.EEXIST, errno.ENOTEMPTY):
                    raise PolicyError("policy generation already exists") from exc
                raise
        finally:
            if draft.exists():
                shutil.rmtree(draft)
        _sync_dir(self.root)
        return Candidate(policy.generation, target, _digest(manifest))

    @staticmethod
    def manifest_digest(policy: CompiledPolicy) -> str:
        _, manifest = CandidateStore._manifest(policy)
        return _digest(manifest)

    def reconcile_stage(self, policy: CompiledPolicy) -> Candidate:
        """Recover an identical candidate after an ambiguous post-rename failure."""
        _, manifest = self._manifest(policy)
        candidate = self.verify(policy.generation, expected_digest=_digest(manifest))
        _sync_dir(self.root)
        return candidate

    def verify(self, generation: int, *, expected_digest: str | None = None) -> Candidate:
        """For activation, pass the manifest digest recorded during review."""
        target = self._target(generation)
        _require_private_dir(target)
        encoded = self._read_file(target / _MANIFEST)
        manifest_digest = _digest(encoded)
        if expected_digest is not None and manifest_digest != expected_digest:
            raise PolicyError("staged policy does not match the approved manifest")
        try:
            manifest = decode_canonical(encoded)
        except CanonicalError as exc:
            raise PolicyError("invalid staged policy manifest") from exc
        require_fields(manifest, {"generation", "files"}, {"health_config"})
        require_fields(manifest["files"], set(_ARTIFACTS), _OPTIONAL_ARTIFACTS)
        if {entry.name for entry in target.iterdir()} != {*manifest["files"], _MANIFEST}:
            raise PolicyError("staged policy artifact set drift")
        if type(manifest["generation"]) is not int or manifest["generation"] != generation:
            raise PolicyError("staged policy generation drift")
        artifacts = {name: self._read_file(target / name) for name in manifest["files"]}
        for name, payload in artifacts.items():
            if _digest(payload) != manifest["files"][name]:
                raise PolicyError(f"staged policy file drift: {name}")
        _check_generation(artifacts, generation)
        return Candidate(generation, target, manifest_digest)
