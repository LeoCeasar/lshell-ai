"""Read activated local policy without trusting a caller's file or mode."""

from collections.abc import Mapping
from dataclasses import asdict, dataclass
import hashlib
import os
from pathlib import Path
import re
import stat
import time as _time
from time import time
from types import MappingProxyType

from dss_shared.canonical import CanonicalError, MAX_EXACT_INTEGER, decode_canonical
from dss_shared.parameters import Parameters
from dss_shared.policy import Backend, Constraints, Decision, PolicyError, parsed_enum, require_fields, require_operation
from dss_shared.policy_lease import MAX_POLICY_LEASE_SECONDS

from .merge import EffectiveRule
from .registry import PRODUCT_HARD_DENY, Route


MAX_SNAPSHOT_BYTES = 2 * 1024 * 1024
ACTIVATED_POLICY = Path("/var/lib/dss/active/effective.json")
ACTIVATED_GUARD_POLICY = Path("/var/lib/dss/active/guard.json")
ACTIVATED_DIAGNOSTICS = Path("/var/lib/dss/active/diagnostics.json")
APPROVED_MANIFEST_PIN = Path("/var/lib/dss/approved-manifest.sha256")
_DENIED = (Decision.DENY, Decision.HARD_DENY)
_SHA256 = re.compile(rb"[0-9a-f]{64}")
_SERIAL = re.compile(r"[0-9a-f]{32}")
_BOOT_ID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")


def boot_clock():
    if not hasattr(_time, "CLOCK_BOOTTIME"):
        raise OSError("managed policy requires a suspend-aware Linux boot clock")
    boot_id = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
    now_ms = _time.clock_gettime_ns(_time.CLOCK_BOOTTIME) // 1_000_000
    return boot_id, now_ms


@dataclass(frozen=True)
class ManagedStamp:
    serial: str
    binding_generation: int
    policy_version: int
    policy_digest: str
    issued_at: int
    expires_at: int
    boot_id: str
    deadline_ms: int

    @classmethod
    def from_data(cls, data):
        require_fields(data, set(cls.__dataclass_fields__))
        result = cls(**data)
        integers = (result.binding_generation, result.policy_version, result.issued_at, result.expires_at, result.deadline_ms)
        if (any(type(value) is not int or not 1 <= value <= MAX_EXACT_INTEGER for value in integers)
                or not 1 <= result.expires_at - result.issued_at <= MAX_POLICY_LEASE_SECONDS
                or not isinstance(result.serial, str) or not _SERIAL.fullmatch(result.serial)
                or not isinstance(result.policy_digest, str) or not re.fullmatch("[0-9a-f]{64}", result.policy_digest)
                or not isinstance(result.boot_id, str) or not _BOOT_ID.fullmatch(result.boot_id)):
            raise PolicyError("invalid managed policy stamp")
        return result

    @classmethod
    def from_lease(cls, serial, lease, *, observed_at, previous=None):
        boot_id, now_ms = boot_clock()
        # Retain the fractional wall time so publication cannot round up a lease.
        now = max(time(), observed_at)
        if not lease.valid_at(now):
            raise PolicyError("managed policy lease is outside its validity period")
        deadline = now_ms + int((lease.expires_at - now) * 1000)
        if previous is not None and previous.matches(serial, lease) and previous.boot_id == boot_id:
            deadline = min(deadline, previous.deadline_ms)
        if deadline <= now_ms:
            raise PolicyError("managed policy boot deadline is exhausted")
        return cls.from_data({
            "serial": serial, "binding_generation": lease.binding_generation, "policy_version": lease.version,
            "policy_digest": lease.digest, "issued_at": lease.issued_at, "expires_at": lease.expires_at,
            "boot_id": boot_id, "deadline_ms": deadline,
        })

    def as_data(self):
        return asdict(self)

    def matches(self, serial, lease):
        return (self.serial, self.binding_generation, self.policy_version, self.policy_digest, self.issued_at, self.expires_at) == (
            serial, lease.binding_generation, lease.version, lease.digest, lease.issued_at, lease.expires_at,
        )

    def valid_now(self):
        try:
            boot_id, now_ms = boot_clock()
            return boot_id == self.boot_id and now_ms < self.deadline_ms and self.issued_at <= time() < self.expires_at
        except (OSError, ValueError):
            return False


def _parse_rule(name, raw):
    require_fields(raw, {"decision", "constraints", "route", "parameters", "reason", "requires_online"})
    decision = parsed_enum(Decision, raw["decision"], "effective decision")
    if name in PRODUCT_HARD_DENY and decision is not Decision.HARD_DENY:
        raise PolicyError("active snapshot cannot override a product prohibition")
    route = None if raw["route"] is None else Route.from_data(name, raw["route"])
    if (route is None) != (decision in _DENIED):
        raise PolicyError("inconsistent policy decision and route")
    if decision is Decision.APPROVAL and route.backend is not Backend.BROKER:
        raise PolicyError("approval requires the Broker")
    constraints = Constraints(raw["constraints"])
    parameters = Parameters.from_data(raw["parameters"])
    online = raw["requires_online"]
    reason = raw["reason"]
    if type(online) is not bool or not isinstance(reason, str) or not reason:
        raise PolicyError("malformed effective rule metadata")
    if route is not None and route.argv and parameters.fields:
        raise PolicyError("fixed routes cannot take caller parameters")
    if route is not None and route.backend is Backend.NATIVE and (
        decision is not Decision.ALLOW or online or constraints.values
    ):
        raise PolicyError("native route cannot carry a dynamic constraint")
    return EffectiveRule(decision, constraints, route, online, reason, parameters)


@dataclass(frozen=True)
class Snapshot:
    mode: str
    generation: int
    rules: Mapping
    managed: ManagedStamp | None = None

    @classmethod
    def from_bytes(cls, data: bytes):
        if len(data) > MAX_SNAPSHOT_BYTES:
            raise PolicyError("policy snapshot exceeds byte limit")
        try:
            value = decode_canonical(data)
        except CanonicalError as exc:
            raise PolicyError("invalid policy snapshot") from exc
        require_fields(value, {"mode", "generation", "rules"}, {"managed"})
        generation = value["generation"]
        mode = value["mode"]
        if type(generation) is not int or not 1 <= generation <= MAX_EXACT_INTEGER:
            raise PolicyError("invalid policy generation")
        if mode not in ("standalone", "managed") or not isinstance(value["rules"], Mapping):
            raise PolicyError("invalid policy snapshot mode or rules")
        if (mode == "managed") != ("managed" in value):
            raise PolicyError("managed mode requires a lease stamp")
        stamp = ManagedStamp.from_data(value["managed"]) if mode == "managed" else None
        rules = {
            require_operation(name): _parse_rule(name, raw)
            for name, raw in value["rules"].items()
        }
        if stamp is not None and any(rule.route and rule.route.backend is Backend.NATIVE for rule in rules.values()):
            raise PolicyError("managed policy cannot expose a native route")
        return cls(mode, generation, MappingProxyType(rules), stamp)


def require_root_directories(path: Path) -> None:
    """Check a complete path to an administrator-owned directory."""
    if not path.is_absolute() or ".." in path.parts:
        raise PolicyError("runtime path must be absolute and normalized")
    for directory in (path, *path.parents):
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise PolicyError("runtime directory is not protected")


def read_protected_file(path: Path, limit: int) -> bytes:
    require_root_directories(path.parent)
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or info.st_nlink != 1:
            raise PolicyError("policy snapshot is not protected")
        payload = stream.read(limit + 1)
        if len(payload) > limit:
            raise PolicyError("protected policy file exceeds limit")
        return payload


def load_snapshot(path: Path) -> Snapshot:
    """Load a protected snapshot for verification before active installation."""
    return Snapshot.from_bytes(read_protected_file(path, MAX_SNAPSHOT_BYTES))


def read_approved_manifest(directory: Path, pin: Path = APPROVED_MANIFEST_PIN):
    if pin.parent == directory:
        raise PolicyError("invalid active policy location")
    approved = read_protected_file(pin, 65).removesuffix(b"\n")
    if not _SHA256.fullmatch(approved):
        raise PolicyError("invalid approved manifest digest")
    raw_manifest = read_protected_file(directory / "manifest.json", 4096)
    if hashlib.sha256(raw_manifest).hexdigest().encode("ascii") != approved:
        raise PolicyError("active policy manifest was not approved")
    try:
        manifest = decode_canonical(raw_manifest)
    except CanonicalError as exc:
        raise PolicyError("invalid active policy manifest") from exc
    require_fields(manifest, {"generation", "files"}, {"health_config"})
    require_fields(manifest["files"], {"effective.json", "guard.json", "lshell.conf"}, {ACTIVATED_DIAGNOSTICS.name})
    return manifest


def load_activated_snapshot(path: Path, *, pin: Path = APPROVED_MANIFEST_PIN) -> Snapshot:
    """Verify the active snapshot against the separately approved manifest."""
    if path.name not in ("effective.json", "guard.json"):
        raise PolicyError("invalid active policy location")
    payload, manifest = read_approved_artifact(path, pin=pin)
    generation = manifest["generation"]
    active = Snapshot.from_bytes(payload)
    if type(generation) is not int or active.generation != generation:
        raise PolicyError("active policy generation mismatch")
    return active


def load_execution_snapshot(path: Path) -> Snapshot:
    """Check both members of the locally approved Managed execution bundle."""
    active = load_activated_snapshot(path)
    if active.managed is not None:
        other = "guard.json" if path.name == "effective.json" else "effective.json"
        _, manifest = read_approved_artifact(path.with_name(other))
        if manifest["generation"] != active.generation:
            raise PolicyError("managed execution policy generation mismatch")
    return active


def read_approved_artifact(path: Path, *, pin: Path = APPROVED_MANIFEST_PIN):
    manifest = read_approved_manifest(path.parent, pin)
    if path.name not in manifest["files"]:
        raise PolicyError("artifact absent from approved policy")
    payload = read_protected_file(path, MAX_SNAPSHOT_BYTES)
    if hashlib.sha256(payload).hexdigest() != manifest["files"][path.name]:
        raise PolicyError("active policy file drift")
    return payload, manifest
