"""Record ownership and exchange protected deployment files without hard links."""

from dataclasses import dataclass
import hashlib
import json
import os
import re
import stat

from dss_client.policy.activation import replace_protected_file
from dss_client.policy.publisher import _sync_dir
from dss_client.policy.snapshot import require_root_directories

from .persistent_file import create_if_missing, exchange_paths, rename_without_replace


_DIGEST = re.compile(r"[a-f0-9]{64}")


def _identity(info):
    return [info.st_dev, info.st_ino, info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)]


def _read(path, limit, *, mode=None):
    require_root_directories(path.parent)
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        identity = _identity(info)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1
                or info.st_mode & 0o022 or (mode is not None and identity[-1] != mode)):
            raise ValueError(f"rule file is not protected: {path}")
        data = stream.read(limit + 1)
        current = path.lstat()
        if len(data) > limit or current.st_nlink != 1 or _identity(current) != identity:
            raise ValueError(f"rule file changed during verification: {path}")
    return data, identity


def _private(directory):
    require_root_directories(directory.parent)
    directory.mkdir(mode=0o700, exist_ok=True)
    require_root_directories(directory)
    if stat.S_IMODE(directory.lstat().st_mode) != 0o700:
        raise ValueError(f"rule file storage is not private: {directory}")
    _sync_dir(directory.parent)


def _record(data, profile):
    if (not isinstance(data, dict) or set(data) != {"version", "path", "digest", "identity"}
            or type(data["version"]) is not int or data["version"] != 1 or data["path"] != str(profile)
            or not isinstance(data["digest"], str) or not _DIGEST.fullmatch(data["digest"])
            or not isinstance(data["identity"], list) or len(data["identity"]) != 5
            or any(type(value) is not int for value in data["identity"])):
        raise ValueError("invalid rule file ownership receipt")
    return data


def _read_json(path):
    data, _ = _read(path, 4096, mode=0o600)
    _sync_dir(path.parent)
    return json.loads(data)


def _encoded(record):
    return json.dumps(record, sort_keys=True).encode("ascii")


def _sync_paths(first, second):
    _sync_dir(first.parent)
    if first.parent != second.parent:
        _sync_dir(second.parent)


def _move(source, target):
    rename_without_replace(source, target)
    _sync_paths(source, target)


def _persist_fresh_mtime(path, record, floor):
    require_root_directories(path.parent)
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or _identity(info) != record["identity"]:
            raise ValueError(f"rule file ownership changed before timestamp update: {path}")
        if info.st_mtime_ns <= floor:
            # The boot parser can reuse a cache entry if the source is no newer than the cache.
            os.utime(descriptor, ns=(info.st_atime_ns, floor + 1_000_000_000))
            if os.fstat(descriptor).st_mtime_ns <= floor:
                raise ValueError(f"could not invalidate the boot cache for {path}")
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


@dataclass(frozen=True)
class OwnedRuleFile:
    receipt: str
    storage: str
    journal_prefix: str
    mode: int
    limit: int

    def _fingerprint(self, path):
        data, identity = _read(path, self.limit, mode=self.mode)
        return {"digest": hashlib.sha256(data).hexdigest(), "identity": identity}

    def _receipt(self, state, profile):
        path = state / self.receipt
        try:
            return _record(_read_json(path), profile)
        except FileNotFoundError as error:
            raise ValueError("rule file has no product ownership receipt") from error

    def _matches(self, path, record):
        return self._fingerprint(path) == {key: record[key] for key in ("digest", "identity")}

    def _verify(self, path, record):
        if not self._matches(path, record):
            raise ValueError(f"rule file ownership or contents differ: {path}")

    def verify_owned(self, profile, state, data):
        record = self._receipt(state, profile)
        if record["digest"] != hashlib.sha256(data).hexdigest():
            raise ValueError("rule file contents do not match their ownership receipt")
        self._verify(profile, record)
        return record

    def install(self, profile, state, data):
        """Publish a new rule file and retain proof of its exact inode."""
        journal = state / self.receipt
        if not os.path.lexists(journal) and os.path.lexists(profile):
            if _read(profile, self.limit)[0] != data:
                raise ValueError("the site's rule file differs from the installed release")
            return
        _private(state)
        storage = profile.parent / self.storage
        staged = storage / "installation"
        if not os.path.lexists(journal):
            _private(storage)
            create_if_missing(staged, data, mode=self.mode)
            fingerprint = self._fingerprint(staged)
            if fingerprint["digest"] != hashlib.sha256(data).hexdigest():
                raise ValueError("staged rule file changed before installation")
            create_if_missing(journal, _encoded({"version": 1, "path": str(profile), **fingerprint}), mode=0o600)
        record = self._receipt(state, profile)
        if not os.path.lexists(profile):
            _private(storage)
            self._verify(staged, record)
            if record["digest"] != hashlib.sha256(data).hexdigest():
                raise ValueError("staged rule file differs from the installed release")
            _move(staged, profile)
        self.verify_owned(profile, state, data)
        if os.path.lexists(storage):
            _private(storage)
            _sync_paths(profile, staged)

    def _recover_site(self, profile, shadow, claim, pair):
        """Return a displaced site file without overwriting a subsequent site edit."""
        owned = {tuple(record["identity"][:2]): record for record in pair}

        def owner(path):
            info = path.lstat()
            return owned.get((info.st_dev, info.st_ino))

        if not os.path.lexists(claim):
            current = owner(profile)
            if current is None or owner(shadow) is not None:
                return
            self._verify(profile, current)
            _move(profile, claim)
        captured = owner(claim)
        if captured is None:
            _move(claim, profile)
            raise ValueError(f"later site rule file restored at {profile}; earlier file retained at {shadow}")
        self._verify(claim, captured)
        if os.path.lexists(shadow):
            _move(shadow, profile)
        elif not os.path.lexists(profile):
            raise ValueError(f"displaced site rule file is missing: {profile}")
        _move(claim, shadow)
        raise ValueError(f"site rule file restored at {profile}; release exchange refused")

    def _observe(self, profile, shadow, claim, pair):
        if os.path.lexists(claim):
            self._recover_site(profile, shadow, claim, pair)
        previous, offered = pair
        for current, alternate in ((previous, offered), (offered, previous)):
            try:
                matches = self._matches(profile, current) and self._matches(shadow, alternate)
            except (OSError, ValueError):
                break
            if matches:
                return current
        self._recover_site(profile, shadow, claim, pair)
        raise ValueError("unrecognized rule file ownership during release exchange")

    def select(self, profile, state, transaction, previous, offered, *, forward, cache_mtime_ns=None):
        """Select the public rule file while access is fenced and services are stopped."""
        if not _DIGEST.fullmatch(transaction):
            raise ValueError("invalid rule file release transaction")
        journal = state / f"{self.journal_prefix}-{transaction}.json"
        if not forward and not os.path.lexists(journal):
            self.verify_owned(profile, state, previous)
            return
        _private(state)
        storage = profile.parent / self.storage
        _private(storage)
        shadow = storage / transaction
        claim = storage / f"{transaction}.site-recovery"
        if not os.path.lexists(journal):
            old = self.verify_owned(profile, state, previous)
            create_if_missing(shadow, offered, mode=self.mode)
            new = {**old, **self._fingerprint(shadow)}
            if new["digest"] != hashlib.sha256(offered).hexdigest():
                raise ValueError("staged rule file differs from the offered release")
            create_if_missing(journal, _encoded([old, new]), mode=0o600)

        records = _read_json(journal)
        if not isinstance(records, list) or len(records) != 2:
            raise ValueError("invalid rule file release journal")
        pair = tuple(_record(record, profile) for record in records)
        if ([record["digest"] for record in pair] != [hashlib.sha256(data).hexdigest() for data in (previous, offered)]
                or pair[0]["identity"][:2] == pair[1]["identity"][:2]):
            raise ValueError("rule file release journal does not match the releases")
        owner = self._receipt(state, profile)
        if owner not in pair:
            raise ValueError("rule file ownership changed before release exchange")
        target = pair[1 if forward else 0]
        if self._observe(profile, shadow, claim, pair) != target:
            if cache_mtime_ns is not None:
                _persist_fresh_mtime(shadow, target, max(cache_mtime_ns, profile.lstat().st_mtime_ns))
            exchange_paths(profile, shadow)
            if self._observe(profile, shadow, claim, pair) != target:
                raise ValueError("rule file exchange did not select the target")
        elif cache_mtime_ns is not None:
            _persist_fresh_mtime(profile, target, cache_mtime_ns)
        _sync_paths(profile, shadow)
        if owner != target:
            replace_protected_file(state / self.receipt, _encoded(target), mode=0o600)
        self.verify_owned(profile, state, offered if forward else previous)
