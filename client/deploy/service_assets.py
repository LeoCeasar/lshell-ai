"""Track systemd and tmpfiles assets across interrupted publication and retirement."""

import hashlib
import json
import os
import stat

from preflight import _protected_directories, _protected_file
from ssh_cutover import _sync_directory, new_file


_RECORDS = "service-assets"
_STORAGE = ".dss-assets"
_LIMIT = 65536


def _identity(info):
    return [info.st_dev, info.st_ino, info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)]


def _fingerprint(path, kind, links):
    _protected_directories(path.parent, os.geteuid())
    if kind == "link":
        info = path.lstat()
        data = os.fsencode(path.readlink()) if stat.S_ISLNK(info.st_mode) else None
    else:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(descriptor, "rb") as stream:
            info = os.fstat(stream.fileno())
            data = stream.read(_LIMIT + 1) if stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o644 else None
    if (data is None or len(data) > _LIMIT or info.st_uid != os.geteuid() or info.st_nlink != links
            or _identity(path.lstat()) != _identity(info)):
        raise ValueError(f"deployment service asset is not protected: {path}")
    return {"digest": hashlib.sha256(data).hexdigest(), "identity": _identity(info)}


def _journal(path, state):
    key = hashlib.sha256(os.fsencode(path)).hexdigest()
    return state / _RECORDS / f"{key}.json"


def service_asset_record(path, state):
    journal = _journal(path, state)
    try:
        _protected_directories(journal.parent, os.geteuid())
        with _protected_file(journal, os.geteuid()) as stream:
            if stat.S_IMODE(os.fstat(stream.fileno()).st_mode) != 0o600:
                raise ValueError("deployment service asset ownership record is not private")
            record = json.loads(stream.read(4096))
    except FileNotFoundError:
        return None
    if (not isinstance(record, dict)
            or record.keys() != {"version", "path", "created", "kind", "digest", "identity"}
            or type(record["version"]) is not int or record["version"] != 1 or record["path"] != str(path)
            or type(record["created"]) is not bool or record["kind"] not in ("file", "link")
            or not isinstance(record["digest"], str) or len(record["digest"]) != 64
            or not isinstance(record["identity"], list) or len(record["identity"]) != 5
            or any(type(value) is not int for value in record["identity"])):
        raise ValueError(f"invalid deployment service asset ownership record: {path}")
    return record


def _check(path, record, *, links=1):
    try:
        current = _fingerprint(path, record["kind"], links)
        if all(current[key] == record[key] for key in current):
            return
    except (OSError, ValueError) as error:
        raise ValueError(f"deployment service asset has conflicting ownership or content: {path}") from error
    raise ValueError(f"deployment service asset has conflicting ownership or content: {path}")


def _private_directory(directory):
    _protected_directories(directory.parent, os.geteuid())
    directory.mkdir(mode=0o700, exist_ok=True)
    _protected_directories(directory, os.geteuid())
    info = directory.lstat()
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("deployment service asset storage is not private")
    _sync_directory(directory.parent)


def _remember(path, state, record):
    journal = _journal(path, state)
    _private_directory(journal.parent)
    new_file(journal, json.dumps(record, sort_keys=True).encode("ascii"), mode=0o600)


def _anchor(path):
    return path.parent / _STORAGE / (path.name + ".anchor")


def _retired(path):
    return _anchor(path).with_suffix(".removed")


def _publish(path, state, kind, stage, verify):
    anchor = _anchor(path)
    record = service_asset_record(path, state)
    if record is None:
        created = not os.path.lexists(path)
        if created:
            _private_directory(anchor.parent)
            if not os.path.lexists(anchor):
                stage(anchor)
                _sync_directory(anchor.parent)
        original = _fingerprint(anchor if created else path, kind, 1)
        record = {"version": 1, "path": str(path), "created": created, "kind": kind, **original}
        verify(record, anchor if created else path)
        _remember(path, state, record)
    if record["kind"] != kind:
        raise ValueError(f"deployment service asset has conflicting ownership or content: {path}")
    if record["created"]:
        verify(record, anchor)
        if not os.path.lexists(path):
            _check(anchor, record)
            os.link(anchor, path, follow_symlinks=False)
        _check(anchor, record, links=2)
        _check(path, record, links=2)
        _sync_directory(path.parent)
    else:
        verify(record, path)
        _check(path, record)


def _source_contents(source):
    _protected_directories(source.parent, os.geteuid())
    with _protected_file(source, os.geteuid()) as stream:
        content = stream.read(_LIMIT + 1)
    if len(content) > _LIMIT:
        raise ValueError(f"deployment service asset exceeds the size limit: {source}")
    return content


def check_service_asset_publication(source, path, state):
    """Check for a conflict before applying effects that depend on this file."""
    digest = hashlib.sha256(_source_contents(source)).hexdigest()
    record = service_asset_record(path, state)
    anchor = _anchor(path)
    present = os.path.lexists(path)
    if record is None:
        existing = path if present else anchor
        if os.path.lexists(existing) and _fingerprint(existing, "file", 1)["digest"] != digest:
            raise ValueError(f"existing Client asset differs from the pending release: {path}")
    elif record["kind"] != "file" or record["digest"] != digest:
        raise ValueError(f"existing Client asset differs from the pending release: {path}")
    elif record["created"]:
        retired = _retired(path)
        _check(anchor, record, links=2 if present or os.path.lexists(retired) else 1)
        if present:
            _check(path, record, links=2)
        elif os.path.lexists(retired):
            _check(retired, record, links=2)
    else:
        _check(path, record)


def publish_service_asset(source, path, state, *, owned_only=False):
    content = _source_contents(source)
    digest = hashlib.sha256(content).hexdigest()

    def verify(record, _location):
        if owned_only and not record["created"]:
            raise ValueError(f"cannot publish an optional Client service over a site unit: {path}")
        if record["digest"] != digest:
            raise ValueError(f"existing Client asset differs from the pending release: {path}")

    _publish(path, state, "file", lambda anchor: new_file(anchor, content, mode=0o644), verify)


def platform_boot_link(systemd):
    return systemd / "multi-user.target.wants" / "dss-platform-admission.service"


def publish_boot_link(path, target, state):
    _protected_directories(path.parent.parent, os.geteuid())
    path.parent.mkdir(mode=0o755, exist_ok=True)
    _protected_directories(path.parent, os.geteuid())
    _sync_directory(path.parent.parent)

    def verify(_record, location):
        if location.resolve() != target:
            raise ValueError(f"existing Client boot link has an unexpected target: {path}")

    _publish(path, state, "link", lambda anchor: anchor.symlink_to(target), verify)


def verify_service_asset(path, state):
    record = service_asset_record(path, state)
    if record is not None and record["created"] and os.path.lexists(_retired(path)):
        saved = _retired(path)
        _protected_directories(saved.parent, os.geteuid())
        try:
            _check(saved, record, links=2)
        except ValueError:
            from dss_client.platform.persistent_file import rename_without_replace

            # A site file replaced the named entry just before retirement. Restore it without clobbering.
            rename_without_replace(saved, path)
            _sync_directory(path.parent)
            _sync_directory(saved.parent)
            raise
        _check(_anchor(path), record, links=2)
        if os.path.lexists(path):
            raise ValueError(f"deployment service asset reappeared during retirement: {path}")
    if record is not None and os.path.lexists(path):
        if record["created"]:
            _check(_anchor(path), record, links=2)
            _check(path, record, links=2)
        else:
            _check(path, record)
    return record


def restore_service_asset(source, path, state):
    """Restore a retired inode or publish a new asset at an unoccupied path."""
    digest = hashlib.sha256(_source_contents(source)).hexdigest()
    saved = _retired(path)
    if not os.path.lexists(saved):
        publish_service_asset(source, path, state, owned_only=True)
        record = verify_service_asset(path, state)
        if record is None or not record["created"] or record["digest"] != digest:
            raise ValueError(f"cannot select a site-owned Client service asset: {path}")
        return
    record = verify_service_asset(path, state)
    if record is None or not record["created"] or record["kind"] != "file" or record["digest"] != digest:
        raise ValueError(f"retired Client service asset differs from the requested release: {path}")
    from dss_client.platform.persistent_file import rename_without_replace

    rename_without_replace(saved, path)
    _sync_directory(path.parent)
    _sync_directory(saved.parent)
    verify_service_asset(path, state)


def remove_service_asset(path, state):
    """Move a verified entry out of use, retaining its ownership anchor."""
    record = verify_service_asset(path, state)
    if record is None or not record["created"]:
        return False
    saved = _retired(path)
    _protected_directories(saved.parent, os.geteuid())
    if os.path.lexists(saved):
        _sync_directory(path.parent)
        _sync_directory(saved.parent)
        return False
    if not os.path.lexists(path):
        return False
    os.rename(path, saved)
    verify_service_asset(path, state)
    _sync_directory(path.parent)
    _sync_directory(saved.parent)
    return True
