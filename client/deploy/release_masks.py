"""Keep the product's services stopped across reboot during an exchange."""

import os
from pathlib import Path
import stat

import preflight
from extra_units import extra_unit
from release_switch import _move_without_replace, _private_contents
from ssh_cutover import _sync_directory, _unit_fields, new_file, systemctl
from uninstall import SYSTEMD, UNITS, _verify_units, companion_units, verify_optional_destination, verify_optional_ownership


CONTROL = Path("/etc/systemd/system.control")
MASK_RECORD = "release-unit-masks"


def _anchors(token):
    return CONTROL / (".dss-release-" + token)


def _require_link(path):
    info = path.lstat()
    if not stat.S_ISLNK(info.st_mode) or info.st_uid or info.st_gid or path.readlink() != Path("/dev/null"):
        raise ValueError(f"unrecognized Client release mask: {path}")
    return info


def _require_owned(path, anchor):
    actual, expected = _require_link(path), _require_link(anchor)
    if (actual.st_dev, actual.st_ino, actual.st_nlink) != (expected.st_dev, expected.st_ino, 2):
        raise ValueError(f"Client release mask belongs to the site: {path}")


def _restore_moved(source, destination):
    _move_without_replace(source, destination)
    _sync_directory(destination.parent)
    _sync_directory(source.parent)


def authorized_masks(state, token):
    record = state / MASK_RECORD
    if not os.path.lexists(record):
        return {}
    if _private_contents(record, 65) != (token + "\n").encode("ascii"):
        raise ValueError("Client service masks belong to another release transaction")
    _sync_directory(state)
    preflight._protected_directories(_anchors(token), 0)
    if stat.S_IMODE(_anchors(token).lstat().st_mode) != 0o700:
        raise ValueError("Client release mask storage is not private")
    masks = {}
    entries = {entry.name for entry in _anchors(token).iterdir()}
    additional = sorted(name for name in entries if extra_unit(name))
    for name in (*UNITS, *companion_units(known=entries), *additional):
        path = CONTROL / name
        anchor = _anchors(token) / name
        if os.path.lexists(path):
            _require_owned(path, anchor)
        if os.path.lexists(anchor):
            _require_link(anchor)
            masks[name] = path
    return masks


def mask_units(state, token, *, optional=()):
    preflight._protected_directories(CONTROL.parent, 0)
    CONTROL.mkdir(mode=0o755, exist_ok=True)
    preflight._protected_directories(CONTROL, 0)
    _sync_directory(CONTROL.parent)
    anchors = _anchors(token)
    anchors.mkdir(mode=0o700, exist_ok=True)
    preflight._protected_directories(anchors, 0)
    _sync_directory(CONTROL)
    record = state / MASK_RECORD
    if any(not extra_unit(name) for name in optional):
        raise ValueError("invalid optional Client service mask")
    existing = authorized_masks(state, token)
    for name in optional:
        if name not in existing or not os.path.lexists(existing[name]):
            fragment = SYSTEMD / name
            verify_optional_ownership(fragment, state)
            verify_optional_destination(fragment, allow_public=True)
    names = (*UNITS, *companion_units(), *sorted(set(optional)))
    if not os.path.lexists(record):
        for name in names:
            if os.path.lexists(CONTROL / name):
                raise ValueError(f"Client service already has a site-managed override: {name}")
        new_file(record, (token + "\n").encode("ascii"), mode=0o600)
    names = tuple(dict.fromkeys((*names, *existing)))
    for name in names:
        anchor, path = anchors / name, CONTROL / name
        moved = anchors / (name + ".unmask")
        if os.path.lexists(moved):
            try:
                _require_owned(moved, anchor)
            except ValueError:
                _restore_moved(moved, path)
                raise
            _restore_moved(moved, path)
        if not os.path.lexists(anchor):
            anchor.symlink_to("/dev/null")
            _sync_directory(anchors)
        if not os.path.lexists(path):
            _require_link(anchor)
            os.link(anchor, path, follow_symlinks=False)
    _sync_directory(CONTROL)
    masks = authorized_masks(state, token)
    systemctl("daemon-reload")
    if any(_unit_fields(name, "LoadState").get("LoadState") != "masked" for name in names):
        raise ValueError("Client maintenance masks did not block all product units")
    _verify_units(stopped=True, masks=masks)


def unmask_units(state, token):
    masks = authorized_masks(state, token)
    record = state / MASK_RECORD
    if not os.path.lexists(record):
        return
    anchors = _anchors(token)
    for name, path in masks.items():
        moved = anchors / (name + ".unmask")
        if not os.path.lexists(moved) and os.path.lexists(path):
            _move_without_replace(path, moved)
        if not os.path.lexists(moved):
            continue
        try:
            _require_owned(moved, anchors / name)
        except ValueError:
            _restore_moved(moved, path)
            raise
        _sync_directory(CONTROL)
        _sync_directory(anchors)
        moved.unlink()
        _sync_directory(anchors)
    _sync_directory(CONTROL)
    systemctl("daemon-reload")
    _verify_units(stopped=True)
    record.unlink()
    _sync_directory(state)
