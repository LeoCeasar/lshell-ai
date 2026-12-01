"""Coordinate an offline Client version exchange and verify the selected release."""

import argparse
import json
import os
from pathlib import Path
import re
from secrets import token_hex
import shutil
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parent))
import preflight
from install import PRODUCT, STATE, _release_identity
from release_assets import check_asset_changes, verify_service_syntax
from release_preview import check_candidate, stage_wheelhouse
from release_switch import (
    MAINTENANCE_RECORD, ReleaseExchange, _private_contents, _tree_identity, build_canonical_candidate, program_fingerprint,
)
from ssh_cutover import _sync_directory, install_lock, replace_file, saved_cutover
from uninstall import RETIREMENT


WORKSPACES = Path("/opt/.dss-client-releases")
PENDING = "release-command.json"
LAST = "release-last.json"
_IDENTIFIER = re.compile(r"[a-f0-9]{64}")
_DIRECTIONS = {"upgrade": "published", "rollback": "staged"}
_TRANSACTION_DIRECTIONS = {**_DIRECTIONS, "abort": "staged"}
_ERRORS = (KeyError, OSError, ValueError, subprocess.TimeoutExpired, KeyboardInterrupt)


def _load(path, *, pending):
    if not os.path.lexists(path):
        return None
    data = json.loads(_private_contents(path, 1024))
    keys = {"version", "workspace", "token", "action", "phase"} if pending else {"version", "workspace"}
    if (not isinstance(data, dict) or data.keys() != keys or type(data["version"]) is not int
            or data["version"] != 1 or not isinstance(data["workspace"], str)
            or not _IDENTIFIER.fullmatch(data["workspace"])):
        raise ValueError("invalid Client release command record")
    if pending and (not isinstance(data["token"], str) or not _IDENTIFIER.fullmatch(data["token"])
                    or not isinstance(data["action"], str) or data["action"] not in _TRANSACTION_DIRECTIONS
                    or data["phase"] not in ("prepared", "selecting", "selected")):
        raise ValueError("invalid pending Client release command")
    _sync_directory(path.parent)
    return data


def _save(path, data):
    before = _private_contents(path, 1024) if os.path.lexists(path) else None

    def unchanged():
        actual = _private_contents(path, 1024) if os.path.lexists(path) else None
        if actual != before:
            raise ValueError("Client release command record changed unexpectedly")

    replace_file(path, json.dumps(data, sort_keys=True).encode("ascii"), mode=0o600, owner=0, unchanged=unchanged)


def _workspace():
    preflight._protected_directories(WORKSPACES.parent, 0)
    WORKSPACES.mkdir(mode=0o700, exist_ok=True)
    preflight._protected_directories(WORKSPACES, 0)
    info = WORKSPACES.lstat()
    if info.st_uid or info.st_gid or stat.S_IMODE(info.st_mode) != 0o700 or info.st_dev != PRODUCT.lstat().st_dev:
        raise ValueError("Client release workspace must be private and on the program filesystem")
    _sync_directory(WORKSPACES.parent)


def _installed():
    release, _ = _tree_identity(PRODUCT)
    installation = saved_cutover(STATE)
    if (installation is None or installation["config"] != str(preflight.SSH_CONFIG)
            or installation["context"]["release"] != release
            or _private_contents(STATE / "wheel-installed", 65) != (release + "\n").encode("ascii")):
        raise ValueError("installed Client release does not match its deployment receipts")
    return release


def _compatible(exchange, *, maintenance_id=None):
    check_asset_changes(PRODUCT, exchange.candidate, STATE)
    verify_service_syntax(PRODUCT, exchange.candidate)
    with TemporaryDirectory(prefix=".compat-", dir=STATE) as area:
        check_candidate(exchange.candidate, Path(area), maintenance_id=maintenance_id)


def _prepare(wheelhouse, source, target):
    identifier = token_hex(32)
    directory = WORKSPACES / identifier
    directory.mkdir(mode=0o700)
    exchange = ReleaseExchange(PRODUCT, directory)
    try:
        exchange.candidate.mkdir(mode=0o755)
        sealed = directory / "wheels"
        wheels = stage_wheelhouse(wheelhouse, sealed)
        if _release_identity(sealed) != target:
            raise ValueError("Client release changed before staging")
        preflight.resolve_wheelhouse(wheels)
        build_canonical_candidate(exchange.candidate, wheels)
        source_digest = program_fingerprint(PRODUCT)
        target_digest = program_fingerprint(exchange.candidate)
        _compatible(exchange)
        exchange.record_verified_candidate(source, target, checked_source=source_digest, checked_target=target_digest)
    except (Exception, KeyboardInterrupt):
        shutil.rmtree(directory)
        raise
    return identifier


def _maintain(action, data, descriptor, *, exchange=None):
    program = Path(__file__).resolve().with_name("release_maintenance.py")
    arguments = [str(PRODUCT / "bin/python"), "-I", "-B", str(program), action, data["token"],
                 "--install-lock-fd", str(descriptor)]
    if exchange is not None:
        arguments.extend(("--exchange-dir", str(exchange.directory), "--destination",
                          _TRANSACTION_DIRECTIONS[data["action"]]))
    result = subprocess.run(arguments, pass_fds=(descriptor,), capture_output=True, text=True, timeout=320,
                            env=preflight._ENV)
    if result.returncode != 0:
        raise ValueError((result.stderr or result.stdout).strip() or "Client release maintenance failed")


def _remove_pending():
    (STATE / PENDING).unlink()
    _sync_directory(STATE)


def _begin(action, wheelhouse, target):
    current = _installed()
    if action == "upgrade":
        if current == target:
            last = _load(STATE / LAST, pending=False)
            if last is not None:
                ReleaseExchange(PRODUCT, WORKSPACES / last["workspace"]).position()
            return None
        workspace = _prepare(wheelhouse, current, target)
    else:
        last = _load(STATE / LAST, pending=False)
        if last is None:
            raise ValueError("no verified previous Client release is available")
        workspace = last["workspace"]
        exchange = ReleaseExchange(PRODUCT, WORKSPACES / workspace)
        if exchange.position() == "staged":
            return None
        _compatible(exchange)
    intent = {"version": 1, "workspace": workspace, "token": token_hex(32), "action": action, "phase": "prepared"}
    _save(STATE / PENDING, intent)
    return intent


def _complete(data, exchange, descriptor):
    destination = _DIRECTIONS[data["action"]]
    current = exchange.position()
    if data["phase"] == "selected" and current != destination:
        raise ValueError("selected Client release is no longer present")
    if data["phase"] == "prepared" and current == destination:
        raise ValueError("Client release changed before the exchange was authorized")
    if current != destination:
        _maintain("quiesce", data, descriptor)
        data = {**data, "phase": "selecting"}
        _save(STATE / PENDING, data)
        try:
            _maintain("select-release", data, descriptor, exchange=exchange)
        except (OSError, ValueError, subprocess.TimeoutExpired):
            if exchange.position() != destination:
                _maintain("resume-source", data, descriptor)
                _remove_pending()
            raise
    if data["phase"] == "selecting":
        if destination == "published":
            exchange.publish()
        else:
            exchange.restore()
    if data["phase"] != "selected":
        data = {**data, "phase": "selected"}
        _save(STATE / PENDING, data)
    _maintain("resume-release", data, descriptor, exchange=exchange)
    _installed()
    _save(STATE / LAST, {"version": 1, "workspace": data["workspace"]})
    _remove_pending()


def _abort(data, exchange, descriptor):
    # A completed upgrade uses the normal rollback path, including the live compatibility check.
    maintenance_path = STATE / MAINTENANCE_RECORD
    finished = (not os.path.lexists(maintenance_path)
                or json.loads(_private_contents(maintenance_path, 2048))["restored"])
    if data["action"] == "upgrade" and exchange.position() == "published" and finished:
        _complete(data, exchange, descriptor)
        rollback = _begin("rollback", None, None)
        _complete(rollback, exchange, descriptor)
        return
    if data["action"] == "upgrade":
        if exchange.position() == "staged" and data["phase"] != "selected":
            if os.path.lexists(maintenance_path):
                _maintain("resume-source", data, descriptor)
            _remove_pending()
            return
        data = {**data, "action": "abort", "phase": "prepared"}
        _save(STATE / PENDING, data)
    if exchange.position() == "published":
        _maintain("quiesce-abort", data, descriptor, exchange=exchange)
        data = {**data, "phase": "selecting"}
        _save(STATE / PENDING, data)
        _maintain("select-abort", data, descriptor, exchange=exchange)
    if data["phase"] == "selecting":
        exchange.restore()
        data = {**data, "phase": "selected"}
        _save(STATE / PENDING, data)
    if data["phase"] != "selected" or exchange.position() != "staged":
        raise ValueError("the source Client was not restored by the pending rollback")
    _maintain("resume-abort", data, descriptor, exchange=exchange)
    _installed()
    _remove_pending()


def change_release(action, wheelhouse=None):
    with install_lock(STATE) as descriptor:
        if os.path.lexists(STATE / RETIREMENT):
            raise ValueError("Client retirement is in progress or complete")
        _workspace()
        target = None
        if wheelhouse is not None:
            preflight.inspect_wheels(wheelhouse)
            target = _release_identity(wheelhouse)
        data = _load(STATE / PENDING, pending=True)
        if data is None:
            data = _begin(action, wheelhouse, target)
            if data is None:
                return False
        exchange = ReleaseExchange(PRODUCT, WORKSPACES / data["workspace"])
        if data["action"] != action:
            if action == "rollback":
                _abort(data, exchange, descriptor)
                return True
            raise ValueError("a different Client release command is pending")
        if target is not None and exchange._record()[1][0] != target:
            raise ValueError("wheelhouse does not match the pending Client upgrade")
        _complete(data, exchange, descriptor)
        return True


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("action", choices=tuple(_DIRECTIONS))
    parser.add_argument("--wheelhouse", type=Path)
    args = parser.parse_args(argv)
    if (args.action == "upgrade") != (args.wheelhouse is not None):
        parser.error("upgrade requires --wheelhouse and rollback uses the retained release")
    try:
        preflight._require_platform()
        changed = change_release(args.action, args.wheelhouse.absolute() if args.wheelhouse else None)
    except _ERRORS as error:
        print(f"dss-client {args.action}: {error}", file=sys.stderr)
        return 1
    print("Client release verified." if changed else "Client already uses the requested release.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
