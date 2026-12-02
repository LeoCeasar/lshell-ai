"""Check offline Client release compatibility against protected copies of live state."""

import argparse
from contextlib import closing, nullcontext
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep

sys.path.insert(0, str(Path(__file__).resolve().parent))
import preflight
from install import CONFIG, LIB, PRODUCT, STATE, _asset, _command, _release_identity
from release_masks import authorized_masks
from release_switch import MAINTENANCE_RECORD, RELEASE_HOLD
from uninstall import _check_sockets, _verify_units


_CONTROL_ASSETS = ("apparmor", "auditd", "dbus", "login", "network", "pam", "sshd", "systemd", "tmpfiles")
_ERRORS = (KeyError, ValueError, OSError, sqlite3.Error, subprocess.TimeoutExpired, KeyboardInterrupt)
# SQLite's default Unix VFS coordinates WAL and rollback access through this lock-byte range.
_SQLITE_LOCK_OFFSET = 1 << 30
_SQLITE_LOCK_LENGTH = 512
_SQLITE_COPY_TIMEOUT = 20
_SANDBOX_EXEC = """
import ctypes
import errno
import os
import sys

PR_CAPBSET_READ, PR_CAPBSET_DROP = 23, 24
PR_GET_NO_NEW_PRIVS = 39
PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL = 47, 4
LINUX_CAPABILITY_VERSION_3 = 0x20080522

class CapabilityHeader(ctypes.Structure):
    _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int)]

class CapabilityData(ctypes.Structure):
    _fields_ = [(name, ctypes.c_uint32) for name in ("effective", "permitted", "inheritable")]

libc = ctypes.CDLL(None, use_errno=True)
prctl = libc.prctl
prctl.argtypes = (ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong)
if prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1:
    raise SystemExit("candidate sandbox requires no-new-privileges")
for capability in range(65):
    present = prctl(PR_CAPBSET_READ, capability, 0, 0, 0)
    if present == -1 and ctypes.get_errno() == errno.EINVAL and capability > 0:
        break
    if capability == 64 or present not in (0, 1):
        raise SystemExit("candidate sandbox could not enumerate the capability bounding set")
    if present and prctl(PR_CAPBSET_DROP, capability, 0, 0, 0) != 0:
        raise SystemExit("candidate sandbox could not drop a bounding capability")
if prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) != 0:
    raise SystemExit("candidate sandbox could not clear ambient capabilities")
header = CapabilityHeader(LINUX_CAPABILITY_VERSION_3, 0)
if libc.capset(ctypes.byref(header), (CapabilityData * 2)()) != 0:
    raise SystemExit("candidate sandbox could not clear process capabilities")
os.execv(sys.argv[1], sys.argv[1:])
"""


def _new_private(path):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    return os.fdopen(descriptor, "wb")


def _database_files(source):
    files = {}
    related = (source.with_name(source.name + suffix) for suffix in ("-wal", "-journal"))
    for path in (source, *related):
        try:
            info = path.lstat()
        except FileNotFoundError:
            if path == source:
                raise
        else:
            files[path] = (info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
    return files


def copy_sqlite(source, target):
    """Copy under the Unix VFS lock from a process with no source SQLite connections."""
    deadline = monotonic() + _SQLITE_COPY_TIMEOUT

    def check_time():
        if monotonic() > deadline:
            raise TimeoutError("authorization database backup did not finish")

    def save(stream, path):
        with _new_private(path) as output:
            while contents := stream.read(1 << 20):
                check_time()
                output.write(contents)

    with TemporaryDirectory(prefix=".sqlite-", dir=target.parent) as directory:
        private = Path(directory)
        # The write-capable descriptor is needed for the exclusive advisory lock only.
        fd = os.open(source, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as live:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1
                    or stat.S_IMODE(info.st_mode) != 0o600):
                raise ValueError("authorization database is not private")
            while True:
                check_time()
                try:
                    fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB, _SQLITE_LOCK_LENGTH, _SQLITE_LOCK_OFFSET)
                    break
                except OSError as error:
                    if error.errno not in (errno.EACCES, errno.EAGAIN):
                        raise
                    sleep(0.05)
            files = _database_files(source)
            if files[source][:2] != (info.st_dev, info.st_ino):
                raise ValueError("authorization database was replaced during compatibility capture")
            save(live, private / source.name)
            for path in files:
                if path != source:
                    with preflight._protected_file(path, os.geteuid()) as journal:
                        save(journal, private / path.name)
            if _database_files(source) != files:
                raise ValueError("authorization database or WAL changed during compatibility capture")
        with _new_private(target):
            pass
        with closing(sqlite3.connect(private / source.name, timeout=1)) as copied:
            with closing(sqlite3.connect(target, timeout=1)) as snapshot:
                copied.backup(snapshot, pages=128, progress=lambda *_: check_time(), sleep=0.05)


def database_fingerprint(path):
    """Hash logical content and schema without returning any authorization data."""
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=1)) as db:
        if db.execute("PRAGMA quick_check(1)").fetchone() != ("ok",):
            raise ValueError("authorization database integrity check failed")
        h = hashlib.sha256()
        for line in db.iterdump():
            h.update(line.encode("utf-8"))
            h.update(b"\n")
        return db.execute("PRAGMA user_version").fetchone()[0], h.hexdigest()


def verify_database_fingerprint(path, expected):
    if database_fingerprint(path) != expected:
        raise ValueError("candidate changed the authorization database schema or contents on the test copy")


def stage_wheelhouse(source, target, *, owner=0):
    """Use one private verified wheel set for all subsequent pip invocations."""
    wheels = preflight.inspect_wheels(source, owner=owner)
    preflight._protected_directories(target.parent, owner)
    target.mkdir(mode=0o700)
    manifest = source / "SHA256SUMS"
    with preflight._protected_file(manifest, owner) as stream:
        contents = stream.read(65537)
    if len(contents) > 65536:
        raise ValueError("release manifest is too large")
    with _new_private(target / manifest.name) as copy:
        copy.write(contents)
    for wheel in wheels:
        with preflight._protected_file(wheel, owner) as source_file, _new_private(target / wheel.name) as copy:
            shutil.copyfileobj(source_file, copy)
    return preflight.inspect_wheels(target, owner=owner)


def _copy_state(destination, maintenance_id=None, *, locked_activation=None):
    # This command runs in the installed release. Its policy writer pins one active generation.
    from dss_client.policy import platform_admission as admission
    from dss_client.policy.activation import PolicyActivation
    from dss_client.policy.config import MAX_CONFIG_BYTES
    from dss_client.policy.snapshot import MAX_SNAPSHOT_BYTES, read_approved_manifest, read_protected_file
    from dss_shared.protocol import CENTER_API_VERSIONS, PROTOCOL_VERSION

    if destination.parent != STATE or not destination.name.startswith(".compat-"):
        raise ValueError("invalid Client compatibility snapshot directory")
    preflight._protected_directories(destination, 0)
    if stat.S_IMODE(destination.lstat().st_mode) != 0o700:
        raise ValueError("Client compatibility snapshot directory must be private")
    if maintenance_id is not None and not re.fullmatch(r"[a-f0-9]{64}", maintenance_id):
        raise ValueError("invalid Client maintenance transaction identifier")

    activation = PolicyActivation() if locked_activation is None else locked_activation
    supports_hold = hasattr(admission, "RELEASE_HOLD")
    options = {"allow_release_maintenance": True} if supports_hold and maintenance_id is not None else {}
    with activation.gate.writer(timeout=35, **options) if locked_activation is None else nullcontext():
        hold = activation.gate.directory / RELEASE_HOLD
        active_maintenance = STATE / MAINTENANCE_RECORD
        if maintenance_id is not None or os.path.lexists(hold) or os.path.lexists(active_maintenance):
            expected = (maintenance_id + "\n").encode("ascii") if maintenance_id is not None else None
            if expected is None or not os.path.lexists(hold) or read_protected_file(hold, 65) != expected:
                raise ValueError("Client compatibility capture does not match the active maintenance transaction")
            _verify_units(stopped=True, masks=authorized_masks(STATE, maintenance_id))
            _check_sockets()
        current = activation.verify()
        manifest = read_approved_manifest(activation.active, activation.pin)
        state = destination / "state"
        config = destination / "config"
        state.mkdir(mode=0o700)
        (state / "active").mkdir(mode=0o700)
        (state / "authorization").mkdir(mode=0o700)
        config.mkdir(mode=0o700)

        def copy(source, target, limit):
            with _new_private(target) as stream:
                stream.write(read_protected_file(source, limit))

        for name in (*manifest["files"], "manifest.json"):
            copy(activation.active / name, state / "active" / name, MAX_SNAPSHOT_BYTES)
        copy(activation.pin, state / activation.pin.name, 65)
        copy(activation.shell_config, config / activation.shell_config.name, MAX_SNAPSHOT_BYTES + MAX_CONFIG_BYTES)
        session_config = activation.shell_config.with_name("lshell-session.conf")
        if os.path.lexists(session_config):
            copy(session_config, config / session_config.name, MAX_SNAPSHOT_BYTES + MAX_CONFIG_BYTES)
        if "health_config" in manifest:
            copy(activation.health_config, config / activation.health_config.name, MAX_CONFIG_BYTES)
        for name in ("client.yaml", "security.yaml", "policy.yaml", "local-overrides.yaml"):
            source = CONFIG / name
            if os.path.lexists(source) or name in ("client.yaml", "security.yaml"):
                copy(source, config / name, MAX_CONFIG_BYTES)
        authority = LIB / "authorization/local.sqlite3"
        preflight._protected_directories(authority.parent, 0)
        copy_sqlite(authority, state / "authorization" / authority.name)
        if maintenance_id is not None:
            _verify_units(stopped=True, masks=authorized_masks(STATE, maintenance_id))
            _check_sockets()
        return {"generation": current.generation, "mode": current.mode, "center_versions": list(CENTER_API_VERSIONS),
                "protocol": PROTOCOL_VERSION, "manifest": read_protected_file(activation.pin, 65).decode("ascii").strip()}


def _asset_digests(root):
    directory = root / "share/dss"
    contents = {}
    for name in _CONTROL_ASSETS:
        parent = directory / name
        if name == "pam" and not os.path.lexists(parent):
            from pam_cutover import _BRANCH

            # Older releases ship the stock branch inside the installer module.
            contents["pam/dss-sshd-environment"] = hashlib.sha256(_BRANCH).hexdigest()
            continue
        preflight._protected_directories(parent, 0)
        for entry in sorted(parent.iterdir()):
            with preflight._protected_file(entry, 0) as stream:
                contents[str(entry.relative_to(directory))] = preflight.file_sha256(stream)
    return contents


def compare_control_assets(current, candidate):
    previous, following = _asset_digests(current), _asset_digests(candidate)
    return sorted(key for key in previous.keys() | following.keys() if previous.get(key) != following.get(key))


def _versions(value):
    if (not isinstance(value, list) or not value
            or any(type(version) is not int or not 1 <= version <= 1000 for version in value)):
        raise ValueError("invalid release center protocol declaration")
    return set(value)


def verify_release_report(previous, next_release):
    fields = {"generation", "mode", "center_versions", "protocol", "manifest"}
    if (not isinstance(previous, dict) or not isinstance(next_release, dict)
            or previous.keys() != fields or next_release.keys() != fields):
        raise ValueError("invalid Client release compatibility result")
    if any(next_release[key] != previous[key] for key in ("generation", "mode", "manifest", "protocol")):
        raise ValueError("candidate does not preserve the active policy or local protocol")
    previous_versions = _versions(previous["center_versions"])
    candidate_versions = _versions(next_release["center_versions"])
    if not previous_versions & candidate_versions:
        raise ValueError("candidate has no compatible center protocol version")
    if previous["mode"] == "managed" and not previous_versions <= candidate_versions:
        raise ValueError("candidate drops installed center protocol support for the current binding")


def install_candidate(target, wheels):
    _command("/usr/bin/python3", "-I", "-m", "venv", target, timeout=60)
    _command(target / "bin/python", "-I", "-B", "-m", "pip", "--isolated", "install",
             "--no-index", "--no-input", "--no-cache-dir", "--disable-pip-version-check", *wheels, timeout=90,
             env={**preflight._ENV, "PIP_CONFIG_FILE": os.devnull})
    _asset(target / "share/dss/login/dss-shell", target / "bin/dss-shell", mode=0o755)
    session_adapter = target / "share/dss/login/dss-session-bash"
    if session_adapter.is_file():
        (target / "libexec/dss-session").mkdir(mode=0o755, parents=True, exist_ok=True)
        _asset(session_adapter, target / "libexec/dss-session/bash", mode=0o755)
    native = target / "share/dss/login/dss-native-request"
    if native.is_file():
        _asset(native, target / "bin/dss-native-request", mode=0o755)
        (target / "libexec/dss-native").mkdir(mode=0o755, parents=True, exist_ok=True)
        _asset(native.with_name("dss-native-bash"), target / "libexec/dss-native/bash", mode=0o755)


def _candidate_sandbox(candidate, area):
    root = area / "sandbox"
    root.mkdir(mode=0o700)
    (root / "etc").mkdir(mode=0o755)
    for name in ("bin", "sbin", "lib", "lib64"):
        host = Path("/") / name
        if host.is_symlink():
            (root / name).symlink_to(host.readlink())
    for name in ("ld.so.cache", "passwd", "group", "machine-id"):
        with preflight._protected_file(Path("/etc") / name, 0) as source, _new_private(root / "etc" / name) as copy:
            shutil.copyfileobj(source, copy)
    with _new_private(root / "etc/nsswitch.conf") as copy:
        copy.write(b"passwd: files\ngroup: files\n")
    diagnostics = area / "diagnostics"
    diagnostics.mkdir(mode=0o700)
    database = area / "state/authorization"
    readonly = ("/usr", str(candidate), f"{candidate}:/opt/dss", str(area / "config"), str(area / "state"))
    writable = (str(database), str(diagnostics))
    properties = (
        f"RootDirectory={root}", "MountAPIVFS=no", "WorkingDirectory=/", "NoNewPrivileges=yes",
        "PrivateNetwork=yes", "PrivateDevices=yes", "ProtectSystem=strict", "RestrictNamespaces=pid",
        "CapabilityBoundingSet=CAP_SYS_ADMIN CAP_SETPCAP",
        "SystemCallFilter=~@network-io @debug @reboot @raw-io io_uring_setup io_uring_enter io_uring_register",
        "SystemCallErrorNumber=EPERM", "RuntimeMaxSec=170s", "TimeoutStopSec=5s", "UMask=0077",
        "BindReadOnlyPaths=" + " ".join(readonly), "BindPaths=" + " ".join(writable),
        "ReadWritePaths=" + " ".join(writable),
    )
    options = [f"--property={argument}" for argument in properties]
    # Drop the bootstrap capabilities without giving candidate code access to procfs.
    return _command("/usr/bin/systemd-run", "--quiet", "--pipe", "--wait", "--collect", *options,
                    "/usr/bin/unshare", "--pid", "--fork", "--kill-child", "--",
                    "/usr/bin/python3", "-I", "-S", "-B", "-c", _SANDBOX_EXEC,
                    candidate / "bin/python", "-I", "-B", "-m", "dss_client.platform.release_state", area,
                    timeout=180, env=preflight._ENV)


def check_candidate(candidate, area, *, maintenance_id=None):
    installed = PRODUCT / "bin/python"
    options = ("--maintenance-id", maintenance_id) if maintenance_id is not None else ()
    previous = json.loads(_command(installed, "-I", "-B", Path(__file__).resolve(), "--capture", area, *options,
                                   timeout=95))
    return check_captured_candidate(candidate, area, previous)


def check_captured_candidate(candidate, area, previous):
    database = area / "state/authorization/local.sqlite3"
    fingerprint = database_fingerprint(database)
    offered = json.loads(_candidate_sandbox(candidate, area))
    verify_database_fingerprint(database, fingerprint)
    verify_release_report(previous, offered)
    return offered


def preview(wheelhouse):
    preflight._protected_directories(STATE, 0)
    with TemporaryDirectory(prefix=".compat-", dir=STATE) as working:
        area = Path(working)
        sealed = area / "wheels"
        wheels = stage_wheelhouse(wheelhouse, sealed)
        release = _release_identity(sealed)
        preflight.resolve_wheelhouse(wheels)
        candidate = area / "candidate"
        install_candidate(candidate, wheels)
        proof = check_candidate(candidate, area)
        changes = compare_control_assets(PRODUCT, candidate)
    return {"release": release, "control_assets_changed": changes, **proof}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--wheelhouse", type=Path)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--preview", action="store_true")
    action.add_argument("--capture", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--maintenance-id", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.preview and args.wheelhouse is None:
        parser.error("--preview requires --wheelhouse")
    if args.maintenance_id is not None and args.capture is None:
        parser.error("a maintenance transaction can only be used with state capture")
    try:
        preflight._require_platform()
        result = (_copy_state(args.capture, args.maintenance_id) if args.capture is not None
                  else preview(args.wheelhouse.absolute()))
    except _ERRORS as error:
        print(f"dss-client release compatibility: {error}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
