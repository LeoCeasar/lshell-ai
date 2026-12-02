"""Retire the installed Client while keeping its account disabled and evidence intact."""

import argparse
import errno
import grp
import hashlib
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from extra_units import extra_unit, extra_units


PRODUCT = Path("/opt/dss")
ARCHIVE = Path("/opt/dss-retired")
STATE = Path("/var/lib/dss-install")
RETIREMENT = "retirement"
SYSTEMD = Path("/etc/systemd/system")
TMPFILES = Path("/etc/tmpfiles.d/dss.conf")
RUNTIME = Path("/run/dss")
CGROUPS = Path("/sys/fs/cgroup")
_DIRECT = (
    "dss-platform-admission.service", "dss-client.target", "dss-broker.service",
    "dss-guard.service", "dss-guard.socket", "dss-http.service", "dss-http.socket",
    "dss-network.service", "dss-runtime.service",
)
_COMPANION_UNITS = ("dss-native-audit.service", "dss-native-audit.socket", "dss-broker.socket")
_ROTATION = tuple(f"dss-audit-rotate@{user}.{kind}" for user in ("root", "dss-guard") for kind in ("timer", "service"))
UNITS = _DIRECT + _ROTATION
_FILES = _DIRECT + ("dss-audit-rotate@.service", "dss-audit-rotate@.timer")
_REVERSE = ("RequiredBy", "BoundBy", "ConsistsOf", "PropagatesStopTo", "UpheldBy", "TriggeredBy")
_PROPERTIES = (
    "Id", "Names", "LoadState", "FragmentPath", "DropInPaths", "NeedDaemonReload",
    "ActiveState", "MainPID", "ControlPID", "ControlGroup", "WantedBy", "Job", "UnitFileState", *_REVERSE,
)
_ENABLEMENT_TARGETS = {
    "dss-platform-admission.service": "multi-user.target",
    "dss-client.target": "multi-user.target",
    "dss-audit-rotate@root.timer": "timers.target",
    "dss-audit-rotate@dss-guard.timer": "timers.target",
}
_SOCKETS = {
    "admin.sock": ("root", 0o600), "broker.sock": ("devops", 0o660), "guard-policy.sock": ("dss-runtime", 0o660),
    "guard.sock": ("devops", 0o660), "health.sock": ("root", 0o600),
    "native-audit.sock": ("devops", 0o660),
}
_ERRORS = (ValueError, OSError, KeyError, subprocess.TimeoutExpired, KeyboardInterrupt)


def _protected_directories(path):
    for directory in (path, *path.parents):
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError(f"unprotected Client retirement directory: {directory}")


def _identifier(path):
    _protected_directories(path.parent)
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_nlink != 1):
            raise ValueError(f"unprotected Client retirement record: {path}")
        release = stream.read(66)
    if not re.fullmatch(rb"[a-f0-9]{64}\n", release):
        raise ValueError(f"invalid Client release identifier: {path}")
    return release


def select_release():
    release = _identifier(STATE / "wheel-installed")
    retired = ARCHIVE / release.decode("ascii").strip()
    if os.path.lexists(PRODUCT):
        if os.path.lexists(retired):
            raise ValueError("Client release and retirement archive are both present")
        root = PRODUCT
    else:
        if _identifier(STATE / RETIREMENT) != release:
            raise ValueError("the Client retirement record belongs to another release")
        root = retired
        _protected_directories(ARCHIVE)
        if stat.S_IMODE(ARCHIVE.lstat().st_mode) != 0o700:
            raise ValueError("Client retirement archive is not private")
    if _identifier(root / ".dss-release") != release:
        raise ValueError("Client installation receipt differs from the release")
    return root, retired, release


def _fragment(name):
    if name in _ROTATION:
        return SYSTEMD / ("dss-audit-rotate@." + name.rsplit(".", 1)[1])
    return SYSTEMD / name


def verify_unit(name, fragment, fields, *, stopped, mask=None, allow_invalid=False):
    unloaded = fields.get("LoadState") == "not-found" and not fields.get("FragmentPath")
    expected = (fields.get("Id") == name and fields.get("Names", "").split() == [name]
                and fields.get("LoadState") == "loaded" and fields.get("FragmentPath") == str(fragment))
    identity = fields.get("Id") == name and fields.get("Names", "").split() == [name]
    masked = (mask is not None and stopped and identity and fields.get("LoadState") == "masked"
              and fields.get("FragmentPath") in ("", "/dev/null", str(mask)))
    invalid = (allow_invalid and stopped and identity and fields.get("LoadState") in ("bad-setting", "error")
               and fields.get("FragmentPath") == str(fragment))
    wanted_by = set(UNITS + _COMPANION_UNITS)
    if extra_unit(name):
        if (any(fields.get(key) for key in ("WantedBy", *_REVERSE))
                or (expected and fields.get("UnitFileState") != "static")):
            raise ValueError(f"optional Client unit has site activation or dependencies: {name}")
    if name in _ENABLEMENT_TARGETS:
        wanted_by.add(_ENABLEMENT_TARGETS[name])
    if (not (expected or masked or invalid or (stopped and unloaded)) or fields.get("DropInPaths")
            or any(set(fields.get(key, "").split()) - set(UNITS + _COMPANION_UNITS) for key in _REVERSE)
            or set(fields.get("WantedBy", "").split()) - wanted_by
            or (not stopped and fields.get("NeedDaemonReload") != "no")):
        raise ValueError(f"systemd unit or site dependencies differ from the installed Client: {name}")
    if not stopped:
        return
    if (fields.get("ActiveState") not in ("inactive", "failed")
            or fields.get("Job", "0") not in ("", "0")
            or any(fields.get(key, "0") != "0" for key in ("MainPID", "ControlPID"))):
        raise ValueError(f"systemd unit has not stopped: {name}")
    if fields.get("ControlGroup"):
        relative = Path(fields["ControlGroup"])
        if not relative.is_absolute() or ".." in relative.parts or relative == Path("/"):
            raise ValueError(f"unexpected systemd cgroup for {name}")
        events = CGROUPS / relative.relative_to("/") / "cgroup.events"
        try:
            populated = events.read_text().splitlines()
        except FileNotFoundError:
            return
        if "populated 0" not in populated or "populated 1" in populated:
            raise ValueError(f"systemd cgroup still contains processes: {name}")


def verify_optional_destination(path, *, mask=None, allow_public=False):
    from preflight import _run
    from ssh_cutover import _unit_fields

    name = path.name
    fields = _unit_fields(name, *_PROPERTIES)
    verify_unit(name, path, fields, stopped=fields.get("ActiveState") in ("inactive", "failed"), mask=mask)
    if not allow_public and (os.path.lexists(path) or fields.get("LoadState") not in ("not-found", "masked")):
        raise ValueError(f"cannot add an optional Client unit over a site unit: {path}")
    live_paths = _run("/usr/bin/systemctl", "show", "--property=UnitPath", "--value")
    stock_paths = _run("/usr/bin/systemd-analyze", "unit-paths")
    if live_paths.returncode or not live_paths.stdout.strip() or stock_paths.returncode:
        raise ValueError("could not verify the systemd unit search paths")
    stem = name.removesuffix(".service")
    prefixes = [stem[:index + 1] + ".service.d" for index, value in enumerate(stem) if value == "-"]
    for directory in map(Path, sorted(set(live_paths.stdout.split()) | set(stock_paths.stdout.splitlines()))):
        if not directory.is_absolute() or ".." in directory.parts:
            raise ValueError("unexpected path in systemd unit search")
        fragment = directory / name
        if ((fragment not in (path, mask) and os.path.lexists(fragment))
                or any(os.path.lexists(directory / item) for item in (name + ".d", "service.d", *prefixes))):
            raise ValueError(f"cannot add an optional Client unit over a site unit: {fragment}")
        for kind in ("wants", "requires", "upholds"):
            if any(directory.glob(f"*.{kind}/{name}")):
                raise ValueError(f"optional Client unit already has a site activation link: {fragment}")


def _verify_units(*, stopped, masks=None, allow_invalid=False):
    from ssh_cutover import _unit_fields

    optional = set(extra_units(PRODUCT)) | {name for name in (masks or {}) if extra_unit(name)}
    for name in (*UNITS, *companion_units(known=masks or {}), *sorted(optional)):
        verify_unit(name, _fragment(name), _unit_fields(name, *_PROPERTIES), stopped=stopped,
                    mask=None if masks is None else masks.get(name), allow_invalid=allow_invalid)


def verify_optional_ownership(path, state):
    from service_assets import verify_service_asset

    if os.path.lexists(path):
        record = verify_service_asset(path, state)
        if record is None or not record["created"] or record["kind"] != "file":
            raise ValueError(f"optional Client service asset has no product ownership record: {path}")


def _stop_candidates(*, removing, masks=None, allow_invalid=False):
    from ssh_cutover import _unit_fields

    units = []
    optional = set(extra_units(PRODUCT)) | {name for name in (masks or {}) if extra_unit(name)}
    for name in (*UNITS, *companion_units(known=masks or {}), *sorted(optional)):
        fragment = _fragment(name)
        state = _unit_fields(name, *_PROPERTIES)
        stopped = removing and state.get("ActiveState") in ("inactive", "failed")
        verify_unit(name, fragment, state, stopped=stopped, mask=None if masks is None else masks.get(name),
                    allow_invalid=allow_invalid)
        if not stopped:
            if extra_unit(name):
                verify_optional_ownership(fragment, STATE)
            if not fragment.is_file():
                raise ValueError(f"running systemd unit has no verified Client asset: {name}")
            units.append(name)
    return units


def companion_units(root=PRODUCT, *, known=()):
    directory = root / "share/dss/systemd"
    return tuple(name for name in _COMPANION_UNITS if name in known or (directory / name).is_file())


def _asset_pairs(root):
    assets = root / "share/dss"
    units = (*_FILES, *companion_units(root), *extra_units(root))
    return [(assets / "systemd" / name, SYSTEMD / name) for name in units] + [(assets / "tmpfiles/dss.conf", TMPFILES)]


def _verify_assets(root, *, removing):
    from dss_client.policy.snapshot import read_protected_file
    from service_assets import verify_service_asset

    for source, destination in _asset_pairs(root):
        record = verify_service_asset(destination, STATE)
        if extra_unit(destination.name) and (record is None or not record["created"]):
            raise ValueError(f"optional Client service asset has no product ownership record: {destination}")
        if not os.path.lexists(destination) and removing and record is not None and record["created"]:
            continue
        expected = read_protected_file(source, 65536)
        matches = (record["kind"] == "file" and record["digest"] == hashlib.sha256(expected).hexdigest()
                   if record is not None else read_protected_file(destination, 65536) == expected)
        if not matches or stat.S_IMODE(destination.lstat().st_mode) != 0o644:
            raise ValueError(f"Client service asset differs from its release: {destination}")


def _boot_links(*, remove):
    from service_assets import platform_boot_link, remove_service_asset, verify_service_asset

    managed = platform_boot_link(SYSTEMD)
    for name, target in _ENABLEMENT_TARGETS.items():
        path = SYSTEMD / (target + ".wants") / name
        if path == managed:
            record = verify_service_asset(path, STATE)
            if record is not None and record["created"] and record["kind"] == "link":
                if remove:
                    remove_service_asset(path, STATE)
                continue
        if not os.path.lexists(path):
            continue
        _protected_directories(path.parent)
        info = path.lstat()
        if not stat.S_ISLNK(info.st_mode) or info.st_uid != 0 or path.resolve() != _fragment(name):
            raise ValueError(f"unexpected Client systemd enablement entry: {path}")
        fragment = verify_service_asset(_fragment(name), STATE)
        if fragment is None or not fragment["created"]:
            raise ValueError(f"site-owned Client unit and enablement must be coordinated before retirement: {name}")


def _check_sockets(*, cleanup=False):
    from ssh_cutover import _sync_directory

    for name, (group, mode) in _SOCKETS.items():
        path = RUNTIME / name
        try:
            info = path.lstat()
        except FileNotFoundError:
            continue
        if (not cleanup or not stat.S_ISSOCK(info.st_mode) or info.st_uid != 0
                or info.st_gid != grp.getgrnam(group).gr_gid or stat.S_IMODE(info.st_mode) != mode
                or info.st_nlink != 1):
            raise ValueError(f"unexpected Client socket remains after service shutdown: {name}")
        _protected_directories(RUNTIME)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
            probe.settimeout(0.5)
            try:
                probe.connect(str(path))
            except OSError as error:
                if error.errno != errno.ECONNREFUSED:
                    raise
            else:
                raise ValueError(f"Client socket still has a running listener: {name}")
        if path.lstat() != info:
            raise ValueError(f"Client socket changed after service shutdown: {name}")
        path.unlink()
        _sync_directory(RUNTIME)


def _stop_units(units):
    import preflight
    from ssh_cutover import _unit_fields

    for name in units:
        if extra_unit(name):
            fragment = _fragment(name)
            if not os.path.lexists(fragment):
                raise ValueError(f"optional Client service asset disappeared before stop: {fragment}")
            verify_optional_ownership(fragment, STATE)
            verify_unit(name, fragment, _unit_fields(name, *_PROPERTIES), stopped=False)
    result = subprocess.run(["/usr/bin/systemctl", "stop", *units],
                            capture_output=True, text=True, timeout=75, env=preflight._ENV)
    if result.returncode:
        raise ValueError("could not stop the Client services: " + result.stderr.strip())


def _verified_account_and_hold(gate):
    import activate
    import lifecycle
    from dss_client.shell.sessions import controlled_processes
    from ssh_cutover import saved_cutover, verified_ssh_service

    account = lifecycle._prepared_account()
    if not lifecycle._account_is_disabled(account) or controlled_processes(account.pw_uid):
        raise ValueError("Client retirement requires the disabled account and all of its processes stopped")
    lifecycle._hold_platform(gate.directory)
    if not gate.is_paused():
        raise ValueError("Client retirement requires paused policy operations")
    record = saved_cutover(STATE)
    if record is None or record["config"] != str(activate.preflight.SSH_CONFIG):
        raise ValueError("Client retirement lacks the saved SSH hold")
    action, _, _ = verified_ssh_service()
    if action == "start":
        activate.prepare_ssh_runtime()
    activate._ssh_inputs(record, (record["hold"],))


def uninstall(root, retired, release):
    import activate
    import lifecycle
    import preflight
    from dss_client.platform.persistent_file import rename_without_replace
    from dss_client.policy.activation import PolicyActivation
    from service_assets import remove_service_asset
    from ssh_cutover import _sync_directory, install_lock, new_file, systemctl

    preflight._require_platform()
    gate = PolicyActivation().gate
    journal = STATE / RETIREMENT
    if root == PRODUCT and not os.path.lexists(journal):
        lifecycle.disable()
    with install_lock(STATE), gate.writer(timeout=35):
        if select_release() != (root, retired, release):
            raise ValueError("Client release changed before retirement")
        _verified_account_and_hold(gate)
        if root != PRODUCT:
            _verify_units(stopped=True)
            _check_sockets()
            _sync_directory(ARCHIVE)
            _sync_directory(PRODUCT.parent)
            return
        activate._record()
        _protected_directories(ARCHIVE.parent)
        ARCHIVE.mkdir(mode=0o700, exist_ok=True)
        _protected_directories(ARCHIVE)
        if stat.S_IMODE(ARCHIVE.lstat().st_mode) != 0o700 or ARCHIVE.stat().st_dev != PRODUCT.stat().st_dev:
            raise ValueError("Client retirement archive must be private and on the installation filesystem")
        _sync_directory(ARCHIVE.parent)

        removing = os.path.lexists(journal)
        if removing and _identifier(journal) != release:
            raise ValueError("pending retirement belongs to a different Client release")
        _verify_assets(root, removing=removing)
        _boot_links(remove=False)
        units = _stop_candidates(removing=removing)
        _boot_links(remove=True)
        if units:
            _stop_units(units)
        _verify_units(stopped=True)
        _check_sockets(cleanup=True)
        if not removing:
            new_file(journal, release, mode=0o600)
        for _, destination in _asset_pairs(root):
            remove_service_asset(destination, STATE)
        systemctl("daemon-reload")
        _verify_units(stopped=True)
        _check_sockets()
        rename_without_replace(PRODUCT, retired)
        _sync_directory(ARCHIVE)
        _sync_directory(PRODUCT.parent)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.parse_args(argv)
    try:
        if sys.platform != "linux" or os.getuid() or os.geteuid():
            raise ValueError("Client uninstall requires root on a supported Linux host")
        root, retired, release = select_release()
        interpreter = root / "bin/python"
        _protected_directories(interpreter.parent)
        if interpreter.resolve(strict=True) != Path("/usr/bin/python3").resolve(strict=True):
            raise ValueError("the Client interpreter differs from the supported system Python")
        if Path(sys.executable) != interpreter:
            script = str(Path(__file__).resolve())
            os.execve(interpreter, [str(interpreter), "-I", "-B", script],
                      {"PATH": "/usr/bin:/usr/sbin", "LC_ALL": "C"})
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        uninstall(root, retired, release)
    except _ERRORS as error:
        print(f"dss-client uninstall: {error}", file=sys.stderr)
        return 1
    print(f"DSS Client retired at {retired}. The devops account remains disabled.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
