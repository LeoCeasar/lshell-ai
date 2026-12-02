"""Prepare an offline Client installation while its SSH admission is held."""

import hashlib
import grp
import os
from pathlib import Path
import pwd
from secrets import token_hex
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import BadZipFile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import preflight
from extra_units import extra_unit, verify_extra_unit
from local_entries import inspect_local_entries, prepare_local_entries, verify_local_entries, verify_scheduler_access
from pam_cutover import inspect_pam, prepare_pam, verify_prepared_pam
from service_assets import check_service_asset_publication, publish_service_asset, service_asset_record
from ssh_cutover import (
    _sync_directory, hold_ssh, install_lock, new_file, reload_verified_ssh, saved_cutover, systemctl, verified_ssh_service,
)
from uninstall import RETIREMENT, verify_optional_destination
from user_manager import prepare_user_manager, verify_user_manager


STATE = Path("/var/lib/dss-install")
PRODUCT = Path("/opt/dss")
CONFIG = Path("/etc/dss")
LIB = Path("/var/lib/dss")
SHELL = PRODUCT / "bin/dss-shell"
NOLOGIN = "/usr/sbin/nologin"
LOGIN_BUS_POLICY = PRODUCT / "share/dss/dbus/dss-devops-login.conf"
_BOOTSTRAP = """
from dss_client.authorization.store import LocalStore, local_machine_id
from dss_client.policy.activation import PolicyActivation
LocalStore(machine_id=local_machine_id())
PolicyActivation().prepare_initial_policy()
"""
_VERIFY_SERVICE = """
from dss_client.platform.service_readiness import verify_closed_sockets, verify_socket_modes
from dss_client.policy.activation import PolicyActivation

verify_socket_modes()
if not PolicyActivation().gate.is_paused():
    raise SystemExit("Client admission must stay paused during preparation")
verify_closed_sockets()
"""


def _command(program, *args, timeout=20, env=None):
    result = subprocess.run([str(program), *map(str, args)], capture_output=True, text=True, timeout=timeout,
                            env=preflight._ENV if env is None else env)
    if result.returncode:
        output = (result.stderr or result.stdout).strip()
        raise ValueError(f"{Path(program).name} failed: {output}")
    return result.stdout


def _account():
    try:
        return pwd.getpwnam("devops")
    except KeyError:
        return None


def _ssh_sources():
    return preflight._ssh_inputs(preflight.SSH_CONFIG)[0]


def _include_hashes(files):
    return {str(path): hashlib.sha256(data).hexdigest() for path, data in files.items() if path != preflight.SSH_CONFIG}


def _release_identity(wheelhouse):
    with preflight._protected_file(wheelhouse / "SHA256SUMS", os.geteuid()) as stream:
        return preflight.file_sha256(stream)


def _source_build_python(directory):
    system_python = "/usr/bin/python3"
    if sys.version_info[:2] != (3, 10):
        return system_python
    # Jammy's pip cannot resolve the current setuptools metadata for local projects.
    build = directory / "build"
    _command(system_python, "-I", "-B", "-m", "venv", build, timeout=60)
    python = build / "bin/python"
    _command(python, "-I", "-B", "-m", "pip", "install", "--only-binary=:all:", "--no-input",
             "--disable-pip-version-check", "pip>=23", timeout=120, env={**os.environ, **preflight._ENV})
    return python


def _source_wheelhouse():
    """Retain the verified wheelhouse so an interrupted installation can resume."""
    checkout = Path(__file__).resolve().parents[2]
    wheelhouse = STATE / "source-wheelhouse"
    with install_lock(STATE):
        if os.path.lexists(STATE / RETIREMENT):
            raise ValueError("Client retirement is in progress or complete")
        if os.path.lexists(wheelhouse):
            return wheelhouse
        if saved_cutover(STATE) is not None:
            raise ValueError("use --wheelhouse with the original wheels to resume this Client installation")
        preflight._protected_directories(checkout, os.geteuid())
        with TemporaryDirectory(prefix=".source-", dir=STATE) as directory:
            staged = Path(directory) / "wheels"
            print("Building Client wheels from source.", flush=True)
            _command(_source_build_python(Path(directory)), "-I", "-B", "-m", "pip", "wheel", "--no-input",
                     "--disable-pip-version-check", "--wheel-dir", staged,
                     checkout, checkout / "shared", checkout / "client",
                     timeout=600, env={**os.environ, **preflight._ENV})
            checksums = []
            for wheel in sorted(staged.glob("*.whl")):
                with preflight._protected_file(wheel, os.geteuid()) as stream:
                    checksums.append(f"{preflight.file_sha256(stream)}  {wheel.name}\n")
                    os.fsync(stream.fileno())
            new_file(staged / "SHA256SUMS", "".join(checksums).encode("ascii"), mode=0o600)
            preflight.resolve_wheelhouse(preflight.inspect_wheels(staged))
            staged.rename(wheelhouse)
            _sync_directory(STATE)
    print(f"Client wheels saved in {wheelhouse}.", flush=True)
    return wheelhouse


def _directory(path):
    preflight._protected_directories(path.parent, os.geteuid())
    path.mkdir(mode=0o755, exist_ok=True)
    preflight._protected_directories(path, os.geteuid())


def _material(source):
    preflight._protected_directories(source.parent, os.geteuid())
    with preflight._protected_file(source, os.geteuid()) as stream:
        return stream.read()


def _asset(source, destination, *, mode=0o644):
    value = _material(source)
    if not os.path.lexists(destination):
        new_file(destination, value, mode=mode)
    elif _material(destination) != value or stat.S_IMODE(destination.lstat().st_mode) != mode:
        raise ValueError(f"existing Client asset differs from the pending release: {destination}")


def _install_release(wheelhouse, release):
    pin = PRODUCT / ".dss-release"
    value = (release + "\n").encode("ascii")
    if not os.path.lexists(PRODUCT):
        preflight._protected_directories(PRODUCT.parent, os.geteuid())
        with TemporaryDirectory(prefix=".dss-release-", dir=PRODUCT.parent) as area:
            candidate = Path(area) / "dss"
            _directory(candidate)
            new_file(candidate / pin.name, value, mode=0o600)
            if os.path.lexists(PRODUCT):
                raise ValueError("Client release path appeared during installation")
            candidate.rename(PRODUCT)
            _sync_directory(PRODUCT.parent)
    if _material(pin) != value:
        raise ValueError("installed Client release does not match the pending installation")
    finished = STATE / "wheel-installed"
    if os.path.lexists(finished):
        if _material(finished) != value:
            raise ValueError("invalid Client wheel installation receipt")
        return
    wheels = preflight.inspect_wheels(wheelhouse)
    if _release_identity(wheelhouse) != release:
        raise ValueError("Client wheel release changed after the preflight")
    _command("/usr/bin/python3", "-I", "-m", "venv", PRODUCT, timeout=60)
    _command(PRODUCT / "bin/python", "-I", "-B", "-m", "pip", "--isolated", "install", "--no-index",
             "--no-input", "--no-cache-dir", "--force-reinstall", "--disable-pip-version-check", *wheels, timeout=90,
             env={**preflight._ENV, "PIP_CONFIG_FILE": os.devnull})
    new_file(finished, value, mode=0o600)


def _quarantine(context, wheelhouse):
    _install_release(wheelhouse, context["release"])
    _command(PRODUCT / "bin/python", "-I", "-B", "-c", """
from dss_client.policy.gate import CONTROL_DIRECTORY
from dss_client.policy.platform_admission import require_unheld
require_unheld(CONTROL_DIRECTORY)
""")
    account = _account()
    if account is None:
        if context["uid"] is not None:
            raise ValueError("the original devops account disappeared during installation")
        return
    if context["uid"] is not None and (account.pw_uid, account.pw_gid) != (context["uid"], context["gid"]):
        raise ValueError("the original devops identity changed during installation")
    if account.pw_shell not in (context["shell"], NOLOGIN, str(SHELL)):
        raise ValueError("the devops shell changed outside the installation")
    preflight.inspect_account()
    prepare_user_manager(account, STATE, LOGIN_BUS_POLICY)
    if account.pw_shell != NOLOGIN:
        _command("/usr/sbin/usermod", "--shell", NOLOGIN, "devops")
    _command(PRODUCT / "bin/python", "-I", "-B", "-c",
             "from dss_client.shell.sessions import revoke_installation_sessions; revoke_installation_sessions()")


def _provision():
    if _account() is None:
        _command("/usr/sbin/useradd", "--create-home", "--user-group", "--shell", NOLOGIN, "devops")
        preflight.inspect_account()
        prepare_user_manager(_account(), STATE, LOGIN_BUS_POLICY)
    preflight.inspect_account()
    verify_user_manager(_account(), STATE, LOGIN_BUS_POLICY)
    try:
        grp.getgrnam("dss-runtime")
    except KeyError:
        _command("/usr/sbin/groupadd", "--system", "dss-runtime")
    for user in ("dss-guard", "dss-http"):
        try:
            pwd.getpwnam(user)
        except KeyError:
            _command("/usr/sbin/useradd", "--system", "--user-group", "--no-create-home", "--shell", NOLOGIN, user)
    _command(PRODUCT / "bin/python", "-I", "-B", "-c", "from dss_client.broker.runtime import _service_accounts; _service_accounts()")
    _directory(CONFIG)
    assets = PRODUCT / "share/dss"
    _asset(assets / "login/dss-shell", SHELL, mode=0o755)
    session_adapter = assets / "login/dss-session-bash"
    if session_adapter.is_file():
        _directory(PRODUCT / "libexec")
        _directory(PRODUCT / "libexec/dss-session")
        _asset(session_adapter, PRODUCT / "libexec/dss-session/bash", mode=0o755)
    native = assets / "login/dss-native-request"
    if native.is_file():
        _asset(native, PRODUCT / "bin/dss-native-request", mode=0o755)
        _directory(PRODUCT / "libexec")
        _directory(PRODUCT / "libexec/dss-native")
        _asset(native.with_name("dss-native-bash"), PRODUCT / "libexec/dss-native/bash", mode=0o755)
    for name in ("client.yaml", "security.yaml", "policy.yaml", "local-overrides.yaml"):
        _asset(assets / "templates" / name, CONFIG / name)
    for unit in sorted((assets / "systemd").iterdir()):
        destination = Path("/etc/systemd/system") / unit.name
        if extra_unit(unit.name):
            verify_extra_unit(unit.read_bytes())
            ownership = service_asset_record(destination, STATE)
            verify_optional_destination(destination, allow_public=bool(ownership and ownership["created"]))
            check_service_asset_publication(unit, destination, STATE)
            _command("/usr/bin/systemd-analyze", "verify", unit)
        publish_service_asset(unit, destination, STATE, owned_only=extra_unit(unit.name))
    owner = STATE / "nftables-owner"
    if not os.path.lexists(owner):
        new_file(owner, (token_hex(16) + "\n").encode("ascii"), mode=0o600)
    tmpfiles_source = assets / "tmpfiles/dss.conf"
    tmpfiles_config = Path("/etc/tmpfiles.d/dss.conf")
    tmpfiles_layout = assets / "tmpfiles-layout"
    if tmpfiles_layout.is_file() and tmpfiles_layout.read_bytes() == b"owned-shell-log-v1\n":
        check_service_asset_publication(tmpfiles_source, tmpfiles_config, STATE)
        shell_log = "/var/log/dss/shell/devops.log"
        _command("/usr/bin/systemd-tmpfiles", "--create", "--exclude-prefix=" + shell_log, tmpfiles_source)
        _command(PRODUCT / "bin/python", "-I", "-B", "-c", """
import sys
from dss_client.platform.tmpfiles import TEMPLATE, prepare_shell_log
from dss_client.policy.snapshot import read_protected_file
prepare_shell_log(read_protected_file(TEMPLATE, 65536), int(sys.argv[1]))
""", str(_account().pw_uid))
        publish_service_asset(tmpfiles_source, tmpfiles_config, STATE)
        _command("/usr/bin/systemd-tmpfiles", "--create", "--prefix=" + shell_log, tmpfiles_config)
    else:
        publish_service_asset(tmpfiles_source, tmpfiles_config, STATE)
        _command("/usr/bin/systemd-tmpfiles", "--create", tmpfiles_config)
    _command(PRODUCT / "bin/python", "-I", "-B", "-c", """
from dss_client.policy.activation import PolicyActivation
from dss_client.policy.platform_admission import prepare_requirement
activation = PolicyActivation()
activation.initialize()
with activation.gate.writer():
    activation.gate.pause()
    prepare_requirement(activation.gate.directory)
""")
    _command("/usr/sbin/usermod", "--shell", SHELL, "devops")
    _command(PRODUCT / "bin/python", "-I", "-B", "-c", _BOOTSTRAP, timeout=60)
    systemctl("daemon-reload")
    systemctl("start", "dss-client.target")
    _command(PRODUCT / "bin/python", "-I", "-B", "-c", _VERIFY_SERVICE, timeout=40)


def prepare(args):
    networks, controls = preflight.deployment_inputs(args)
    wheelhouse = args.wheelhouse.absolute()
    wheels = preflight.inspect_wheels(wheelhouse)
    preflight.resolve_wheelhouse(wheels)
    release = _release_identity(wheelhouse)
    config = preflight.SSH_CONFIG
    with install_lock(STATE):
        if os.path.lexists(STATE / RETIREMENT):
            raise ValueError("Client retirement is in progress or complete")
        pam = inspect_pam(STATE)
        local_entries = inspect_local_entries(STATE)
        _, service_ports, _ = verified_ssh_service()
        sources = _ssh_sources()
        expected = sources[config]
        inputs = _include_hashes(sources)
        saved = saved_cutover(STATE)
        current = _account()
        original = ({"uid": current.pw_uid, "gid": current.pw_gid, "shell": current.pw_shell}
                    if current is not None else {"uid": None, "gid": None, "shell": None})
        if saved is None:
            if any(os.path.lexists(path) for path in (PRODUCT, CONFIG, LIB)):
                raise ValueError("existing Client paths require a managed upgrade or resume")
        else:
            original = {key: saved["context"][key] for key in ("uid", "gid", "shell")}
        context = {"release": release, "networks": networks, "controls": controls,
                   "allow_password": args.allow_password, "local_address": str(args.ssh_local_address),
                   "port": args.ssh_port, **original}
        _account_plan, groups = preflight.inspect_account()
        checks = {"controls": controls, "allow_password": args.allow_password, "local_address": args.ssh_local_address,
                  "port": args.ssh_port, "groups": groups, "service_ports": service_ports}
        if saved is None:
            preflight.inspect_ssh(config, networks, **checks)

        def verify(hold):
            preflight.inspect_ssh(config, networks, candidate=hold, hold=True, **checks)
            if _include_hashes(_ssh_sources()) != inputs:
                raise ValueError("OpenSSH Include files changed during installation")

        def reload():
            if _include_hashes(_ssh_sources()) != inputs:
                raise ValueError("OpenSSH Include files changed before reload")
            reload_verified_ssh(service_ports)

        def quarantine():
            prepare_local_entries(local_entries, STATE)
            _quarantine(context, wheelhouse)

        hold_ssh(config, STATE, expected=expected, inputs=inputs, context=context, verify=verify,
                 quarantine=quarantine, reload_service=reload)
        prepare_pam(pam, STATE, branch_source=PRODUCT / "share/dss/pam/dss-sshd-environment")
        _provision()
        verify_prepared_pam(pam, STATE)
        verify_local_entries(local_entries, STATE)
        verify_scheduler_access(_account())
        verify_user_manager(_account(), STATE, LOGIN_BUS_POLICY)
        record = saved_cutover(STATE)
        live = _ssh_sources()
        if live[config] != record["hold"] or _include_hashes(live) != inputs:
            raise ValueError("OpenSSH installation hold changed during service preparation")


def main(argv=None):
    parser = preflight.deployment_parser()
    args = parser.parse_args(argv)
    if args.preview:
        if args.from_source:
            parser.error("--from-source requires --prepare")
        return preflight.preview(args)
    try:
        if args.from_source:
            preflight.deployment_inputs(args)
            args.wheelhouse = _source_wheelhouse()
        prepare(args)
    except (BadZipFile, KeyError, OSError, ValueError, subprocess.TimeoutExpired) as error:
        print(f"dss-client install: {error}", file=sys.stderr)
        return 1
    print("Client services prepared. SSH admission for devops remains held.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
