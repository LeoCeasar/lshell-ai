"""Install and verify the isolated DSS login AppArmor profile."""

import argparse
from contextlib import nullcontext
import hashlib
import os
from pathlib import Path
from platform import freedesktop_os_release
import re
import stat
import subprocess
import sys

from dss_shared.policy import PolicyError

from dss_client.policy.gate import PublicationGate
from dss_client.policy.snapshot import read_protected_file, require_root_directories
from dss_client.shell.sessions import controlled_account, require_dedicated_uid, require_executable

from . import apparmor_asset
from .session_apparmor import PROFILE_NAME


PARSER = Path("/usr/sbin/apparmor_parser")
TEMPLATE = Path("/opt/dss/share/dss/apparmor/dss-login")
POLICY_FILE = Path("/etc/apparmor.d/opt.dss.bin.dss-shell")
INSTALL_STATE = Path("/var/lib/dss-install")
LIVE_PROFILES = Path("/sys/kernel/security/apparmor/policy/profiles")
_ENV = {"PATH": "/usr/bin:/usr/sbin", "LC_ALL": "C"}
_DISCONNECTED_PREFIX = Path("/dss-apparmor-disconnected")
_POLICY_LIMIT = 1 << 20
_PROFILE_PREAMBLE = (
    rb"(?:[ \t]*\n)*abi[ \t]+<abi/%s>[ \t]*,[ \t]*\n"
    rb"(?:(?:[ \t]*|@\{[A-Z][A-Z0-9_]*\}[ \t]*=[ \t]*[A-Za-z0-9_./*\[\] \t-]+)\n)*"
)
_PROFILE_HEADER = re.compile(
    rb"profile[ \t]+dss-login[ \t]+/opt/dss/bin/dss-shell[ \t]+"
    rb"(?:flags[ \t]*=[ \t]*\(([^()\n]*)\)[ \t]*)?\{[ \t]*\n",
)
_PROFILE_FLAGS = (b"attach_disconnected", b"attach_disconnected.path=" + os.fsencode(_DISCONNECTED_PREFIX))


def _jammy():
    try:
        release = freedesktop_os_release()
    except OSError:
        return False
    return (release.get("ID"), release.get("VERSION_ID")) == ("ubuntu", "22.04")


def profile_source(path):
    source = read_protected_file(path, 16384)
    if not _jammy():
        return source
    prefix = os.fsencode(_DISCONNECTED_PREFIX)
    # The listening sockets are created by systemd in the host mount namespace.
    # Jammy can therefore reject all disconnected socket paths.
    source = source.replace(b" flags=(" + b", ".join(_PROFILE_FLAGS) + b")", b"")
    lines = [line for line in source.splitlines(keepends=True) if not line.lstrip().startswith(prefix + b"/")]
    return b"".join(lines).replace(b"abi <abi/4.0>,", b"abi <abi/3.0>,", 1).replace(b"python3.12", b"python3.10")


def _read_kernel_text(path):
    with path.open("r", encoding="ascii") as stream:
        return stream.read(256).removesuffix("\n")


def live_profile(name=PROFILE_NAME):
    candidates = [path for path in LIVE_PROFILES.glob(f"{name}.*")
                  if _read_kernel_text(path / "name") == name]
    if not candidates:
        return None
    if len(candidates) != 1:
        raise PolicyError("ambiguous DSS AppArmor profile")
    directory = candidates[0]
    mode = _read_kernel_text(directory / "mode")
    try:
        digest = _read_kernel_text(directory / "raw_sha256")
    except FileNotFoundError:
        if not _jammy():
            raise
        with (directory / "raw_data").open("rb") as stream:
            payload = stream.read(_POLICY_LIMIT + 1)
        if not payload or len(payload) > _POLICY_LIMIT:
            raise PolicyError("invalid kernel AppArmor policy bytes")
        digest = hashlib.sha256(payload).hexdigest()
    if re.fullmatch(r"[0-9a-f]{64}", digest) is None:
        raise PolicyError("invalid kernel AppArmor policy digest")
    return mode, digest


def _invoke(*args, content=None):
    reply = subprocess.run([PARSER, *args], input=content, capture_output=True, env=_ENV, timeout=15)
    if reply.returncode:
        raise PolicyError("apparmor_parser failed: " + reply.stderr.decode("utf-8", errors="replace").strip())
    return reply.stdout


def _parse(*args, content):
    return _invoke("--config-file", "/dev/null", "-K", *args, content=content)


def _boot_cache_mtime():
    # Use the boot parser's configuration rather than the isolated compiler's defaults.
    locations = _invoke("--print-cache-dir").splitlines()
    if not locations:
        raise PolicyError("the AppArmor boot cache location could not be determined")
    newest = 0
    for entry in locations:
        directory = Path(os.fsdecode(entry))
        if not directory.is_absolute() or ".." in directory.parts:
            raise PolicyError("the AppArmor boot cache location must be an absolute, normalized path")
        for ancestor in (directory, *directory.parents):
            try:
                require_root_directories(ancestor)
                break
            except FileNotFoundError:
                continue
        try:
            info = (directory / POLICY_FILE.name).lstat()
        except FileNotFoundError:
            continue
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise PolicyError("the DSS AppArmor boot cache file is not protected")
        newest = max(newest, info.st_mtime_ns)
    return newest


def _verify_file(template):
    if read_protected_file(POLICY_FILE, 16384) != template:
        raise PolicyError("the persistent DSS AppArmor profile differs from the installed release")


def _verify_site_markers():
    if os.path.lexists(_DISCONNECTED_PREFIX):
        raise PolicyError("the DSS AppArmor disconnected-path prefix is in use on this host")
    for marker in ("disable", "force-complain"):
        if os.path.lexists(POLICY_FILE.parent / marker / POLICY_FILE.name):
            raise PolicyError("the site's AppArmor configuration prevents enforcing the DSS profile")


def _require_live(live, expected):
    if live != expected:
        raise PolicyError("the active DSS AppArmor profile is absent or differs from the enforcing release")


def _compile(template):
    compiled = _parse("-Q", "-S", content=template)
    if not compiled:
        raise PolicyError("could not compile the DSS AppArmor profile")
    return compiled


def _expected(compiled):
    return "enforce", hashlib.sha256(compiled).hexdigest()


def _verify_scope(template):
    # The parser enumerates and compiles separately. An include can resolve to a different file at each pass or at boot.
    if re.search(rb"\binclude\b", template):
        raise PolicyError("DSS AppArmor profile must not use include directives")
    abi = rb"3\.0" if _jammy() else rb"4\.0"
    preamble = re.match(_PROFILE_PREAMBLE % abi, template)
    if not preamble or re.search(rb"\babi\b", template[preamble.end():]):
        raise PolicyError("DSS AppArmor profile must use the fixed ABI and supported preamble")
    # The pinned header follows complete, unquoted preamble lines, so it cannot be part of another parser token.
    declaration = _PROFILE_HEADER.match(template, preamble.end())
    flags = tuple(sorted(flag.strip() for flag in declaration[1].split(b","))) if declaration and declaration[1] else ()
    if not declaration or flags != (() if _jammy() else _PROFILE_FLAGS):
        raise PolicyError("DSS AppArmor attachment or mode is outside the installation scope")
    if _parse("-Q", "-N", content=template).splitlines() != [PROFILE_NAME.encode("ascii")]:
        raise PolicyError("only a single DSS AppArmor login profile can be switched")


def _release_templates(previous, offered):
    require_executable(PARSER)
    _verify_site_markers()
    templates = tuple(profile_source(source) for source in (previous, offered))
    for template in templates:
        _verify_scope(template)
    return templates, tuple(_compile(template) for template in templates)


def check_profile_release(previous, offered, state):
    current = profile_source(previous)
    apparmor_asset.verify_owned(POLICY_FILE, state, current)
    _, compiled = _release_templates(previous, offered)
    _require_live(live_profile(), _expected(compiled[0]))


def apply_profile_release(previous, offered, state, transaction, *, forward):
    """Switch the installed and enforcing profile under release admission hold."""
    templates, compiled = _release_templates(previous, offered)
    expected = tuple(_expected(data) for data in compiled)
    index = int(forward)
    if live_profile() not in expected:
        raise PolicyError("the live AppArmor profile is outside the verified release pair")
    apparmor_asset.select(POLICY_FILE, state, transaction, *templates, forward=forward,
                          cache_mtime_ns=_boot_cache_mtime())
    _verify_site_markers()
    live = live_profile()
    if live not in expected:
        raise PolicyError("the live AppArmor profile changed during the file exchange")
    if live != expected[index]:
        _parse("-r", "-B", content=compiled[index])
    apparmor_asset.verify_owned(POLICY_FILE, state, templates[index])
    _verify_site_markers()
    _require_live(live_profile(), expected[index])


def enforce(*, check_only, locked_gate=None):
    """Set up or verify the profile. Supply a gate only while holding its writer lock."""
    if os.getuid() or os.geteuid():
        raise PolicyError("DSS AppArmor setup requires root")
    require_dedicated_uid(controlled_account())
    require_executable(PARSER)
    gate = PublicationGate() if locked_gate is None else locked_gate
    with nullcontext() if check_only or locked_gate is not None else gate.writer():
        if not check_only:
            gate.pause_ticket()
        _verify_site_markers()
        template = profile_source(TEMPLATE)
        try:
            _verify_file(template)
        except FileNotFoundError:
            if check_only:
                raise
        else:
            if os.path.lexists(INSTALL_STATE / apparmor_asset.RECEIPT):
                apparmor_asset.verify_owned(POLICY_FILE, INSTALL_STATE, template)
        if not check_only:
            _verify_scope(template)
        compiled = _compile(template)
        expected = _expected(compiled)
        live = live_profile()
        if live is None and not check_only:
            _parse("-a", "-B", content=compiled)
            live = live_profile()
        _require_live(live, expected)
        if not check_only:
            apparmor_asset.install(POLICY_FILE, INSTALL_STATE, template)
        _verify_file(template)
        _verify_site_markers()
        _require_live(live_profile(), expected)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--install", action="store_true", help="load and persist the release profile")
    mode.add_argument("--check", action="store_true", help="verify the persistent and enforcing profile")
    args = parser.parse_args(argv)
    try:
        enforce(check_only=args.check)
    except (KeyError, OSError, PolicyError, subprocess.TimeoutExpired) as exc:
        print(f"dss-apparmor: {exc}", file=sys.stderr)
        return 1
    return 0
