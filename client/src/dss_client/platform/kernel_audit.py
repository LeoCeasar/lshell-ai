"""Install and prove the dedicated-account kernel audit rules."""

import argparse
from contextlib import nullcontext
import errno
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import sys
from time import monotonic, sleep, time_ns

from dss_shared.policy import PolicyError

from dss_client.policy.gate import PublicationGate
from dss_client.policy.snapshot import read_protected_file, require_root_directories
from dss_client.shell.sessions import controlled_account, require_dedicated_uid, require_executable

from .audit_evidence import KEY, saw_denied_connect
from .owned_rule_file import OwnedRuleFile


AUDITCTL = Path("/usr/sbin/auditctl")
AUSEARCH = Path("/usr/sbin/ausearch")
TEMPLATE = Path("/opt/dss/share/dss/auditd/denied-connect.rules")
RULES_FILE = Path("/etc/audit/rules.d/40-dss-client.rules")
INSTALL_STATE = Path("/var/lib/dss-install")
ADMIN_SOCKET = Path("/run/dss/admin.sock")
_FILES = OwnedRuleFile("auditd-rules.json", ".dss-audit-assets", "auditd", mode=0o600, limit=4096)
_ENV = {"PATH": "/usr/bin:/usr/sbin", "LC_ALL": "C"}
_ERRORS = {"-EACCES": str(-errno.EACCES), "-EPERM": str(-errno.EPERM)}
_FAILED = ("-F", "success=0")
_RESERVED_KEY = re.compile(rb"\b" + KEY.encode("ascii") + rb"\b|(?:^|\s)-k" + KEY.encode("ascii") + rb"\b")
_AUDIT_SETTINGS = {"-b", "-e", "-f", "-r", "--backlog_wait_time"}
_AUDIT_SWITCHES = {"-D", "-c", "-i", "--loginuid-immutable", "--reset-lost", "--reset_backlog_wait_time_actual"}
_MAX_UID = (1 << 32) - 2
_PROBE = """import os, socket, sys
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
    try:
        client.connect(sys.argv[1])
    except OSError as exc:
        print(os.getpid(), exc.errno)
"""


def expected_rules(uid, machine):
    if machine not in {"x86_64", "aarch64"}:
        raise PolicyError("DSS audit rules require a supported Linux architecture")
    forms = [("b64", "connect", ()), ("b32", "connect", ())]
    if machine == "x86_64":
        forms.append(("b32", "socketcall", ("-F", "a0=3")))
    return [
        ("-a", "always,exit", "-F", f"arch={arch}", "-S", syscall, *filter_,
         "-F", f"uid={uid}", "-F", f"exit={error}", "-k", KEY)
        for arch, syscall, filter_ in forms for error in _ERRORS
    ]


def rule_identity(tokens):
    pairs = list(zip(tokens[::2], tokens[1::2]))
    if len(pairs) * 2 != len(tokens):
        raise PolicyError("could not interpret the DSS audit rule listing")
    identity = set()
    for flag, value in pairs:
        if flag == "-k":
            flag, value = "-F", "key=" + value
        if flag == "-F":
            field, mark, data = value.partition("=")
            if field == "exit" and mark:
                value = "exit=" + _ERRORS.get(data, data)
            if value == "a0=0x3":
                value = "a0=3"
            if value == "success=no":
                value = "success=0"
        identity.add((flag, value))
    if len(identity) != len(pairs):
        raise PolicyError("duplicate fields in a DSS audit rule")
    return frozenset(identity)


def _serialize(rules):
    return "".join(" ".join(rule) + "\n" for rule in rules).encode("ascii")


def _release_rules(template, uid, machine):
    baseline = expected_rules("@UID@", "aarch64")
    allowed = {rule: rule for rule in baseline}
    # success=0 is redundant with a required negative errno. Both spellings audit the same events.
    allowed.update({(*rule[:-2], *_FAILED, *rule[-2:]): rule for rule in baseline})
    try:
        supplied = [tuple(line.split()) for line in template.decode("ascii").splitlines()
                    if line.strip() and not line.lstrip().startswith("#")]
        if len(supplied) != len(baseline) or {allowed[rule] for rule in supplied} != set(baseline):
            raise ValueError
    except (KeyError, ValueError) as exc:
        raise PolicyError("invalid DSS audit rule template") from exc
    rendered = [tuple(f"uid={uid}" if token == "uid=@UID@" else token for token in rule) for rule in supplied]
    return rendered + expected_rules(uid, machine)[len(baseline):]


def _run(program, *args, **kwargs):
    return subprocess.run([program, *args], capture_output=True, text=True, timeout=5, env=_ENV, **kwargs)


def _list_rules():
    result = _run(AUDITCTL, "-l", "-k", KEY)
    lines = result.stdout.splitlines()
    if result.returncode:
        raise PolicyError("could not read the loaded DSS audit rules")
    return [rule_identity(line.split()) for line in lines if line and line != "No rules"]


def _audit_state():
    result = _run(AUDITCTL, "-s")
    if result.returncode:
        raise PolicyError("could not read kernel audit status")
    fields = dict(line.split(maxsplit=1) for line in result.stdout.splitlines() if len(line.split()) >= 2)
    try:
        enabled, daemon, lost = (int(fields[field]) for field in ("enabled", "pid", "lost"))
    except (KeyError, ValueError) as exc:
        raise PolicyError("incomplete kernel audit status") from exc
    if enabled not in (1, 2) or daemon <= 0 or lost < 0:
        raise PolicyError("kernel auditing and a running audit daemon are required")
    return enabled, lost


def _audit_status():
    return _audit_state()[1]


def _site_rule_lines():
    for path in RULES_FILE.parent.glob("*.rules"):
        if path == RULES_FILE:
            continue
        data = read_protected_file(path, 1024 * 1024)
        for raw in data.splitlines():
            line = raw.strip()
            if line and not line.startswith(b"#"):
                yield path, line


def _verify_site_rule_files():
    for path, line in _site_rule_lines():
        if _RESERVED_KEY.search(line):
            raise PolicyError(f"site audit file uses the reserved DSS audit key: {path}")


def _verify_site_precedence(uid, machine):
    listing = _run(AUDITCTL, "-l")
    if listing.returncode:
        raise PolicyError("could not verify the order of site audit rules")
    covered = {"connect", "socketcall"} if machine == "x86_64" else {"connect"}
    sources = [(False, line) for line in listing.stdout.splitlines()]
    sources.extend((True, os.fsdecode(line)) for _, line in _site_rule_lines())
    for persistent, line in sources:
        if not line.strip() or (not persistent and line == "No rules"):
            continue
        tokens = line.split()
        verb = tokens[0]
        if persistent and ((len(tokens) == 1 and verb in _AUDIT_SWITCHES)
                           or (len(tokens) == 2 and verb in _AUDIT_SETTINGS and tokens[1].isdecimal())):
            continue
        if len(tokens) % 2 or verb not in {"-a", "-A", "-w"}:
            raise PolicyError("could not interpret the site audit rule listing")
        pairs = list(zip(tokens[::2], tokens[1::2]))
        if verb == "-w" and all(flag in {"-w", "-p", "-k"} for flag, _ in pairs):
            continue
        if verb == "-w":
            raise PolicyError("could not interpret the site audit file watch")
        if any(flag not in {"-F", "-S", "-k", "-C"} for flag, _ in pairs[1:]):
            raise PolicyError("could not interpret the options in a site audit rule")
        if "exit" not in tokens[1].split(",") or ("-k", KEY) in pairs or ("-F", "key=" + KEY) in pairs:
            continue
        calls = {name for flag, value in pairs if flag == "-S" for name in value.split(",")}
        if calls and all(name.isascii() and name.isidentifier() for name in calls) and not calls & (covered | {"all"}):
            first_call = next(i for i, (flag, _) in enumerate(pairs) if flag == "-S")
            arch = [(i, value) for i, (flag, value) in enumerate(pairs) if flag == "-F" and value.startswith("arch")]
            if len(arch) == 1 and arch[0][0] < first_call and arch[0][1] in {"arch=b32", "arch=b64"}:
                continue
        distinct_uid = any(flag == "-F" and re.fullmatch(r"uid=(?:0|[1-9][0-9]{0,9})", value)
                           and int(value[4:]) <= _MAX_UID and int(value[4:]) != uid for flag, value in pairs)
        if not distinct_uid and not {("-F", "success=1"), ("-F", "success=yes")} & set(pairs):
            raise PolicyError("overlapping site audit rule requires a coordinated deployment to preserve precedence")


def _release_live_rules(previous, offered):
    original = {rule_identity(rule) for rule in previous}
    allowed = original | {rule_identity(rule) for rule in offered}
    listed = _list_rules()
    live = set(listed)
    coverage = {rule - {_FAILED} for rule in live}
    if len(live) != len(listed) or not live <= allowed or coverage != {rule - {_FAILED} for rule in original}:
        raise PolicyError("the live DSS audit rules are outside the verified release pair")
    return live


def _require_mutable_if_changed(live, target):
    enabled, _ = _audit_state()
    if enabled == 2 and live != target:
        raise PolicyError("kernel audit rules are locked; this upgrade requires a coordinated reboot")


def _select_live_rules(previous, offered, *, forward, verify_site=lambda: None):
    live = _release_live_rules(previous, offered)
    selected, alternate = (offered, previous) if forward else (previous, offered)
    target = {rule_identity(rule) for rule in selected}
    _require_mutable_if_changed(live, target)
    for rule in selected:
        if rule_identity(rule) not in live and _run(AUDITCTL, *rule).returncode:
            raise PolicyError("could not add the selected DSS audit rule")
    # Before removing any obsolete rule, confirm all selected rules are present in the kernel.
    live = _release_live_rules(previous, offered)
    if not target <= live:
        raise PolicyError("the selected DSS audit rules did not all load")
    verify_site()
    for rule in alternate:
        identity = rule_identity(rule)
        if identity in live - target and _run(AUDITCTL, "-d", *rule[1:]).returncode:
            raise PolicyError("could not remove the superseded DSS audit rule")
    if _release_live_rules(previous, offered) != target:
        raise PolicyError("the live DSS audit rules differ from the selected release")


def _verify_file(content):
    current = read_protected_file(RULES_FILE, 4096)
    if current != content or stat.S_IMODE(RULES_FILE.lstat().st_mode) != 0o600:
        raise PolicyError("the persistent DSS audit rule file differs from the dedicated-account policy")


def _install_file(content):
    try:
        _FILES.install(RULES_FILE, INSTALL_STATE, content)
    except ValueError as exc:
        raise PolicyError(str(exc)) from exc
    _verify_file(content)


def _verify_owned(state, content):
    return _FILES.verify_owned(RULES_FILE, state, content)


def _release_pair(previous, offered):
    require_executable(AUDITCTL)
    account = controlled_account()
    require_dedicated_uid(account)
    machine = platform.machine()
    old, new = (_release_rules(read_protected_file(source, 4096), account.pw_uid, machine)
                for source in (previous, offered))
    return old, new, account.pw_uid, machine


def check_audit_release(previous, offered, state):
    old, new, uid, machine = _release_pair(previous, offered)
    _verify_owned(state, _serialize(old))
    _verify_site_rule_files()
    live = _release_live_rules(old, new)
    if live != {rule_identity(rule) for rule in old}:
        raise PolicyError("the live DSS audit rules differ from the current release")
    target = {rule_identity(rule) for rule in new}
    _require_mutable_if_changed(live, target)
    if live != target:
        _verify_site_precedence(uid, machine)


def apply_audit_release(previous, offered, state, transaction, *, forward):
    old, new, uid, machine = _release_pair(previous, offered)
    live = _release_live_rules(old, new)
    selected = new if forward else old
    _require_mutable_if_changed(live, {rule_identity(rule) for rule in selected})
    rules_change = {rule_identity(rule) for rule in old} != {rule_identity(rule) for rule in new}

    def verify_site():
        _verify_site_rule_files()
        if rules_change:
            _verify_site_precedence(uid, machine)

    verify_site()
    if old != new:
        _FILES.select(RULES_FILE, state, transaction, _serialize(old), _serialize(new), forward=forward)
    _verify_owned(state, _serialize(selected))
    _select_live_rules(old, new, forward=forward, verify_site=verify_site)
    _verify_owned(state, _serialize(selected))
    verify_site()


def _prove_denial(account, lost):
    require_root_directories(ADMIN_SOCKET.parent)
    info = ADMIN_SOCKET.lstat()
    if not stat.S_ISSOCK(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600:
        raise PolicyError("the admin socket is not protected")
    require_executable(Path(sys.executable).resolve(strict=True))
    start = time_ns() // 1_000_000
    result = _run(sys.executable, "-I", "-B", "-c", _PROBE, str(ADMIN_SOCKET),
                  user=account.pw_uid, group=account.pw_gid,
                  extra_groups=os.getgrouplist(account.pw_name, account.pw_gid))
    try:
        pid, error = map(int, result.stdout.split())
    except ValueError as exc:
        raise PolicyError("the dedicated account did not report a denied admin socket connection") from exc
    if result.returncode or pid <= 0 or error not in (errno.EACCES, errno.EPERM):
        raise PolicyError("unexpected result from the denied admin socket probe")
    deadline = monotonic() + 8
    while monotonic() < deadline:
        search = _run(AUSEARCH, "--input-logs", "--raw", "-k", KEY, "-p", str(pid), "-ts", "recent")
        if search.returncode not in (0, 1):
            raise PolicyError("could not read the denied admin socket audit event")
        if search.returncode == 0 and saw_denied_connect(
                search.stdout, pid=pid, uid=account.pw_uid, error=error,
                earliest_ms=start, path=str(ADMIN_SOCKET)):
            if _audit_status() != lost:
                raise PolicyError("the kernel dropped audit records during the denial probe")
            return
        sleep(0.2)
    raise PolicyError("auditd did not record the dedicated account and denied admin socket in one event")


def enforce(*, check_only, locked_gate=None):
    """Set up or verify audit rules. Supply a gate only while holding its writer lock."""
    if os.getuid() or os.geteuid():
        raise PolicyError("DSS audit setup requires root")
    account = controlled_account()
    require_dedicated_uid(account)
    require_executable(AUDITCTL)
    require_executable(AUSEARCH)
    gate = PublicationGate() if locked_gate is None else locked_gate
    with nullcontext() if check_only or locked_gate is not None else gate.writer():
        if not check_only:
            gate.pause_ticket()
        rules = _release_rules(read_protected_file(TEMPLATE, 4096), account.pw_uid, platform.machine())
        content = _serialize(rules)
        expected = {rule_identity(rule) for rule in rules}
        lost = _audit_status()
        live = _list_rules()
        if len(set(live)) != len(live) or set(live) - expected:
            raise PolicyError("the live DSS audit key is in use by a duplicate or unexpected rule")
        if check_only and set(live) != expected:
            raise PolicyError("the live DSS audit rules differ from the dedicated-account policy")
        missing_file = False
        try:
            _verify_file(content)
        except FileNotFoundError:
            if check_only:
                raise
            missing_file = True
        owned = os.path.lexists(INSTALL_STATE / _FILES.receipt)
        if not missing_file and owned:
            _verify_owned(INSTALL_STATE, content)
        if missing_file or owned:
            _verify_site_rule_files()
        if not check_only:
            for rule in rules:
                if rule_identity(rule) not in live and _run(AUDITCTL, *rule).returncode:
                    raise PolicyError("could not load the DSS audit rule; verify kernel rules and audit mode")
        _prove_denial(account, lost)
        live = _list_rules()
        if set(live) != expected or len(live) != len(expected):
            raise PolicyError("the live DSS audit rules differ from the dedicated-account policy")
        if missing_file:
            _install_file(content)
        else:
            _verify_file(content)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--install", action="store_true", help="install the rule file and add missing live rules")
    mode.add_argument("--check", action="store_true", help="prove the installed persistent and live rules")
    args = parser.parse_args(argv)
    try:
        enforce(check_only=args.check)
    except (KeyError, OSError, ValueError, subprocess.TimeoutExpired) as exc:
        print(f"dss-kernel-audit: {exc}", file=sys.stderr)
        return 1
    return 0
