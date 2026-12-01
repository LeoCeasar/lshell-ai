"""Hold non-SSH account entry and protect existing scheduler queues."""

import base64
from dataclasses import dataclass
import grp
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import stat
import sysconfig

from preflight import _protected_directories, _protected_file, _run
from ssh_cutover import new_file, replace_file


ETC = Path("/etc")
JOURNAL = "local-entry-cutover.json"
_ACCOUNT = "pam.d/common-account"
_SCHEDULERS = ("cron", "at")
_TARGETS = (_ACCOUNT, *(f"{tool}.{kind}" for tool in _SCHEDULERS for kind in ("allow", "deny")))
ACCOUNT_PREFIX = (
    b"# BEGIN DSS local account gate\n"
    b"account [success=1 auth_err=ignore default=die] pam_succeed_if.so quiet user != devops\n"
    b"account [success=ignore default=die] pam_succeed_if.so quiet_success service = sshd\n"
    b"# END DSS local account gate\n"
)
_RULE = re.compile(rb"-?(auth|account|password|session)\s+(\[[^]]+\]|\S+)\s+(\S+)(?:\s+.*)?", re.I)
_NAME = re.compile(rb"[a-zA-Z0-9_.-]+")
_LIMIT = 131072


def _read(path, *, limit=_LIMIT):
    _protected_directories(path.parent, os.geteuid())
    if not os.path.lexists(path):
        return None, None
    with _protected_file(path, os.geteuid()) as stream:
        info = os.fstat(stream.fileno())
        contents = stream.read(limit + 1)
    if len(contents) > limit:
        raise ValueError(f"local-entry input exceeds the supported size: {path}")
    return contents, (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode))


def selector_source():
    architecture = sysconfig.get_config_var("MULTIARCH")
    if not architecture or not re.fullmatch(r"[a-z0-9_]+-linux-gnu", architecture):
        raise ValueError("could not establish the Ubuntu PAM module directory")
    selector = Path("/usr/lib") / architecture / "security/pam_succeed_if.so"
    data, metadata = _read(selector)
    if data is None:
        raise ValueError("the Ubuntu PAM account selector is missing")
    return str(selector), [hashlib.sha256(data).hexdigest(), *metadata]


def _effective_account_sources(etc):
    """Require the common gate to run before any possible successful return."""
    sources = {}
    visited = {}

    def visit(service, ancestors):
        if service == "common-account":
            return True
        if service in ancestors or len(ancestors) >= 16:
            raise ValueError("PAM account includes cycle or exceed the supported bound")
        if service in visited:
            return visited[service]
        if len(sources) >= 32:
            raise ValueError("PAM account includes exceed the supported file count")
        path = etc / "pam.d" / service
        contents, metadata = _read(path)
        if contents is None:
            raise ValueError(f"missing PAM account stack: {path}")
        reached, has_rules = False, False
        directives = []
        for line in contents.splitlines():
            directive = line.partition(b"#")[0].strip()
            if not directive:
                continue
            if b"\\" in directive or b"\0" in directive:
                raise ValueError(f"unsupported PAM account syntax in {path}")
            words = directive.split()
            if words[0] == b"@include" and len(words) == 2:
                include = words[1]
            else:
                rule = _RULE.fullmatch(directive)
                if rule is None:
                    raise ValueError(f"unsupported PAM account syntax in {path}")
                phase, control, module = rule.groups()
                if phase.lower() != b"account":
                    continue
                has_rules = True
                if control == b"include" and len(words) == 3:
                    include = module
                else:
                    directives.append(directive)
                    if not reached and (control not in (b"required", b"requisite", b"optional") or b"[" in module):
                        raise ValueError(f"PAM account stack may return before reaching DSS controls: {path}")
                    continue
            if not _NAME.fullmatch(include) or include in (b".", b".."):
                raise ValueError(f"unsupported PAM account include in {path}")
            directives.append(directive)
            included = visit(os.fsdecode(include), (*ancestors, service)) if not reached else True
            reached = reached or included
        if has_rules and not reached:
            raise ValueError(f"PAM account stack does not reach the DSS control: {path}")
        sources[str(path)] = [hashlib.sha256(b"\n".join(directives)).hexdigest(), *metadata]
        visited[service] = reached
        return reached

    services = ["sshd", "login", "su", "su-l", "other"]
    for service, binary in (("cron", "cron"), ("atd", "atd")):
        if os.path.lexists(etc / "pam.d" / service) or Path(f"/usr/sbin/{binary}").exists():
            services.append(service)
    for service in services:
        if not visit(service, ()):
            raise ValueError(f"PAM service does not use common-account: {service}")
    selector, metadata = selector_source()
    sources[selector] = metadata
    return sources


def _candidates(original, *, installed):
    candidate = {name: contents for name, (contents, _) in original.items()}
    account = candidate[_ACCOUNT]
    if account is None:
        raise ValueError("Ubuntu PAM common-account is missing")
    baseline = account.removeprefix(ACCOUNT_PREFIX)
    if b"DSS local account gate" in baseline:
        raise ValueError("unexpected existing DSS account gate")
    candidate[_ACCOUNT] = ACCOUNT_PREFIX + baseline
    for tool in _SCHEDULERS:
        if tool not in installed:
            continue
        allow, deny = f"{tool}.allow", f"{tool}.deny"
        if candidate[allow] is not None:
            candidate[allow] = b"\n".join(line for line in candidate[allow].split(b"\n") if line.strip() != b"devops")
        elif candidate[deny] is not None and b"devops" not in candidate[deny].split(b"\n")[:-1]:
            candidate[deny] = b"devops\n" + candidate[deny]
        elif tool == "cron" and candidate[deny] is None:
            # Ubuntu Vixie cron allows ordinary users when both lists are absent.
            candidate[deny] = b"devops\n"
    return candidate


def _verify_acl_sources(etc, active, installed):
    for tool in sorted(installed):
        name = f"{tool}.allow" if active[f"{tool}.allow"][0] is not None else f"{tool}.deny"
        if active[name][0] is None:
            continue
        if tool == "at":
            reader = pwd.getpwnam("daemon")
            gid = reader.pw_gid
        else:
            try:
                reader = pwd.getpwnam("devops")
            except KeyError:
                reader = pwd.getpwnam("nobody")
            gid = grp.getgrnam("crontab").gr_gid
        test = "import os, sys; sys.exit(not os.access(sys.argv[1], os.R_OK))"
        result = _run("/usr/bin/python3", "-I", "-c", test, etc / name,
                      user=reader.pw_uid, group=gid, extra_groups=[])
        if result.returncode:
            raise ValueError(f"the real {tool} identity cannot read the selected scheduler ACL: {etc / name}")


def _verify_replaceable(path):
    if not hasattr(os, "listxattr"):
        return
    if os.path.lexists(path) and os.listxattr(path, follow_symlinks=False):
        raise ValueError(f"local-entry file has extended metadata that cannot be preserved: {path}")
    if "system.posix_acl_default" in os.listxattr(path.parent, follow_symlinks=False):
        raise ValueError(f"local-entry directory has a default ACL that cannot be preserved: {path.parent}")


@dataclass(frozen=True)
class EntryPlan:
    etc: Path
    originals: dict
    candidates: dict
    sources: dict

    def backup(self):
        return {"version": 1, "etc": str(self.etc), "sources": self.sources,
                "originals": {name: [base64.b64encode(contents).decode("ascii"), list(metadata)]
                              if contents is not None else None for name, (contents, metadata) in self.originals.items()}}

    def desired(self, name):
        contents = self.candidates[name]
        metadata = self.originals[name][1]
        if contents is not None and metadata is None:
            metadata = (os.geteuid(), os.getegid(), 0o644)
        return contents, metadata


def inspect_local_entries(state=None, *, etc=ETC):
    active = {name: _read(etc / name) for name in _TARGETS}
    original = active
    journal = state / JOURNAL if state is not None else None
    if journal and os.path.lexists(journal):
        raw, info = _read(journal, limit=8 * _LIMIT)
        saved = json.loads(raw)
        if (info[2] != 0o600 or not isinstance(saved, dict) or saved.keys() != {"etc", "version", "sources", "originals"}
                or saved["version"] != 1 or saved["etc"] != str(etc) or not isinstance(saved["originals"], dict)
                or saved["originals"].keys() != set(_TARGETS)):
            raise ValueError("invalid DSS local-entry installation journal")
        original = {name: (base64.b64decode(item[0], validate=True), tuple(item[1])) if item is not None else (None, None)
                    for name, item in saved["originals"].items()}
    else:
        saved = None
    sources = _effective_account_sources(etc)
    installed = {tool for tool, service in (("cron", "cron"), ("at", "atd")) if str(etc / "pam.d" / service) in sources}
    plan = EntryPlan(etc, original, _candidates(original, installed=installed), sources)
    if saved is not None and (saved != plan.backup() or any(
            view not in (original[name], plan.desired(name)) for name, view in active.items())):
        raise ValueError("local-entry configuration changed outside the installation")
    for name, contents in plan.candidates.items():
        if contents != original[name][0]:
            _verify_replaceable(etc / name)
    _verify_acl_sources(etc, active, installed)
    return plan


def prepare_local_entries(plan, state):
    if inspect_local_entries(state, etc=plan.etc) != plan:
        raise ValueError("local-entry configuration changed during preparation")
    journal = state / JOURNAL
    if not os.path.lexists(journal):
        new_file(journal, json.dumps(plan.backup(), sort_keys=True).encode("utf-8"), mode=0o600)
    for name, contents in plan.candidates.items():
        path = plan.etc / name
        baseline = plan.originals[name]
        if contents == baseline[0] or _read(path)[0] == contents:
            continue

        def unchanged():
            if inspect_local_entries(state, etc=plan.etc) != plan or _read(path) != baseline:
                raise ValueError("local-entry configuration changed during preparation")

        owner, group, mode = plan.desired(name)[1]
        replace_file(path, contents, owner=owner, group=group, mode=mode, unchanged=unchanged)
    verify_local_entries(plan, state)


def verify_local_entries(plan, state):
    if (inspect_local_entries(state, etc=plan.etc) != plan
            or any(_read(plan.etc / name) != plan.desired(name) for name in plan.candidates)):
        raise ValueError("the configured PAM and scheduler restrictions did not become active")


def verify_scheduler_access(account):
    checks = (("/usr/bin/crontab", ("-l",), "You (devops) are not allowed to use this program"),
              ("/usr/bin/atq", (), "do not have permission to use atq"))
    for program, args, denial in checks:
        if not Path(program).is_file():
            continue
        probe = _run(program, *args, user=account.pw_uid, group=account.pw_gid,
                     extra_groups=os.getgrouplist(account.pw_name, account.pw_gid))
        if not probe.returncode or denial not in probe.stderr:
            raise ValueError(f"the installed {Path(program).name} does not enforce the devops submission restriction")
