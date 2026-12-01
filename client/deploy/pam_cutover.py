"""Prepare the Ubuntu sshd PAM stack without reading devops' user environment."""

import base64
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import stat

from local_entries import ACCOUNT_PREFIX, selector_source as _selector_source
from preflight import _protected_directories, _protected_file, _run
from ssh_cutover import new_file, replace_file


SSHD_PAM = Path("/etc/pam.d/sshd")
PAM_JOURNAL = "pam-cutover.json"
_LOCALE = Path("/etc/default/locale")
_STACK = "dss-sshd-environment"
_LIMIT = 131072
_NAME = re.compile(rb"[a-zA-Z0-9_.-]+")
_RULE = re.compile(rb"-?(auth|account|password|session)\s+(\[[^]]+\]|[^\s]+)\s+(\S+)(?:\s+(.*))?", re.I)
_CONTROL = re.compile(rb"\[\s*[a-z_]+=[a-z0-9_]+(?:\s+[a-z_]+=[a-z0-9_]+)*\s*\]", re.I)
_USER_ENV = b"user_readenv=1"
_UBUNTU_RULE = b"session required pam_env.so user_readenv=1 envfile=/etc/default/locale"
_BRANCH = b"\n".join((
    b"session [success=1 auth_err=ignore default=die] pam_succeed_if.so quiet user = devops",
    _UBUNTU_RULE,
    b"session [success=1 auth_err=ignore default=die] pam_succeed_if.so quiet user != devops",
    _UBUNTU_RULE.replace(_USER_ENV, b"user_readenv=0"),
    b"",
))
_EXPLICIT_READENV = _BRANCH.replace(b"user_readenv=0 ", b"user_readenv=0 readenv=1 ")


def release_pam_branch(path):
    data, _ = _read(path, limit=8192)
    if data not in (_BRANCH, _EXPLICIT_READENV):
        raise ValueError("invalid scoped DSS PAM environment substack")
    return data


@dataclass(frozen=True)
class PamPlan:
    path: Path
    original: bytes
    candidate: bytes
    metadata: tuple
    includes: dict
    environment: dict

    def backup(self):
        return {"version": 1, "path": str(self.path), "original": base64.b64encode(self.original).decode("ascii"),
                "metadata": list(self.metadata), "includes": self.includes, "environment": self.environment}


def _read(path, *, limit=_LIMIT):
    _protected_directories(path.parent, os.geteuid())
    with _protected_file(path, os.geteuid()) as stream:
        info = os.fstat(stream.fileno())
        value = stream.read(limit + 1)
    if len(value) > limit:
        raise ValueError(f"PAM input exceeds the supported size: {path}")
    return value, (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode))


def _verify_environment_file(path):
    _protected_directories(path.parent, os.geteuid())
    if path == _LOCALE and path.is_symlink():
        if path.lstat().st_uid != os.geteuid() or os.readlink(path) != "../locale.conf":
            raise ValueError("unexpected symlink for the Ubuntu PAM locale file")
        path = Path("/etc/locale.conf")
    if os.path.lexists(path):
        data, metadata = _read(path)
        return [str(path), hashlib.sha256(data).hexdigest(), *metadata]
    return [str(path), None]


def _environment_options(arguments, sources):
    options = {}
    for option in (arguments or b"").split():
        name, _, value = option.partition(b"=")
        if name in options or not (
            option == b"debug" or name in (b"conffile", b"envfile") and re.fullmatch(rb"/[a-zA-Z0-9_./-]+", value)
            or name in (b"user_readenv", b"readenv") and value in (b"0", b"1")
        ):
            raise ValueError("unsupported PAM user environment options")
        options[name] = value
    for key, default in ((b"conffile", b"/etc/security/pam_env.conf"), (b"envfile", b"/etc/environment")):
        source = os.fsdecode(options.get(key, default))
        if source not in sources:
            sources[source] = _verify_environment_file(Path(source))
    return options


def _inspect_sources(path, original):
    includes = {}
    environment = {}
    candidate = original.splitlines(keepends=True)
    target = None

    def visit_include(child, ancestors):
        if child in ancestors or len(ancestors) >= 16:
            raise ValueError("PAM includes cycle or exceed the supported depth")
        if child.name in includes:
            return
        if len(includes) >= 32:
            raise ValueError("PAM has too many included configurations")
        data, metadata = _read(child)
        if child.name == "common-account":
            # The fixed local-account gate has its own transaction and does not change PAM environment settings.
            data = data.removeprefix(ACCOUNT_PREFIX)
        includes[child.name] = [hashlib.sha256(data).hexdigest(), *metadata]
        visit(child, data, (*ancestors, child))

    def visit(file, contents, ancestors):
        nonlocal target
        for index, line in enumerate(contents.splitlines(keepends=True)):
            directive = line.split(b"#", 1)[0].strip()
            if not directive:
                continue
            if b"\\" in directive or b"\0" in directive:
                raise ValueError(f"unsupported PAM directive in {file}")
            inline = directive.split()
            if inline[0] == b"@include" and len(inline) == 2:
                include = inline[1]
            else:
                rule = _RULE.fullmatch(directive)
                if not rule:
                    raise ValueError(f"unsupported PAM directive in {file}")
                _, control, module, arguments = rule.groups()
                if (b"[" in module or b"]" in module or (b"[" in control and not _CONTROL.fullmatch(control))
                        or (b"]" in control and not control.startswith(b"["))):
                    raise ValueError(f"unsupported PAM control or module syntax in {file}")
                if control.lower() in (b"include", b"substack"):
                    if arguments:
                        raise ValueError(f"unsupported PAM include in {file}")
                    include = module
                else:
                    if module.rsplit(b"/", 1)[-1] == b"pam_env.so":
                        if _environment_options(arguments, environment).get(b"user_readenv") == b"1":
                            if file != path or target is not None or b" ".join(inline) != _UBUNTU_RULE:
                                raise ValueError(f"unsupported PAM user environment rule in {file}")
                            target = index
                    continue
            if not _NAME.fullmatch(include) or include in (b".", b"..", os.fsencode(_STACK)):
                raise ValueError(f"unsupported or pre-existing DSS PAM include in {file}")
            visit_include(path.parent / os.fsdecode(include), ancestors)

    visit(path, original, (path,))
    # Linux-PAM falls back to other for phases omitted by the requested service.
    visit_include(path.parent / "other", (path,))
    if target is not None:
        selector, snapshot = _selector_source()
        environment[selector] = snapshot
        candidate[target] = f"session substack {_STACK}\n".encode("ascii")
    return b"".join(candidate), includes, environment


def inspect_pam(state=None, *, path=SSHD_PAM):
    """Inspect the original stack and recognize only journaled changes."""
    active, metadata = _read(path)
    original = active
    saved = None
    journal = state / PAM_JOURNAL if state is not None else None
    if journal is not None and os.path.lexists(journal):
        raw, journal_metadata = _read(journal, limit=4 * _LIMIT)
        saved = json.loads(raw)
        if (journal_metadata[2] != 0o600 or not isinstance(saved, dict)
                or saved.keys() != {"version", "path", "original", "metadata", "includes", "environment"}
                or saved["version"] != 1 or saved["path"] != str(path)):
            raise ValueError("invalid PAM installation journal")
        original = base64.b64decode(saved["original"], validate=True)
    candidate, includes, environment = _inspect_sources(path, original)
    plan = PamPlan(path, original, candidate, metadata, includes, environment)
    if saved is not None:
        if saved["includes"] != includes:
            raise ValueError("included PAM configuration changed during installation")
        if saved["environment"] != environment:
            raise ValueError("PAM environment sources changed during installation")
        if saved != plan.backup() or active not in (original, candidate):
            raise ValueError("sshd PAM configuration changed outside the installation")
    branch = path.parent / _STACK
    if os.path.lexists(branch):
        data, attributes = _read(branch, limit=8192)
        if (saved is None or original == candidate
                or data not in (_BRANCH, _EXPLICIT_READENV) or attributes != (os.geteuid(), os.getegid(), 0o644)):
            raise ValueError("DSS PAM substack differs from the pending installation")
    elif active != original:
        raise ValueError("DSS PAM substack is missing from the installed configuration")
    return plan


def prepare_pam(plan, state, *, branch_source=None):
    """Publish the selected PAM branch before switching sshd to reference it."""
    if inspect_pam(state, path=plan.path) != plan:
        raise ValueError("sshd PAM configuration changed during preparation")
    journal = state / PAM_JOURNAL
    if not os.path.lexists(journal):
        new_file(journal, json.dumps(plan.backup(), sort_keys=True).encode("utf-8"), mode=0o600)
    if plan.original != plan.candidate:
        branch = plan.path.parent / _STACK
        if branch_source is not None and os.path.lexists(branch_source):
            data = release_pam_branch(branch_source)
            if os.path.lexists(branch) and release_pam_branch(branch) != data:
                raise ValueError("DSS PAM substack differs from the release being prepared")
            result = _run(branch_source.parents[3] / "bin/python", "-I", "-B", "-c", """
import sys
from pathlib import Path
from dss_client.platform.pam_session import PAM_ENVIRONMENT
from dss_client.policy.snapshot import read_protected_file
target, state, source = map(Path, sys.argv[1:])
PAM_ENVIRONMENT.install(target, state, read_protected_file(source, 8192))
""", branch, state, branch_source)
            if result.returncode:
                raise ValueError(f"could not publish owned DSS PAM substack: {result.stderr.strip()}")
        elif not os.path.lexists(branch):
            new_file(branch, _BRANCH, mode=0o644)
        elif release_pam_branch(branch) != _BRANCH:
            raise ValueError("the prepared release requires the baseline DSS PAM substack")
        if _read(plan.path)[0] == plan.original:
            def unchanged():
                if inspect_pam(state, path=plan.path) != plan or _read(plan.path)[0] != plan.original:
                    raise ValueError("sshd PAM configuration changed during preparation")

            owner, group, mode = plan.metadata
            replace_file(plan.path, plan.candidate, owner=owner, group=group, mode=mode, unchanged=unchanged)
    verify_prepared_pam(plan, state)


def verify_prepared_pam(plan, state):
    if inspect_pam(state, path=plan.path) != plan or _read(plan.path)[0] != plan.candidate:
        raise ValueError("sshd PAM installation boundary could not be verified")


def verify_selected_pam(source, state, *, require_owned=False):
    plan = inspect_pam(state)
    verify_prepared_pam(plan, state)
    if plan.original == plan.candidate:
        if require_owned:
            raise ValueError("the installed SSH PAM policy does not use a DSS substack")
        return
    target = plan.path.parent / _STACK
    expected = release_pam_branch(source) if os.path.lexists(source) else _BRANCH
    if release_pam_branch(target) != expected:
        raise ValueError("the DSS PAM substack differs from the selected release")
    if require_owned:
        from dss_client.platform.pam_session import PAM_ENVIRONMENT

        PAM_ENVIRONMENT.verify_owned(target, state, expected)


def check_pam_release(previous, offered, state):
    verify_selected_pam(previous, state, require_owned=True)
    release_pam_branch(offered)


def apply_pam_release(previous, offered, state, transaction, *, forward):
    from dss_client.platform.pam_session import PAM_ENVIRONMENT

    plan = inspect_pam(state)
    verify_prepared_pam(plan, state)
    if plan.original == plan.candidate:
        raise ValueError("the installed SSH PAM policy does not use a DSS substack")
    first, second = map(release_pam_branch, (previous, offered))
    PAM_ENVIRONMENT.select(plan.path.parent / _STACK, state, transaction, first, second, forward=forward)
    verify_selected_pam(offered if forward else previous, state, require_owned=True)
