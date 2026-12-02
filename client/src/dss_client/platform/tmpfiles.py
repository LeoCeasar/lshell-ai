"""Verify and reversibly update the mode of the install-owned shell log."""

from contextlib import contextmanager
import errno
import os
from pathlib import Path
import re
from secrets import token_hex
import stat
from tempfile import NamedTemporaryFile

from dss_shared.policy import PolicyError

from dss_client.platform.persistent_file import create_if_missing, rename_without_replace
from dss_client.policy.publisher import _sync_dir
from dss_client.policy.snapshot import read_protected_file, require_root_directories
from dss_client.shell.sessions import controlled_account, require_dedicated_uid


TEMPLATE = Path("/opt/dss/share/dss/tmpfiles/dss.conf")
SHELL_LOG = Path("/var/log/dss/shell/devops.log")
OWNER = Path("/var/lib/dss-install/tmpfiles-shell-log-owner")
_XATTR = "trusted.dss-shell-log"
_ACL = "system.posix_acl_access"
_DIRECTORIES = {
    b"/run/dss 0755 root root -",
    b"/run/dss/sessions 0755 root root -",
    b"/run/dss/sessions/devops 0700 devops devops -",
    b"/var/lib/dss 0755 root root -",
    b"/var/log/dss 0755 root root -",
    b"/var/log/dss/broker 0700 root root -",
    b"/var/log/dss/guard 0700 dss-guard dss-guard -",
    b"/var/log/dss/shell 0755 root root -",
}
_NATIVE_DIRECTORIES = {b"/run/dss/native-tmp 0700 devops devops -", b"/var/log/dss/native 0700 root root -"}


def _log_mode(template):
    directories = set()
    mode = None
    for line in template.splitlines():
        fields = line.split()
        if not fields:
            continue
        fields = b" ".join(fields)
        if fields.startswith(b"d ") and fields[2:] in (_DIRECTORIES | _NATIVE_DIRECTORIES) - directories:
            directories.add(fields[2:])
            continue
        if fields.startswith(b"# DSS shell log mode"):
            match = re.fullmatch(rb"# DSS shell log mode (0640|0600)", fields)
        elif fields.startswith(b"#"):
            continue
        else:
            match = re.fullmatch(rb"f /var/log/dss/shell/devops\.log :(0640|0600) :devops :root -", fields)
        if match is None or mode is not None:
            raise PolicyError("unsupported DSS tmpfiles directive for release exchange")
        mode = int(match[1], 8)
    if directories not in (_DIRECTORIES, _DIRECTORIES | _NATIVE_DIRECTORIES) or mode is None:
        raise PolicyError("incomplete DSS tmpfiles template")
    return mode


def _identity():
    account = controlled_account()
    require_dedicated_uid(account)
    return account.pw_uid, 0


def _reservation():
    try:
        owner = read_protected_file(OWNER, 33)
    except FileNotFoundError:
        return None
    if not re.fullmatch(rb"[a-f0-9]{32}\n", owner) or stat.S_IMODE(OWNER.lstat().st_mode) != 0o600:
        raise PolicyError("invalid DSS shell log ownership reservation")
    return owner[:-1]


def _attribute(fd, name):
    try:
        return os.getxattr(fd, name)
    except OSError as exc:
        if exc.errno != errno.ENODATA:
            raise
        return None


def _validate_log(fd, owner, modes, *, identity=None):
    live = os.fstat(fd)
    identity = _identity() if identity is None else identity
    if (not stat.S_ISREG(live.st_mode) or live.st_nlink != 1
            or (live.st_uid, live.st_gid) != identity
            or stat.S_IMODE(live.st_mode) not in modes or _attribute(fd, _XATTR) != owner
            or _attribute(fd, _ACL) is not None
            or not os.path.samestat(live, SHELL_LOG.lstat())):
        raise PolicyError("the live DSS shell log differs from its recorded ownership or mode")
    return stat.S_IMODE(live.st_mode)


@contextmanager
def _owned_log(owner):
    if owner is None:
        raise PolicyError("the DSS shell log has no ownership reservation")
    require_root_directories(SHELL_LOG.parent)
    with os.fdopen(os.open(SHELL_LOG, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as log:
        yield log.fileno()


def prepare_shell_log(template, uid):
    """Publish a new log exclusively. A site log is never assigned an ownership tag."""
    mode = _log_mode(template)
    if uid <= 0:
        raise PolicyError("the DSS shell log requires a non-root user")
    identity = (uid, 0)
    require_root_directories(SHELL_LOG.parent)
    owner = _reservation()
    if os.path.lexists(SHELL_LOG):
        if owner is not None:
            with _owned_log(owner) as fd:
                _validate_log(fd, owner, (mode,), identity=identity)
        return
    owner = owner or token_hex(16).encode("ascii")
    with NamedTemporaryFile(prefix=".dss-shell-log-", dir=SHELL_LOG.parent, delete=False) as log:
        temporary = Path(log.name)
        try:
            fd = log.fileno()
            try:
                os.setxattr(fd, _XATTR, owner)
            except OSError as exc:
                if os.path.lexists(OWNER) or exc.errno not in (errno.ENOTSUP, errno.EPERM):
                    raise
                # A filesystem without trusted attributes can create a log but cannot exchange its mode.
                owner = None
            if _attribute(fd, _ACL) is not None:
                os.removexattr(fd, _ACL)
            os.fchown(fd, *identity)
            os.fchmod(fd, mode)
            os.fsync(fd)
            if owner is not None:
                create_if_missing(OWNER, owner + b"\n", mode=0o600)
                if _reservation() != owner:
                    raise PolicyError("the DSS shell log ownership reservation changed")
            rename_without_replace(temporary, SHELL_LOG)
            _sync_dir(SHELL_LOG.parent)
        finally:
            temporary.unlink(missing_ok=True)


def check_release(previous, offered):
    mode = _log_mode(previous)
    _log_mode(offered)
    owner = _reservation()
    with _owned_log(owner) as fd:
        _validate_log(fd, owner, (mode,))


def apply_release(previous, offered, *, forward):
    old, new = _log_mode(previous), _log_mode(offered)
    selected = new if forward else old
    owner = _reservation()
    with _owned_log(owner) as fd:
        if _validate_log(fd, owner, (old, new)) != selected:
            os.fchmod(fd, selected)
        os.fsync(fd)
        _validate_log(fd, owner, (selected,))


def verify_runtime(*, require_owned=False):
    owner = _reservation()
    if owner is not None or require_owned:
        mode = _log_mode(read_protected_file(TEMPLATE, 65536))
        with _owned_log(owner) as fd:
            _validate_log(fd, owner, (mode,))
