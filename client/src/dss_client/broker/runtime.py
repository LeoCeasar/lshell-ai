"""Prepare the shared boot-local operation slots before service activation."""

from contextlib import contextmanager
import fcntl
import grp
import os
from pathlib import Path
import pwd
import stat
import sys
from tempfile import TemporaryDirectory

from dss_shared.policy import PolicyError

from dss_client.policy.gate import RUNTIME_GROUP
from dss_client.policy.snapshot import require_root_directories
from dss_client.shell.sessions import require_dedicated_uid
from .execution import OperationSlots
from .socket_server import USER_SOCKET


def _directory(path, *, group, mode):
    require_root_directories(path.parent)
    if not os.path.lexists(path):
        with TemporaryDirectory(prefix=".runtime-", dir=path.parent) as area:
            candidate = Path(area) / "directory"
            candidate.mkdir(mode=0o700)
            os.chown(candidate, 0, group, follow_symlinks=False)
            candidate.chmod(mode)
            candidate.rename(path)
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_gid != group
            or stat.S_IMODE(info.st_mode) != mode):
        raise PolicyError(f"unprotected operation directory: {path}")


def _slot(path, group):
    if not os.path.lexists(path):
        with TemporaryDirectory(prefix=".runtime-", dir=path.parent) as area:
            candidate = Path(area) / "slot"
            with candidate.open("xb") as stream:
                os.fchown(stream.fileno(), 0, group)
                os.fchmod(stream.fileno(), 0o640)
            candidate.rename(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != group
                or stat.S_IMODE(info.st_mode) != 0o640 or info.st_nlink != 1 or info.st_size != 0):
            raise PolicyError(f"unprotected operation slot: {path}")
    finally:
        os.close(fd)


@contextmanager
def _runtime_lock(path):
    fd = os.open(path, os.O_CREAT | os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600:
            raise PolicyError("runtime setup lock is not protected")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def prepare_slots(account):
    if os.getuid() != 0 or os.geteuid() != 0 or account.pw_uid <= 0 or account.pw_gid <= 0:
        raise PolicyError("DSS runtime setup requires root and a dedicated account")
    require_dedicated_uid(account)
    # Use the same group, location and slot count as the consumers.
    slots = OperationSlots.for_uid(account.pw_uid)
    directory = USER_SOCKET.parent
    require_root_directories(directory)
    with _runtime_lock(directory / "runtime-prepare.lock"):
        _directory(slots.directory.parent, group=0, mode=0o755)
        _directory(slots.directory, group=slots.group, mode=0o750)
        for index in range(slots.count):
            _slot(slots.directory / f"slot-{index}", slots.group)


def _service_accounts():
    accounts = [pwd.getpwnam(name) for name in ("devops", "dss-guard", "dss-http")]
    primary = {}
    for account in accounts:
        require_dedicated_uid(account)
        if (account.pw_uid <= 0 or account.pw_gid <= 0 or account.pw_gid in primary
                or grp.getgrnam(account.pw_name).gr_gid != account.pw_gid):
            raise PolicyError("DSS service accounts require separate non-root identities and primary groups")
        primary[account.pw_gid] = account.pw_name
    runtime = grp.getgrnam(RUNTIME_GROUP)
    if runtime.gr_gid <= 0 or runtime.gr_gid in primary:
        raise PolicyError("DSS runtime group is not dedicated to its services")
    names = {**primary, runtime.gr_gid: RUNTIME_GROUP}
    members = {gid: {name} for gid, name in primary.items()}
    members[accounts[0].pw_gid].add("dss-guard")
    members[runtime.gr_gid] = {"dss-guard", "dss-http"}
    for group in grp.getgrall():
        if group.gr_gid in names and (names[group.gr_gid] != group.gr_name or set(group.gr_mem) - members[group.gr_gid]):
            raise PolicyError("a protected DSS group has an alias or unexpected members")
    for account in pwd.getpwall():
        gid = account.pw_gid
        if gid in names and primary.get(gid) != account.pw_name:
            raise PolicyError("a protected DSS group is shared as a primary group")
        for supplemental in os.getgrouplist(account.pw_name, gid):
            if supplemental in members and account.pw_name not in members[supplemental]:
                raise PolicyError("a protected DSS group is accessible to another account")
    return accounts[0]


def main():
    try:
        prepare_slots(_service_accounts())
    except (KeyError, OSError, PolicyError) as error:
        print(f"dss-runtime-prepare: {error}", file=sys.stderr)
        return 1
    return 0
