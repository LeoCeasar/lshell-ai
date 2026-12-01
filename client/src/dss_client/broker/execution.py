"""Shared operation slots for Broker and Guard processes on the same host."""

from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import pwd
import stat

from dss_shared.policy import PolicyError

from dss_client.policy.snapshot import require_root_directories


class OperationBusy(PolicyError):
    """The configured number of live operations has been reached."""


class OperationSlots:
    def __init__(self, directory: Path, *, group: int, count: int = 3):
        if type(count) is not int or not 1 <= count <= 32:
            raise ValueError("invalid local operation count")
        if type(group) is not int or not 0 < group < (1 << 32) - 1:
            raise ValueError("invalid operation slot group")
        self.directory = Path(directory)
        self.group = group
        self.count = count

    @classmethod
    def for_uid(cls, uid: int):
        if type(uid) is not int or not 0 <= uid < (1 << 32) - 1:
            raise ValueError("invalid operation slot UID")
        return cls(Path("/run/dss/operation-slots") / str(uid), group=pwd.getpwuid(uid).pw_gid)

    @contextmanager
    def hold(self):
        require_root_directories(self.directory)
        directory_info = self.directory.lstat()
        if directory_info.st_gid != self.group or directory_info.st_mode & 0o027:
            raise PolicyError("operation slot directory must be private to the DSS user group")
        for index in range(self.count):
            fd = os.open(
                self.directory / f"slot-{index}",
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
            )
            try:
                info = os.fstat(fd)
                if (
                    not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != self.group
                    or info.st_mode & 0o027
                    or info.st_nlink != 1
                ):
                    raise PolicyError("operation slot is not protected")
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    continue
                yield
                return
            finally:
                os.close(fd)
        raise OperationBusy("local operation limit reached")
