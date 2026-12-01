"""Private, date-partitioned local execution records."""

from collections.abc import Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
import fcntl
import os
from pathlib import Path
import re
import stat
from time import monotonic, sleep
import uuid

from dss_shared.canonical import canonical_bytes
from dss_shared.policy import PolicyError

from .redaction import Redactor


EXECUTION_LOG = Path("/var/log/dss/broker")
GUARD_EXECUTION_LOG = Path("/var/log/dss/guard")
_PARTITION = re.compile(r"([0-9]{4}-[0-9]{2}-[0-9]{2})\.jsonl")
_MAX_RECORD_BYTES = 13 * 1024 * 1024


@dataclass(frozen=True)
class ExecutionEvent:
    uid: int
    pid: int | None
    generation: int
    backend: str
    operation: str
    parameters: Mapping
    argv: tuple[str, ...]
    exit_code: int | None
    stdout: str
    stderr: str
    truncated: bool = False
    timed_out: bool = False
    request_id: str | None = None
    executor_uid: int | None = None
    fields: Mapping = field(default_factory=dict)
    error_code: str | None = None
    phase: str = "result"


def _private_file(info, owner):
    return (
        stat.S_ISREG(info.st_mode) and info.st_uid == owner
        and not info.st_mode & 0o077 and info.st_nlink == 1
    )


def _write_line(fd, payload):
    last = os.lseek(fd, 0, os.SEEK_END)
    remaining = memoryview(payload)
    try:
        while remaining:
            count = os.write(fd, remaining)
            if not count:
                raise OSError("zero length write to execution log")
            remaining = remaining[count:]
        os.fsync(fd)
    except OSError:
        try:
            os.ftruncate(fd, last)
        except OSError:
            pass
        raise


class ExecutionLog:
    """The service owning the private directory is the only writer."""

    def __init__(self, directory: Path = EXECUTION_LOG, *, clock=None, redactor=None, lock_timeout=1):
        if type(lock_timeout) not in (int, float) or not 0 < lock_timeout <= 2:
            raise ValueError("invalid execution log lock timeout")
        self.directory = Path(directory)
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.redactor = redactor or Redactor()
        self.lock_timeout = lock_timeout

    def _now(self):
        clock = self.clock()
        if clock.utcoffset() is None:
            raise PolicyError("execution log clock must include its time zone")
        return clock.astimezone(timezone.utc)

    def _directory_fd(self):
        if not self.directory.is_absolute() or ".." in self.directory.parts:
            raise PolicyError("execution log requires an absolute protected directory")
        presented = self.directory.lstat()
        if not stat.S_ISDIR(presented.st_mode):
            raise PolicyError("execution log directory cannot be a symlink")
        path = self.directory.resolve(strict=True)
        owner = os.geteuid()
        for ancestor in path.parents:
            info = ancestor.lstat()
            system_sticky = info.st_uid == 0 and info.st_mode & stat.S_ISVTX
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, owner)
                    or (info.st_mode & 0o022 and not system_sticky)):
                raise PolicyError("execution log has an unprotected ancestor")
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        info = os.fstat(fd)
        if info.st_uid != owner or info.st_mode & 0o077:
            os.close(fd)
            raise PolicyError("execution log directory must be private to its writer")
        return fd

    @staticmethod
    @contextmanager
    def _file(directory, name):
        fd = os.open(
            name, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
            0o600, dir_fd=directory,
        )
        try:
            if not _private_file(os.fstat(fd), os.geteuid()):
                raise PolicyError("execution log file must be private and regular")
            yield fd
        finally:
            os.close(fd)

    @contextmanager
    def _locked(self):
        directory = self._directory_fd()
        try:
            with self._file(directory, ".writer.lock") as lock:
                deadline = monotonic() + self.lock_timeout
                while True:
                    try:
                        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except BlockingIOError:
                        left = deadline - monotonic()
                        if left <= 0:
                            raise TimeoutError("execution log is busy") from None
                        sleep(min(left, 0.01))
                yield directory
        finally:
            os.close(directory)

    @staticmethod
    def _rotate_locked(directory, current):
        cutoff = current - timedelta(days=29)
        for name in os.listdir(directory):
            match = _PARTITION.fullmatch(name)
            if match is None:
                continue
            try:
                day = date.fromisoformat(match[1])
            except ValueError:
                continue
            if day < cutoff:
                status = os.stat(name, dir_fd=directory, follow_symlinks=False)
                if _private_file(status, os.geteuid()):
                    os.unlink(name, dir_fd=directory)

    def rotate(self):
        with self._locked() as directory:
            self._rotate_locked(directory, self._now().date())
            os.fsync(directory)

    def append(self, event: ExecutionEvent):
        when = self._now()
        stdout, stderr, clipped = self.redactor.streams(event.stdout, event.stderr)
        result = {
            "version": 1, "event_id": uuid.uuid4().hex,
            "time": when.isoformat(timespec="seconds").replace("+00:00", "Z"),
            "uid": event.uid, "source": {"kind": "local_peer", "pid": event.pid},
            "generation": event.generation, "backend": event.backend, "operation": event.operation,
            "parameters": self.redactor.value(event.parameters), "argv": self.redactor.argv(event.argv),
            "executor_uid": event.executor_uid,
            "result": self.redactor.value(event.fields),
            "error_code": event.error_code,
            "request_id": event.request_id, "exit_code": event.exit_code, "stdout": stdout,
            "stderr": stderr, "truncated": event.truncated or clipped, "timed_out": event.timed_out,
            "phase": event.phase,
        }
        payload = canonical_bytes(result) + b"\n"
        if len(payload) > _MAX_RECORD_BYTES:
            raise PolicyError("execution record exceeds byte limit")
        with self._locked() as directory:
            self._rotate_locked(directory, when.date())
            with self._file(directory, f"{when.date()}.jsonl") as fd:
                _write_line(fd, payload)
            os.fsync(directory)
        return result
