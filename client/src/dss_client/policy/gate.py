"""One durable pause and shared operation lock for all DSS policy consumers."""

from contextlib import ExitStack, contextmanager
import fcntl
import grp
import logging
import os
from pathlib import Path
import stat
from tempfile import NamedTemporaryFile
from time import monotonic, sleep

from dss_shared.canonical import canonical_bytes
from dss_shared.policy import PolicyError
from dss_shared.protocol import Response

from .platform_admission import check_admission, require_release_unheld
from .publisher import _sync_dir


CONTROL_DIRECTORY = Path("/var/lib/dss/control")
RUNTIME_GROUP = "dss-runtime"
_LOG = logging.getLogger(__name__)


class PublicationPaused(PolicyError):
    """The admission gate is paused or its integrity cannot be established."""


def standalone_admission_ticket(generation, digest):
    return canonical_bytes({"mode": "standalone", "generation": generation, "manifest_digest": digest})


class PublicationGate:
    def __init__(self, directory=CONTROL_DIRECTORY, *, owner=0, operation_group=None):
        self.directory = Path(directory)
        self.owner = owner
        self.operation_group = operation_group
        if not self.directory.is_absolute() or ".." in self.directory.parts:
            raise PolicyError("control directory must be absolute and normalized")

    @property
    def marker(self):
        return self.directory / "paused"

    @property
    def receipt(self):
        return self.directory / "released"

    @property
    def _release_fence(self):
        return self.directory / "release-in-progress"

    def _require_directory(self, path):
        for current in (path, *path.parents):
            info = current.lstat()
            sticky_system = current != self.directory and info.st_uid == 0 and info.st_mode & stat.S_ISVTX
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, self.owner)
                    or (info.st_mode & 0o022 and not sticky_system)
                    or (current == self.directory and info.st_uid != self.owner)):
                raise PolicyError("unprotected publication control directory")

    def _check_file(self, info):
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != self.owner
                or info.st_nlink != 1 or info.st_mode & 0o022):
            raise PolicyError("unprotected publication control file")

    def _runtime_gid(self):
        try:
            return grp.getgrnam(RUNTIME_GROUP).gr_gid if self.operation_group is None else self.operation_group
        except KeyError as exc:
            raise PolicyError("DSS runtime group is missing") from exc

    def _check_lock(self, name, info):
        self._check_file(info)
        if name == "operation.lock" and (info.st_gid != self._runtime_gid() or info.st_mode & 0o777 != 0o640):
            raise PolicyError("operation lock is accessible to unexpected accounts")
        if name in (".initialize.lock", "publish.lock") and info.st_mode & 0o777 != 0o600:
            raise PolicyError("publication writer lock is accessible to unexpected accounts")

    def initialize(self):
        """Provision stable lock inodes. Existing files are never replaced."""
        self._require_directory(self.directory.parent)
        self.directory.mkdir(mode=0o755, exist_ok=True)
        self._require_directory(self.directory)
        name = ".initialize.lock"
        fd = os.open(self.directory / name, os.O_RDONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            self._check_lock(name, os.fstat(fd))
            self._exclusive(fd, 5, "another publication initialization is running")
            for name, mode in (("operation.lock", 0o640), ("publish.lock", 0o600)):
                path = self.directory / name
                if self._present(path):
                    with self._file(name):
                        continue
                with NamedTemporaryFile(prefix=".lock-", dir=self.directory, delete=False) as stream:
                    temporary = Path(stream.name)
                    try:
                        if name == "operation.lock":
                            os.fchown(stream.fileno(), -1, self._runtime_gid())
                        os.fchmod(stream.fileno(), mode)
                        os.fsync(stream.fileno())
                        os.replace(temporary, path)
                    finally:
                        temporary.unlink(missing_ok=True)
            _sync_dir(self.directory)
        finally:
            os.close(fd)
        _sync_dir(self.directory.parent)

    @contextmanager
    def _file(self, name):
        self._require_directory(self.directory)
        fd = os.open(self.directory / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            self._check_lock(name, os.fstat(fd))
            yield fd
        finally:
            os.close(fd)

    @staticmethod
    def _exclusive(fd, timeout, message):
        deadline = monotonic() + timeout
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return
            except BlockingIOError:
                remaining = deadline - monotonic()
                if remaining <= 0:
                    raise PolicyError(message) from None
                sleep(min(0.02, remaining))

    @contextmanager
    def writer(self, *, timeout=0, allow_release_maintenance=False):
        with self._file("publish.lock") as fd:
            self._exclusive(fd, timeout, "another policy publication is running")
            if self.directory == CONTROL_DIRECTORY and not allow_release_maintenance:
                require_release_unheld(self.directory)
            yield

    def pause(self, *, ticket=b""):
        self._require_directory(self.directory)
        if not isinstance(ticket, bytes) or len(ticket) > 512:
            raise PolicyError("invalid publication pause ticket")
        self._write_ticket(self.marker, ticket)

    def _write_ticket(self, path, ticket):
        if self._present(path):
            self._check_file(path.lstat())
        with NamedTemporaryFile(prefix=".pause-", dir=self.directory, delete=False) as stream:
            temporary = Path(stream.name)
            try:
                stream.write(ticket)
                stream.flush()
                os.fsync(stream.fileno())
                os.replace(temporary, path)
                _sync_dir(self.directory)
            finally:
                temporary.unlink(missing_ok=True)

    def _read_ticket(self, path):
        self._require_directory(self.directory)
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            self._check_file(os.fstat(stream.fileno()))
            payload = stream.read(513)
        if len(payload) > 512:
            raise PolicyError("invalid publication admission ticket")
        return payload

    def pause_ticket(self):
        try:
            return self._read_ticket(self.marker)
        except FileNotFoundError:
            if not self._present(self._release_fence):
                raise
            return self._read_ticket(self.receipt)

    def release_ticket(self):
        if self._present(self._release_fence):
            raise FileNotFoundError("publication admission is still fenced")
        return self._read_ticket(self.receipt)

    @staticmethod
    def _present(path):
        try:
            path.lstat()
        except FileNotFoundError:
            return False
        return True

    def is_paused(self):
        return self._present(self.marker) or self._present(self._release_fence)

    def verify_operation_lock(self):
        with self._file("operation.lock"):
            pass

    def resume(self):
        """Call only while holding the writer and drained operation locks."""
        self.pause_ticket()
        if not self._present(self._release_fence):
            self._write_ticket(self._release_fence, b"")
        else:
            self._check_file(self._release_fence.lstat())
        if self._present(self.marker):
            if self._present(self.receipt):
                self._check_file(self.receipt.lstat())
            os.replace(self.marker, self.receipt)
        # SSH and socket entrypoints stay closed until the receipt is durable.
        _sync_dir(self.directory)
        self._release_fence.unlink()
        try:
            _sync_dir(self.directory)
        except OSError:
            # Reappearing after a restart can only restore the fence for the verified generation.
            _LOG.warning("publication admitted with durable receipt, but fence removal could not be synced")

    @contextmanager
    def drain(self, *, timeout):
        if not self.is_paused():
            raise PolicyError("operations must be paused before they are drained")
        with self._file("operation.lock") as fd:
            self._exclusive(fd, timeout, "policy operations did not drain")
            yield

    def pause_if_idle(self, idle, *, ticket):
        """Establish a pause with the writer held, after fencing operation admission."""
        with self._file("operation.lock") as fd:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return False
            self._check_unpaused()
            if not idle():
                return False
            self.pause(ticket=ticket)
            return True

    @contextmanager
    def operation(self, *, allow_probe=False):
        with self._file_for_operation() as fd:
            try:
                fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
                self._check_unpaused(allow_probe=allow_probe)
            except OSError as exc:
                raise PublicationPaused("publication gate is unavailable") from exc
            yield

    def _check_unpaused(self, *, allow_probe=False):
        if self.is_paused():
            raise PublicationPaused("policy operations are paused")
        if self.directory == CONTROL_DIRECTORY:
            try:
                check_admission(self.directory, allow_probe=allow_probe)
            except (OSError, PolicyError) as exc:
                raise PublicationPaused("Client platform admission is unavailable") from exc

    def admit_shell(self, *, allow_probe=False):
        """An unprivileged shell is revoked by UID, without owning a drain lock."""
        self._require_directory(self.directory)
        name = "operation.lock"
        self._check_lock(name, (self.directory / name).lstat())
        self._check_unpaused(allow_probe=allow_probe)

    @contextmanager
    def _file_for_operation(self):
        with ExitStack() as stack:
            try:
                fd = stack.enter_context(self._file("operation.lock"))
            except (OSError, PolicyError) as exc:
                raise PublicationPaused("publication gate is unavailable") from exc
            yield fd

    def protect(self, dispatch, *, allow_status_probe=False):
        def guarded(peer, request):
            try:
                with self.operation(allow_probe=allow_status_probe and request.operation == "client.status"):
                    return dispatch(peer, request)
            except PublicationPaused:
                return Response("error", "POLICY_PAUSED")
        return guarded
