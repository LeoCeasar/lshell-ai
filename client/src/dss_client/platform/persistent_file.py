"""Publish a new platform policy file without clobbering an occupied path."""

import ctypes
import os
from pathlib import Path
import tempfile

from dss_client.policy.publisher import _sync_dir
from dss_client.policy.snapshot import require_root_directories


_AT_FDCWD = -100
_RENAME_NOREPLACE = 1
_RENAME_EXCHANGE = 2


def _rename(source, destination, flags):
    rename = ctypes.CDLL(None, use_errno=True).renameat2
    rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    rename.restype = ctypes.c_int
    if rename(_AT_FDCWD, os.fsencode(source), _AT_FDCWD, os.fsencode(destination), flags):
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), destination)


def rename_without_replace(source, destination):
    """Atomically publish an entry without overwriting a concurrent destination."""
    _rename(source, destination, _RENAME_NOREPLACE)


def exchange_paths(first, second):
    """Atomically exchange two existing entries on the same filesystem."""
    _rename(first, second, _RENAME_EXCHANGE)


def create_if_missing(path, content, *, mode):
    """Publish a complete file, leaving an existing file for the caller to verify."""
    require_root_directories(path.parent)
    with tempfile.NamedTemporaryFile(prefix=".dss-policy-", dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            os.fchmod(stream.fileno(), mode)
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
            try:
                rename_without_replace(temporary, path)
            except FileExistsError:
                pass
            _sync_dir(path.parent)
        finally:
            temporary.unlink(missing_ok=True)
