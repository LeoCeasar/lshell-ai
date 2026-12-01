"""Keep IP sockets out of the login shell and its descendants."""

import ctypes
import errno
import os
import socket
import stat
import sys

from dss_shared.policy import PolicyError


# libseccomp's public C ABI. It resolves syscall numbers for the running architecture.
_ALLOW = 0x7FFF0000
_DENY = 0x00050000 | errno.EPERM
_KILL_PROCESS = 0x80000000
_BAD_ARCH, _NO_NEW_PRIVS, _THREAD_SYNC = 2, 3, 4
_NOT_EQUAL = 1


class _Argument(ctypes.Structure):
    _fields_ = [("arg", ctypes.c_uint), ("op", ctypes.c_int),
                ("datum_a", ctypes.c_uint64), ("datum_b", ctypes.c_uint64)]


def _libseccomp():
    api = ctypes.CDLL("libseccomp.so.2")
    context, integer, unsigned = ctypes.c_void_p, ctypes.c_int, ctypes.c_uint
    signatures = {
        "seccomp_init": (context, (unsigned,)),
        "seccomp_release": (None, (context,)),
        "seccomp_attr_set": (integer, (context, integer, unsigned)),
        "seccomp_syscall_resolve_name": (integer, (ctypes.c_char_p,)),
        "seccomp_rule_add_array": (integer, (context, unsigned, integer, unsigned, ctypes.POINTER(_Argument))),
        "seccomp_load": (integer, (context,)),
    }
    for name, (result, args) in signatures.items():
        function = getattr(api, name)
        function.restype = result
        function.argtypes = args
    return api


def _prepare_descriptors():
    for fd in (0, 1, 2):
        if stat.S_ISSOCK(os.fstat(fd).st_mode):
            raise PolicyError("DSS login has an unexpected socket on a standard descriptor")
    with os.scandir("/proc/self/fd") as descriptors:
        extras = [int(item.name) for item in descriptors if int(item.name) > 2]
    for fd in extras:
        try:
            os.set_inheritable(fd, False)
        except OSError as exc:
            if exc.errno != errno.EBADF:
                raise


def restrict_session_network():
    """Apply an inherited filter immediately before crossing the shell exec boundary."""
    if sys.platform != "linux":
        raise PolicyError("DSS login confinement requires Linux seccomp")
    _prepare_descriptors()
    try:
        api = _libseccomp()
    except (AttributeError, OSError) as exc:
        raise PolicyError("DSS login requires libseccomp.so.2") from exc
    ctx = api.seccomp_init(_ALLOW)
    if not ctx:
        raise PolicyError("could not initialize DSS login confinement")
    try:
        for attr, value in ((_BAD_ARCH, _KILL_PROCESS), (_NO_NEW_PRIVS, 1), (_THREAD_SYNC, 1)):
            if api.seccomp_attr_set(ctx, attr, value):
                raise PolicyError("could not set DSS login seccomp attributes")
        unix_only = _Argument(0, _NOT_EQUAL, socket.AF_UNIX, 0)
        for name in (b"socket", b"socketpair", b"io_uring_setup", b"io_uring_enter", b"io_uring_register",
                     b"recvmsg", b"recvmmsg", b"pidfd_getfd"):
            syscall = api.seccomp_syscall_resolve_name(name)
            comparison = unix_only if name in (b"socket", b"socketpair") else None
            if syscall < 0 or api.seccomp_rule_add_array(ctx, _DENY, syscall, int(comparison is not None), comparison):
                raise PolicyError(f"could not configure DSS login seccomp rule for {name.decode('ascii')}")
        if api.seccomp_load(ctx):
            raise PolicyError("could not load DSS login seccomp rules")
    finally:
        api.seccomp_release(ctx)
