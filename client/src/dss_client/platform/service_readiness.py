"""Verify the identities and permissions of the five live Client sockets."""

import grp
from pathlib import Path
import pwd
import stat
import subprocess
import sys
from time import monotonic, sleep

from dss_shared.policy import PolicyError
from dss_shared.protocol import Request, Response

from dss_client.broker.transport import request_once
from dss_client.policy.snapshot import require_root_directories


RUNTIME = Path("/run/dss")
_SOCKETS = (
    ("broker.sock", "devops", 0o660), ("guard.sock", "devops", 0o660),
    ("admin.sock", "root", 0o600), ("health.sock", "root", 0o600),
    ("guard-policy.sock", "dss-runtime", 0o660),
)
_PROBE_AS_ACCOUNT = """
import sys
from pathlib import Path
from dss_client.platform.service_readiness import _require_paused
from dss_client.platform.session_network import restrict_session_network

restrict_session_network()
for path in sys.argv[1:]:
    _require_paused(Path(path))
"""


def verify_socket_modes():
    require_root_directories(RUNTIME)
    deadline = monotonic() + 8
    while not all((RUNTIME / name).exists() for name, _, _ in _SOCKETS):
        if monotonic() >= deadline:
            raise PolicyError("Client service sockets did not become ready")
        sleep(0.05)
    for name, group, mode in _SOCKETS:
        info = (RUNTIME / name).lstat()
        if (not stat.S_ISSOCK(info.st_mode)
                or (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (0, grp.getgrnam(group).gr_gid, mode)):
            raise PolicyError(f"Client service socket has an unexpected identity or mode: {name}")


def _require_paused(path):
    # This operation is unregistered and ineligible for provisional admission.
    try:
        reply = request_once(path, Request("client.readiness", {}), timeout=4)
    except (OSError, ValueError) as error:
        raise PolicyError(f"Client socket {path.name} did not reply: {error}") from error
    if reply != Response("error", "POLICY_PAUSED"):
        raise PolicyError(f"Client socket {path.name} did not enforce closed admission")


def verify_closed_sockets():
    """Verify every worker responds to the authenticated peer and denies admission."""
    for name in ("admin.sock", "health.sock"):
        _require_paused(RUNTIME / name)
    roles = (("devops", (), "broker.sock", "guard.sock"),
             ("dss-guard", (grp.getgrnam("dss-runtime").gr_gid,), "guard-policy.sock"))
    for user, groups, *endpoints in roles:
        account = pwd.getpwnam(user)
        result = subprocess.run(
            [sys.executable, "-I", "-B", "-c", _PROBE_AS_ACCOUNT, *(RUNTIME / name for name in endpoints)],
            user=account.pw_uid, group=account.pw_gid, extra_groups=groups,
            capture_output=True, text=True, timeout=12,
        )
        if result.returncode:
            raise PolicyError(f"Client socket readiness failed for {user}: {result.stderr.strip()}")
