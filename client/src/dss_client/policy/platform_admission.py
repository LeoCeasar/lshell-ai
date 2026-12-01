"""The installed Client requires a protected admission receipt from this boot."""

from hashlib import sha256
from pathlib import Path
import re
from secrets import token_hex

from dss_shared.policy import PolicyError

from .snapshot import boot_clock, read_protected_file


REQUIREMENT = "platform-required"
ACTIVATED = "platform-activated"
HOLD = "platform-hold"
RELEASE_HOLD = "platform-release-hold"
INSTALLED_RELEASE = Path("/opt/dss/.dss-release")
BOOT_RECEIPT = Path("/run/dss/platform-admission")
PROBE_COMMAND = "/opt/dss/bin/dssctl status"
_PROBE = re.compile(rb"probe:([0-9a-f]{64}):([1-9][0-9]{0,9}):([0-9]{1,20}):([0-9]{1,20})\n")
_PROBE_LIFETIME_MS = 90_000


def _present(path):
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    return True


def requirement(directory):
    data = read_protected_file(directory / REQUIREMENT, 33)
    if not re.fullmatch(rb"[0-9a-f]{32}\n", data):
        raise PolicyError("invalid DSS platform installation identity")
    return data


def prepare_requirement(directory):
    from dss_client.platform.persistent_file import create_if_missing

    create_if_missing(directory / REQUIREMENT, (token_hex(16) + "\n").encode("ascii"), mode=0o644)
    requirement(directory)


def expected_receipt(installation):
    boot_id, _ = boot_clock()
    return sha256(installation + boot_id.encode("ascii")).hexdigest().encode("ascii") + b"\n"


def _start_time(pid):
    with (Path("/proc") / str(pid) / "stat").open("rb") as stream:
        _, delimiter, tail = stream.read(2048).rpartition(b") ")
    fields = tail.split()
    if not delimiter or len(fields) < 20 or fields[0] in (b"Z", b"X", b"x"):
        raise PolicyError("Client activation probe process is unavailable")
    return int(fields[19])


def probe_receipt(installation, *, pid):
    fingerprint = expected_receipt(installation).rstrip(b"\n")
    _, now = boot_clock()
    return b"probe:%s:%d:%d:%d\n" % (fingerprint, pid, _start_time(pid), now + _PROBE_LIFETIME_MS)


def require_unheld(directory):
    if _present(directory / HOLD):
        raise PolicyError("Client platform admission is held")
    require_release_unheld(directory)


def require_release_unheld(directory):
    if _present(directory / RELEASE_HOLD):
        raise PolicyError("Client platform admission is held for release maintenance")


def check_admission(directory, *, allow_probe=False):
    """Consult the extra gate for deployments managed by the Client installer."""
    require_unheld(directory)
    try:
        installation = requirement(directory)
    except FileNotFoundError:
        if _present(INSTALLED_RELEASE) or _present(directory / ACTIVATED):
            raise PolicyError("the installed Client lacks its platform admission requirement") from None
        return
    receipt = read_protected_file(BOOT_RECEIPT, 160)
    expected = expected_receipt(installation)
    if receipt == expected:
        verify_activation(directory, installation)
        return
    probe = _PROBE.fullmatch(receipt) if allow_probe else None
    if probe is not None:
        fingerprint, pid, started, deadline = probe.groups()
        _, now = boot_clock()
        if (fingerprint + b"\n" == expected and 0 < int(deadline) - now <= _PROBE_LIFETIME_MS
                and _start_time(int(pid)) == int(started)):
            return
    raise PolicyError("the verified Client platform admission does not belong to this boot")


def verify_activation(directory, installation):
    require_unheld(directory)
    try:
        committed = read_protected_file(directory / ACTIVATED, 33)
    except FileNotFoundError as exc:
        raise PolicyError("Client formal activation has not been committed") from exc
    if committed != installation:
        raise PolicyError("Client formal activation belongs to a different installation")
