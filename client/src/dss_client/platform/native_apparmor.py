"""Verify the isolated profiles used by the native request and execution service."""

from pathlib import Path
import re

from dss_shared.policy import PolicyError

from dss_client.policy.snapshot import read_protected_file
from dss_client.shell.native_command import PROFILE

from .kernel_apparmor import _compile, _expected, _parse, _require_live, live_profile
from .session_apparmor import REQUEST_PROFILE


PROFILES = (REQUEST_PROFILE, PROFILE)
ASSETS = Path("/opt/dss/share/dss/apparmor")


def verified_profiles(*, load=False):
    verified = {}
    for name in PROFILES:
        source = read_protected_file(ASSETS / name, 16384)
        if (not source.startswith(b"abi <abi/4.0>,\n") or re.search(rb"\binclude\b", source)
                or _parse("-Q", "-N", content=source).splitlines() != [name.encode("ascii")]):
            raise PolicyError("native AppArmor asset is outside the release profile scope")
        compiled = _compile(source)
        expected = _expected(compiled)
        current = live_profile(name)
        if current is None and load:
            _parse("-a", "-B", content=compiled)
        _require_live(live_profile(name), expected)
        verified[name] = expected
    return verified
