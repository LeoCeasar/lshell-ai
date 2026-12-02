"""Verify the isolated profiles used by the native request and execution service."""

from pathlib import Path
import re

from dss_shared.policy import PolicyError

from dss_client.shell.native_command import PROFILE

from .kernel_apparmor import _compile, _expected, _jammy, _parse, _require_live, live_profile, profile_source
from .session_apparmor import REQUEST_PROFILE


PROFILES = (REQUEST_PROFILE, PROFILE)
ASSETS = Path("/opt/dss/share/dss/apparmor")


def verified_profiles(*, load=False):
    verified = {}
    preamble = b"abi <abi/3.0>,\n" if _jammy() else b"abi <abi/4.0>,\n"
    for name in PROFILES:
        source = profile_source(ASSETS / name)
        if (not source.startswith(preamble) or re.search(rb"\binclude\b", source)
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
