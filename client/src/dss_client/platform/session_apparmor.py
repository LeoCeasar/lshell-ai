"""Verify the kernel confinement inherited from the DSS login executable."""

from pathlib import Path

from dss_shared.policy import PolicyError


PROFILE_NAME = "dss-login"
REQUEST_PROFILE = "dss-native-request"
CURRENT_LABEL = Path("/proc/self/attr/apparmor/current")


def require_session_profile(profile=PROFILE_NAME):
    """Only the designated, enforcing profile can run the DSS login shell."""
    expected = f"{profile} (enforce)\n".encode("ascii")
    with CURRENT_LABEL.open("rb") as label:
        if label.read(len(expected) + 1) != expected:
            raise PolicyError("DSS login is not confined by its enforcing AppArmor profile")
