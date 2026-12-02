"""Require an enforce-mode AppArmor label at the real DSS login entry."""

from pathlib import Path
import hashlib

import pytest

from dss_shared.policy import PolicyError


@pytest.mark.parametrize("label", [
    None, b"unconfined\n", b"dss-login (complain)\n", b"other (enforce)\n",
    b"dss-login//child (enforce)\n", b"dss-login (enforce)\nother (enforce)\n",
    b"dss-login (enforce)" + b"x" * 150,
])
def test_session_requires_the_exact_enforcing_kernel_label(tmp_path, monkeypatch, label):
    from dss_client.platform import session_apparmor as apparmor

    attribute = tmp_path / "current"
    if label is not None:
        attribute.write_bytes(label)
    monkeypatch.setattr(apparmor, "CURRENT_LABEL", attribute)
    with pytest.raises((PolicyError, OSError)):
        apparmor.require_session_profile()


def test_session_accepts_the_expected_enforce_label(tmp_path, monkeypatch):
    from dss_client.platform import session_apparmor as apparmor

    attribute = tmp_path / "current"
    attribute.write_bytes(b"dss-login (enforce)\n")
    monkeypatch.setattr(apparmor, "CURRENT_LABEL", attribute)
    apparmor.require_session_profile()


def test_packaged_login_script_starts_python_in_isolation():
    location = Path(__file__).resolve().parents[1] / "security/login/dss-shell"
    assert location.read_bytes().splitlines()[0] == b"#!/opt/dss/bin/python -IB"


def test_live_profile_requires_both_mode_and_compiled_policy_digest(tmp_path, monkeypatch):
    from dss_client.platform import kernel_apparmor as apparmor

    monkeypatch.setattr(apparmor, "LIVE_PROFILES", tmp_path)
    assert apparmor.live_profile() is None
    profile = tmp_path / "dss-login.12"
    profile.mkdir()
    (profile / "name").write_bytes(b"dss-login\n")
    (profile / "mode").write_bytes(b"enforce\n")
    (profile / "raw_sha256").write_bytes(b"f" * 64 + b"\n")
    assert apparmor.live_profile() == ("enforce", "f" * 64)
    (profile / "mode").write_bytes(b"complain\n")
    assert apparmor.live_profile() == ("complain", "f" * 64)
    (profile / "raw_sha256").write_bytes(b"wrong digest\n")
    with pytest.raises(PolicyError, match="digest"):
        apparmor.live_profile()


def test_jammy_checks_the_exact_kernel_policy_bytes(tmp_path, monkeypatch):
    from dss_client.platform import kernel_apparmor as apparmor

    monkeypatch.setattr(apparmor, "LIVE_PROFILES", tmp_path)
    profile = tmp_path / "dss-login.12"
    profile.mkdir()
    (profile / "name").write_bytes(b"dss-login\n")
    (profile / "mode").write_bytes(b"enforce\n")
    (profile / "raw_data").write_bytes(b"compiled policy")
    (profile / "raw_sha1").write_bytes(b"0" * 40 + b"\n")
    monkeypatch.setattr(apparmor, "_jammy", lambda: True)
    assert apparmor.live_profile() == ("enforce", hashlib.sha256(b"compiled policy").hexdigest())
    (profile / "raw_data").write_bytes(b"")
    with pytest.raises(PolicyError, match="policy bytes"):
        apparmor.live_profile()
