"""Enforce the scope of optional diagnostics shipped as systemd units."""

from pathlib import Path

import pytest


UNIT = (b"[Unit]\nDescription=DSS diagnostic\n[Service]\nType=oneshot\n"
        b"ExecStart=/opt/dss/bin/dss-network --check\nNoNewPrivileges=yes\n")


@pytest.mark.parametrize("asset", [
    UNIT.replace(b"--check", b"--install"),
    UNIT.replace(b"dss-network --check", b"python /tmp/command"),
    UNIT.replace(b"--check", b"--check ; /usr/bin/true"),
    UNIT.replace(b"NoNewPrivileges=yes", b"NoNewPrivileges=no"),
    UNIT.replace(b"Description=DSS diagnostic", b"OnFailure=ssh.service"),
    UNIT + b"[Install]\nWantedBy=multi-user.target\n",
])
def test_optional_unit_rejects_commands_or_activation_beyond_the_diagnostic(asset, monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "deploy"))
    from extra_units import verify_extra_unit

    verify_extra_unit(UNIT)
    with pytest.raises(ValueError, match="optional Client service"):
        verify_extra_unit(asset)
