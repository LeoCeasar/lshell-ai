"""Verify the released systemd units expose the intended Client service boundary."""

import configparser
from pathlib import Path

import pytest


CLIENT = Path(__file__).resolve().parents[1]
UNITS = CLIENT / "security" / "systemd"


def unit(name):
    value = configparser.ConfigParser(interpolation=None, delimiters=("=",))
    with (UNITS / name).open() as stream:
        value.read_file(stream)
    return value


def test_released_units_own_the_expected_sockets_identities_and_resource_limits():
    target = unit("dss-client.target")["Unit"]
    assert {"dss-broker.service", "dss-guard.socket", "dss-http.socket"} <= set(target["Requires"].split())
    assert set(target["Wants"].split()) == {"dss-audit-rotate@root.timer", "dss-audit-rotate@dss-guard.timer"}
    for name, account, families in (
        ("broker", "root", {"AF_UNIX", "AF_INET", "AF_INET6"}),
        ("guard", "dss-guard", {"AF_UNIX"}),
        ("http", "dss-http", {"AF_UNIX", "AF_INET", "AF_INET6"}),
    ):
        service = unit(f"dss-{name}.service")
        assert service["Unit"]["PartOf"] == "dss-client.target"
        assert service["Service"]["User"] == account
        assert service["Service"]["NoNewPrivileges"] == "yes"
        assert service["Service"]["ProtectSystem"] == "strict"
        assert service["Service"]["Sockets"] == f"dss-{name}.socket"
        assert set(service["Service"]["RestrictAddressFamilies"].split()) == families
        assert all(service["Service"][option] for option in ("MemoryMax", "TasksMax", "CPUQuota"))
        if name != "broker":
            assert service["Service"]["CapabilityBoundingSet"] == ""
    broker = unit("dss-broker.socket")
    assert set(broker["Unit"]["PartOf"].split()) == {"dss-broker.service", "dss-client.target"}
    assert broker["Socket"]["ListenStream"] == "/run/dss/broker.sock"
    assert (broker["Socket"]["SocketUser"], broker["Socket"]["SocketGroup"], broker["Socket"]["SocketMode"]) == (
        "root", "devops", "0660",
    )
    guard, http = (unit(f"dss-{name}.socket")["Socket"] for name in ("guard", "http"))
    assert (guard["ListenStream"], guard["SocketGroup"], guard["SocketMode"]) == ("/run/dss/guard.sock", "devops", "0660")
    assert (http["ListenStream"], http["SocketUser"], http["SocketMode"]) == ("/run/dss/health.sock", "root", "0600")
    assert unit("dss-runtime.service")["Service"]["ExecStart"] == "/opt/dss/bin/dss-runtime-prepare"


def test_all_systemd_and_tmpfiles_assets_are_in_the_client_wheel_manifest():
    tomllib = pytest.importorskip("tomllib")
    with (CLIENT / "pyproject.toml").open("rb") as stream:
        packaging = tomllib.load(stream)
    files = packaging["tool"]["setuptools"]["data-files"]
    for folder in ("systemd", "tmpfiles"):
        assert {str(path.relative_to(CLIENT)) for path in (CLIENT / "security" / folder).iterdir()} == set(
            files[f"share/dss/{folder}"]
        )
    assert packaging["project"]["scripts"]["dss-runtime-prepare"] == "dss_client.broker.runtime:main"
