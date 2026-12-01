"""Uninstall only the installed DSS service set and preserve recovery data."""

import importlib
from pathlib import Path

import pytest


@pytest.fixture
def uninstaller(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "deploy"))
    assert importlib.util.find_spec("uninstall"), "the Client uninstaller is missing"
    return importlib.import_module("uninstall")


@pytest.mark.parametrize("change", [
    {"DropInPaths": "/etc/systemd/system/dss-broker.service.d/site.conf"},
    {"Names": "dss-broker.service ssh.service"},
    {"RequiredBy": "dss-client.target ssh.service"},
    {"UpheldBy": "site-always-on.target"},
    {"TriggeredBy": "site-watch.path"},
    {"NeedDaemonReload": "yes"},
])
def test_rejects_a_product_service_with_site_control_before_stopping(uninstaller, tmp_path, change):
    units = tmp_path / "units"
    units.mkdir()
    name = "dss-broker.service"
    current = {
        "Id": name, "Names": name, "LoadState": "loaded", "FragmentPath": str(units / name),
        "ActiveState": "active", "ControlPID": "0", "MainPID": "42", "NeedDaemonReload": "no",
        "RequiredBy": "dss-client.target",
    }
    uninstaller.verify_unit(name, units / name, current, stopped=False)
    with pytest.raises(ValueError, match="systemd"):
        uninstaller.verify_unit(name, units / name, current | change, stopped=False)


def test_verify_stopped_does_not_accept_a_nonempty_cgroup(uninstaller, tmp_path, monkeypatch):
    unit = "dss-guard.service"
    cgroup = tmp_path / "system.slice" / unit
    cgroup.mkdir(parents=True)
    events = cgroup / "cgroup.events"
    events.write_text("populated 1\nfrozen 0\n")
    monkeypatch.setattr(uninstaller, "CGROUPS", tmp_path)
    state = {"Id": unit, "Names": unit, "LoadState": "loaded", "FragmentPath": str(tmp_path / unit),
             "ActiveState": "inactive", "ControlPID": "0", "MainPID": "0",
             "ControlGroup": "/" + str(cgroup.relative_to(tmp_path))}
    with pytest.raises(ValueError, match="cgroup"):
        uninstaller.verify_unit(unit, tmp_path / unit, state, stopped=True)
    events.write_text("populated 0\nfrozen 0\n")
    uninstaller.verify_unit(unit, tmp_path / unit, state, stopped=True)


def test_release_unit_recovery_requires_a_known_mask_or_a_stopped_bad_candidate(uninstaller, tmp_path):
    unit = "dss-guard.service"
    fragment = tmp_path / unit
    mask = tmp_path / "mask" / unit
    fields = {"Id": unit, "Names": unit, "LoadState": "masked", "FragmentPath": str(mask),
              "ActiveState": "inactive", "ControlPID": "0", "MainPID": "0"}
    with pytest.raises(ValueError, match="systemd"):
        uninstaller.verify_unit(unit, fragment, fields, stopped=True)
    uninstaller.verify_unit(unit, fragment, fields, stopped=True, mask=mask)
    with pytest.raises(ValueError, match="systemd"):
        uninstaller.verify_unit(unit, fragment, fields | {"Names": "other.service"}, stopped=True, mask=mask)

    bad = fields | {"LoadState": "bad-setting", "FragmentPath": str(fragment)}
    uninstaller.verify_unit(unit, fragment, bad, stopped=True, allow_invalid=True)
    with pytest.raises(ValueError, match="has not stopped"):
        uninstaller.verify_unit(unit, fragment, bad | {"MainPID": "73"}, stopped=True, allow_invalid=True)
