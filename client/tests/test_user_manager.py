"""Keep user-manager changes scoped to the dedicated systemd instance."""

from pathlib import Path
import os
import subprocess
from types import SimpleNamespace

import pytest


@pytest.fixture
def manager(monkeypatch, tmp_path):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "deploy"))
    import user_manager

    monkeypatch.setattr(user_manager, "SYSTEM_UNITS", tmp_path.resolve())
    return user_manager


@pytest.mark.parametrize("changes", [
    {"Names": "user@1234.service site-runner.service"},
    {"Id": "site-runner.service"},
    {"FragmentPath": "/run/systemd/transient/user@1234.service"},
    {"DropInPaths": "/etc/systemd/system/user@1234.service.d/site.conf"},
    {"ExecStopPost": "{ path=/usr/bin/true ; argv[]=/usr/bin/true ; }"},
    {"RequiredBy": "site-keep-running.service"},
    {"BoundBy": "site-session.service"},
])
def test_manager_refuses_an_existing_custom_identity(manager, monkeypatch, changes):
    unit = "user@1234.service"
    stock = {"Id": unit, "Names": unit, "FragmentPath": "/usr/lib/systemd/system/user@.service",
             "LoadState": "loaded", "ActiveState": "inactive", "MainPID": "0"}
    monkeypatch.setattr(manager, "_unit_fields", lambda *args: stock | changes)
    with pytest.raises(ValueError, match="systemd user"):
        manager._manager_status(unit)


@pytest.mark.parametrize("prefix", ["/lib", "/usr/lib"])
def test_manager_accepts_the_stock_ubuntu_template(manager, monkeypatch, prefix):
    unit = "user@1234.service"
    fragment = f"{prefix}/systemd/system/user@.service"
    stock = {"Id": unit, "Names": unit, "FragmentPath": fragment, "DropInPaths": f"{fragment}.d/timeout.conf",
             "LoadState": "loaded", "ActiveState": "inactive", "MainPID": "0"}
    monkeypatch.setattr(manager, "_unit_fields", lambda *_args: stock)
    assert manager._manager_status(unit) == stock


def test_login_policy_cannot_publish_changes_to_other_accounts(manager):
    source = manager.SYSTEM_UNITS / "dss-devops-login.conf"
    canonical = Path(__file__).resolve().parents[1] / "security/dbus/dss-devops-login.conf"
    source.write_bytes(canonical.read_bytes())
    assert manager._policy_asset(source) == canonical.read_bytes()
    source.write_bytes(source.read_bytes().replace(b'user="devops"', b'user="aiops"'))
    with pytest.raises(ValueError, match="scoped DSS login bus policy"):
        manager._policy_asset(source)


def test_login_policy_release_adds_only_a_scoped_session_query_deny(manager):
    source = manager.SYSTEM_UNITS / "dss-devops-login.conf"
    revised = manager._POLICY.replace(
        b"  </policy>",
        b'    <deny send_destination="org.freedesktop.login1" send_path="/org/freedesktop/login1"\n'
        b'          send_type="method_call" send_member="ListSessions"/>\n  </policy>',
    )
    source.write_bytes(revised)
    assert manager._policy_asset(source) == revised
    source.write_bytes(revised.replace(b'SetUserLinger', b'ListUsers'))
    with pytest.raises(ValueError, match="scoped DSS login bus policy"):
        manager._policy_asset(source)


def test_bus_canary_requires_rejection_by_the_daemon(manager, monkeypatch):
    account = SimpleNamespace(pw_name="devops", pw_uid=1234, pw_gid=1234)
    monkeypatch.setattr(manager, "_unit_fields", lambda unit, *args: {
        "ActiveState": "active" if unit == "dbus.service" else "inactive",
    })
    monkeypatch.setattr(os, "getgrouplist", lambda name, primary: [primary, 5678])

    def undocumented_allow(*args, **identity):
        assert identity == {"user": 1234, "group": 1234, "extra_groups": [1234, 5678]}
        assert args[-1] == "string:dss-policy-check"
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(manager, "_run", undocumented_allow)
    with pytest.raises(ValueError, match="live system bus did not reject"):
        manager._verify_live_bus_policy(account)


def test_bus_release_baseline_rejects_a_stale_restricted_policy(manager, monkeypatch):
    account = SimpleNamespace(pw_name="devops", pw_uid=1234, pw_gid=1234)
    monkeypatch.setattr(manager, "_unit_fields", lambda *_: {"ActiveState": "active"})
    monkeypatch.setattr(os, "getgrouplist", lambda _name, primary: [primary])
    monkeypatch.setattr(manager, "_run", lambda *args, **_identity: subprocess.CompletedProcess(
        args, 1, "", "org.freedesktop.DBus.Error.AccessDenied Rejected send message",
    ))
    manager._verify_live_bus_policy(account, manager._PRIVATE_SESSION_POLICY, required=True)
    with pytest.raises(ValueError, match="did not allow devops ListSessions"):
        manager._verify_live_bus_policy(account, manager._POLICY, required=True)
