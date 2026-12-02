"""Keep the dedicated account out of systemd's separate user manager."""

import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import stat

from preflight import _protected_directories, _protected_file, _run
from ssh_cutover import _sync_directory, _unit_fields, new_file, replace_file, systemctl


SYSTEM_UNITS = Path("/etc/systemd/system")
LINGER = Path("/var/lib/systemd/linger/devops")
BUS_POLICY = Path("/etc/dbus-1/system.d/dss-devops-login.conf")
JOURNAL = "user-manager-cutover.json"
_STOCK_TEMPLATES = {"/lib/systemd/system/user@.service", "/usr/lib/systemd/system/user@.service"}
_STOCK_DROPINS = {f"{template}.d/{name}" for template in _STOCK_TEMPLATES
                  for name in ("10-login-barrier.conf", "timeout.conf")}
_STOP_HOOKS = ("ExecStop", "ExecStopPost", "PropagatesStopTo", "ConsistsOf", "RequiredBy", "BoundBy")
_POLICY = b'''<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <policy user="devops">
    <deny send_destination="org.freedesktop.login1" send_path="/org/freedesktop/login1"
          send_type="method_call" send_member="SetUserLinger"/>
  </policy>
</busconfig>
'''
_SESSION_DENY = (
    b'    <deny send_destination="org.freedesktop.login1" send_path="/org/freedesktop/login1"\n'
    b'          send_type="method_call" send_member="ListSessions"/>\n'
)
_PRIVATE_SESSION_POLICY = _POLICY.replace(b"  </policy>", _SESSION_DENY + b"  </policy>")


def _read(path, *, mode=None):
    _protected_directories(path.parent, os.geteuid())
    with _protected_file(path, os.geteuid()) as stream:
        if mode is not None and stat.S_IMODE(os.fstat(stream.fileno()).st_mode) != mode:
            raise ValueError(f"unexpected permissions on {path}")
        contents = stream.read(8193)
    if len(contents) > 8192:
        raise ValueError(f"unexpectedly large user-manager input: {path}")
    return contents


def _manager(account):
    if account.pw_name != "devops" or min(account.pw_uid, account.pw_gid) <= 0:
        raise ValueError("user-manager restriction requires the dedicated account")
    return f"user@{account.pw_uid}.service"


def _masked(path):
    _protected_directories(path.parent, os.geteuid())
    if not os.path.lexists(path):
        return False
    info = path.lstat()
    if not stat.S_ISLNK(info.st_mode) or info.st_uid != os.geteuid() or os.readlink(path) != "/dev/null":
        raise ValueError(f"existing user-manager unit cannot be replaced: {path}")
    return True


def _lingering():
    _protected_directories(LINGER.parent.parent, os.geteuid())
    if not os.path.lexists(LINGER.parent):
        return False
    _protected_directories(LINGER.parent, os.geteuid())
    if not os.path.lexists(LINGER):
        return False
    _read(LINGER)
    return True


def _policy_present(expected):
    _protected_directories(BUS_POLICY.parent, os.geteuid())
    if not os.path.lexists(BUS_POLICY):
        return False
    if _read(BUS_POLICY, mode=0o644) != expected:
        raise ValueError("existing DSS login bus policy differs from this release")
    return True


def _policy_asset(path):
    policy = _read(path)
    if policy not in (_POLICY, _PRIVATE_SESSION_POLICY):
        raise ValueError("invalid scoped DSS login bus policy template")
    return policy


def _manager_status(unit):
    status = _unit_fields(unit, "Id", "Names", "FragmentPath", "LoadState", "ActiveState", "MainPID", "User",
                          "DropInPaths", *_STOP_HOOKS)
    if (status.get("Id") != unit or status.get("Names", "").split() != [unit]
            or not status.get("MainPID", "").isdecimal() or "ActiveState" not in status):
        raise ValueError("could not identify the canonical systemd user-manager unit")
    if (set(status.get("DropInPaths", "").split()) - _STOCK_DROPINS
            or any(status.get(name) for name in _STOP_HOOKS)):
        raise ValueError("the dedicated systemd user manager has unsupported stop behavior or local overrides")
    if status.get("LoadState") == "loaded" and status.get("FragmentPath") in _STOCK_TEMPLATES:
        return status
    if (status.get("LoadState") == "masked" and _masked(SYSTEM_UNITS / unit)
            and status.get("FragmentPath") in (str(SYSTEM_UNITS / unit), "/dev/null")):
        return status
    raise ValueError("the dedicated systemd user manager does not use the supported Ubuntu template")


def _check_running_identity(status, account):
    pid = int(status["MainPID"])
    if pid > 0:
        try:
            fields = Path(f"/proc/{pid}/status").read_text().splitlines()
        except FileNotFoundError as exc:
            raise ValueError("the active user-manager process changed during verification") from exc
        uid = next((line.split()[1:4] for line in fields if line.startswith("Uid:")), None)
        if uid != [str(account.pw_uid)] * 3:
            raise ValueError("active systemd user-manager process belongs to an unexpected account")
    elif (status["ActiveState"] not in ("inactive", "failed")
          and status.get("User") not in (account.pw_name, str(account.pw_uid))):
        raise ValueError("active systemd user unit belongs to an unexpected account")


def _verify_live_bus_policy(account, policy=_POLICY, *, required=False):
    if _unit_fields("dbus.service", "ActiveState").get("ActiveState") != "active":
        if required:
            raise ValueError("the system bus must be active to verify the DSS login policy")
        return
    # The bus checks the method name while logind requires a different signature to change state.
    probes = [("SetUserLinger", ("string:dss-policy-check",), True)]
    private_sessions = policy == _PRIVATE_SESSION_POLICY
    if private_sessions or required:
        probes.append(("ListSessions", (), private_sessions))
    for method, args, should_deny in probes:
        result = _run("/usr/bin/dbus-send", "--system", "--print-reply", "--dest=org.freedesktop.login1",
                      "/org/freedesktop/login1", "org.freedesktop.login1.Manager." + method, *args,
                      user=account.pw_uid, group=account.pw_gid,
                      extra_groups=os.getgrouplist(account.pw_name, account.pw_gid))
        if should_deny and (not result.returncode or "org.freedesktop.DBus.Error.AccessDenied" not in result.stderr
                            or "Rejected send message" not in result.stderr):
            raise ValueError(f"the live system bus did not reject devops {method}")
        if not should_deny and (result.returncode or "array" not in result.stdout):
            raise ValueError(f"the live system bus did not allow devops {method} after selecting the baseline")


def _recorded_settings(journal, account):
    if not os.path.lexists(journal):
        return None
    record = json.loads(_read(journal, mode=0o600))
    expected = {"version": 1, "uid": account.pw_uid, "gid": account.pw_gid}
    flags = {"mask_preexisting", "linger_preexisting", "bus_policy_preexisting"}
    if (not isinstance(record, dict) or record.keys() != (expected.keys() | flags | {"policy"})
            or any(type(record[key]) is not int or record[key] != value for key, value in expected.items())
            or not isinstance(record["policy"], str) or not re.fullmatch(r"[0-9a-f]{64}", record["policy"])
            or any(type(record[key]) is not bool for key in flags)):
        raise ValueError("pending user-manager settings belong to different deployment inputs")
    return record


def _saved_settings(journal, account, policy):
    record = _recorded_settings(journal, account)
    if record is not None and record["policy"] != hashlib.sha256(policy).hexdigest():
        raise ValueError("pending user-manager settings belong to different deployment inputs")
    return record


def verify_recorded_account(account, state):
    if _recorded_settings(state / JOURNAL, account) is None:
        raise ValueError("the dedicated account has no installation identity record")


def verify_user_manager(account, state, policy_path):
    unit = _manager(account)
    policy = _policy_asset(policy_path)
    status = _manager_status(unit)
    if (_saved_settings(state / JOURNAL, account, policy) is None
            or not _masked(SYSTEM_UNITS / unit) or not _policy_present(policy) or _lingering()
            or status.get("LoadState") != "masked" or status.get("ActiveState") not in ("inactive", "failed")
            or status.get("MainPID") != "0"):
        raise ValueError("the dedicated systemd user manager was not safely disabled")
    _verify_live_bus_policy(account, policy)


def _publish_bus_policy(policy_path, policy, state):
    declaration = policy_path.parents[1] / "login-bus-layout"
    if not os.path.lexists(declaration) or _read(declaration) != b"owned-login-bus-v1\n":
        if not _policy_present(policy):
            new_file(BUS_POLICY, policy, mode=0o644)
        return
    product = policy_path.parents[3]
    result = _run(product / "bin/python", "-I", "-B", "-c", """
import sys
from pathlib import Path
from dss_client.platform.login_bus import LOGIN_BUS
from dss_client.policy.snapshot import read_protected_file
target, state, source = map(Path, sys.argv[1:])
LOGIN_BUS.install(target, state, read_protected_file(source, 8192))
""", BUS_POLICY, state, policy_path)
    if result.returncode:
        raise ValueError(f"could not publish the owned DSS login bus policy: {result.stderr.strip()}")


def check_bus_release(previous, offered, state):
    from dss_client.platform.login_bus import LOGIN_BUS

    account = pwd.getpwnam("devops")
    policy = _policy_asset(previous)
    _policy_asset(offered)
    original = _saved_settings(state / JOURNAL, account, policy)
    if original is None or original["bus_policy_preexisting"]:
        raise ValueError("cannot switch an untracked or site-owned DSS login bus policy")
    LOGIN_BUS.verify_owned(BUS_POLICY, state, policy)
    _verify_live_bus_policy(account, policy, required=True)


def apply_bus_release(previous, offered, state, transaction, *, forward):
    from dss_client.platform.login_bus import LOGIN_BUS

    account = pwd.getpwnam("devops")
    first, second = _policy_asset(previous), _policy_asset(offered)
    selected = second if forward else first
    journal = state / JOURNAL
    original = _recorded_settings(journal, account)
    expected = [hashlib.sha256(value).hexdigest() for value in (first, second)]
    if original is None or original["bus_policy_preexisting"] or original["policy"] not in expected:
        raise ValueError("the DSS login bus installation record is outside the release pair")
    LOGIN_BUS.select(BUS_POLICY, state, transaction, first, second, forward=forward)
    systemctl("reload", "dbus.service")
    _verify_live_bus_policy(account, selected, required=True)
    digest = expected[1 if forward else 0]
    if original["policy"] != digest:
        def unchanged():
            if _recorded_settings(journal, account) != original:
                raise ValueError("the DSS user-manager record changed during bus policy exchange")

        replace_file(journal, json.dumps({**original, "policy": digest}, sort_keys=True).encode("ascii"),
                     mode=0o600, owner=0, unchanged=unchanged)
    verify_bus_release(selected, state)


def verify_bus_release(policy, state):
    from dss_client.platform.login_bus import LOGIN_BUS

    account = pwd.getpwnam("devops")
    original = _saved_settings(state / JOURNAL, account, policy)
    if original is None or original["bus_policy_preexisting"]:
        raise ValueError("the selected DSS login bus policy has no owned installation record")
    LOGIN_BUS.verify_owned(BUS_POLICY, state, policy)
    _verify_live_bus_policy(account, policy, required=True)


def prepare_user_manager(account, state, policy_path):
    """Apply the per-UID mask and scoped linger restriction after SSH is held."""
    unit = _manager(account)
    path = SYSTEM_UNITS / unit
    policy = _policy_asset(policy_path)
    has_policy, masked, lingering = _policy_present(policy), _masked(path), _lingering()
    status = _manager_status(unit)
    _check_running_identity(status, account)
    journal = state / JOURNAL
    original = _saved_settings(journal, account, policy)
    if original is None:
        original = {"version": 1, "uid": account.pw_uid, "gid": account.pw_gid,
                    "policy": hashlib.sha256(policy).hexdigest(), "mask_preexisting": masked,
                    "linger_preexisting": lingering, "bus_policy_preexisting": has_policy}
        new_file(journal, json.dumps(original, sort_keys=True).encode("utf-8"), mode=0o600)
    elif (original["mask_preexisting"] and not masked) or (original["bus_policy_preexisting"] and not has_policy):
        raise ValueError("an existing user-manager control was removed during installation")
    if not masked:
        path.symlink_to("/dev/null")
    _sync_directory(path.parent)
    systemctl("daemon-reload")
    if _manager_status(unit).get("LoadState") != "masked":
        raise ValueError("systemd did not load the dedicated user-manager mask")
    systemctl("stop", unit)
    if not has_policy or not original["bus_policy_preexisting"]:
        _publish_bus_policy(policy_path, policy, state)
    _sync_directory(BUS_POLICY.parent)
    if _unit_fields("dbus.service", "ActiveState").get("ActiveState") == "active":
        systemctl("reload", "dbus.service")
    if _lingering():
        result = _run("/usr/bin/loginctl", "--no-ask-password", "disable-linger", account.pw_name)
        if result.returncode:
            raise ValueError(f"could not disable linger for devops: {result.stderr.strip()}")
    if LINGER.parent.exists():
        _sync_directory(LINGER.parent)
    verify_user_manager(account, state, policy_path)
