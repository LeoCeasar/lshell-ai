"""Maintain an installed DSS Client under durable, closed admission."""

import argparse
from pathlib import Path
import pwd
import subprocess
import sys

from dss_shared.policy import PolicyError

from dss_client.platform.boot_admission import clear_boot_receipt
from dss_client.platform.persistent_file import create_if_missing
from dss_client.policy import platform_admission as admission
from dss_client.policy.activation import PolicyActivation
from dss_client.policy.snapshot import read_protected_file
from dss_client.shell.sessions import SHELL_ENTRY, require_dedicated_uid, revoke_account_processes

sys.path.insert(0, str(Path(__file__).resolve().parent))
import activate
import preflight
from ssh_cutover import install_lock, verified_ssh_service
from user_manager import verify_recorded_account


NOLOGIN = "/usr/sbin/nologin"
_ERRORS = (KeyError, OSError, ValueError, subprocess.TimeoutExpired)
_CLI_ERRORS = (*_ERRORS, KeyboardInterrupt)


def _hold_platform(directory):
    mark = directory / admission.HOLD
    expected = b"disabled:v1:" + admission.requirement(directory)
    create_if_missing(mark, expected, mode=0o644)
    if read_protected_file(mark, len(expected)) != expected:
        raise PolicyError("Client platform hold belongs to another maintenance operation")


def _hold_ssh():
    record = activate._record()
    hold = record["hold"]
    action, ports, _ = verified_ssh_service()
    if action == "start":
        activate.prepare_ssh_runtime()
    current = activate._ssh_inputs(record, (hold, activate._candidate(record)))
    activate._write_ssh(record, current, hold, ports)


def _local_fields(database, size):
    result = preflight._run("/usr/bin/getent", "-s", "files", database, "devops")
    entries = result.stdout.splitlines()
    fields = entries[0].split(":") if len(entries) == 1 else []
    if result.returncode or len(fields) != size or fields[0] != "devops":
        raise PolicyError(f"the dedicated account is missing from the local {database} database")
    return fields


def _prepared_account():
    account = pwd.getpwnam("devops")
    local = _local_fields("passwd", 7)
    if (min(account.pw_uid, account.pw_gid) <= 0 or account.pw_dir != "/home/devops"
            or account.pw_shell not in (str(SHELL_ENTRY), NOLOGIN)
            or local[2:4] != [str(account.pw_uid), str(account.pw_gid)]
            or local[5:] != [account.pw_dir, account.pw_shell]):
        raise PolicyError("the local devops account differs from the installed identity")
    require_dedicated_uid(account)
    verify_recorded_account(account, activate.STATE)
    return account


def _account_is_disabled(account):
    shadow = _local_fields("shadow", 9)
    return account.pw_shell == NOLOGIN and shadow[1].startswith("!") and shadow[7] == "1"


def _disable_account():
    account = _prepared_account()
    if not _account_is_disabled(account):
        reply = preflight._run("/usr/sbin/usermod", "--lock", "--expiredate", "1970-01-02", "--shell", NOLOGIN, "devops")
        if reply.returncode or not _account_is_disabled(_prepared_account()):
            raise PolicyError("the local devops account could not be locked and expired")


def _revoke_account():
    revoke_account_processes(_prepared_account(), 5)


def disable():
    gate = PolicyActivation().gate
    failures = []

    def attempt(action):
        try:
            action()
        except _ERRORS as error:
            failures.append(str(error))
            return False
        return True

    def pause_policy():
        if not gate.is_paused():
            gate.pause()

    # Closing new admission is safe even if an installation or policy change owns its lock.
    held = attempt(lambda: _hold_platform(gate.directory))
    try:
        with install_lock(activate.STATE), gate.writer(timeout=35, allow_release_maintenance=True):
            for safeguard in (clear_boot_receipt, pause_policy, _hold_ssh, _disable_account, _revoke_account):
                attempt(safeguard)
            with gate.drain(timeout=35):
                pass
    except _ERRORS as error:
        failures.append(str(error))
        if not held:
            attempt(clear_boot_receipt)
        attempt(_revoke_account)
    if failures:
        raise PolicyError("Client disable incomplete: " + " | ".join(failures))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("action", choices=("disable",))
    parser.parse_args(argv)
    try:
        preflight._require_platform()
        disable()
    except _CLI_ERRORS as error:
        print(f"dss-client disable: {error}", file=sys.stderr)
        return 1
    print("DSS Client is disabled. Existing audit and authorization records are available to the administrator.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
