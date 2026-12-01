"""Verify the Client's runtime platform before issuing a boot admission receipt."""

import argparse
import os
from pathlib import Path
import subprocess
import sys

from dss_shared.policy import PolicyError

from dss_client.policy import platform_admission as admission
from dss_client.policy.activation import PolicyActivation, replace_protected_file, verify_active_ledger
from dss_client.policy.snapshot import read_protected_file, require_root_directories
from dss_client.shell.sessions import controlled_account, require_dedicated_uid, revoke_sessions

from . import kernel_apparmor, kernel_audit, network, tmpfiles
from .service_readiness import verify_closed_sockets, verify_socket_modes


def verify_platform():
    require_dedicated_uid(controlled_account())
    verify_socket_modes()
    tmpfiles.verify_runtime()
    activation = PolicyActivation()
    active = activation.verify()
    verify_active_ledger(active, activation._approval_store())
    kernel_apparmor.enforce(check_only=True)
    network.enforce(check_only=True)
    kernel_audit.enforce(check_only=True)


def revoke_previous_sessions():
    account = controlled_account()
    require_dedicated_uid(account)
    revoke_sessions(account)


def verify_installed_host():
    script = Path("/opt/dss/share/dss/deploy/activate.py")
    require_root_directories(script.parent)
    modules = ("activate.py", "preflight.py", "ssh_cutover.py", "user_manager.py", "pam_cutover.py",
               "local_entries.py", "service_assets.py")
    for name in modules:
        read_protected_file(script.parent / name, 65536)
    result = subprocess.run([sys.executable, "-I", "-B", script, "--verify-host"], capture_output=True,
                            text=True, timeout=45, env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"})
    if result.returncode:
        raise PolicyError(result.stderr.strip() or "installed Client host checks failed")


def admit_boot(gate):
    with gate.writer(timeout=35):
        admit_boot_locked(gate)


def clear_boot_receipt():
    receipt = admission.BOOT_RECEIPT
    try:
        require_root_directories(receipt.parent)
        receipt.unlink()
    except FileNotFoundError:
        return False
    return True


def withdraw_boot_receipt():
    if clear_boot_receipt():
        revoke_previous_sessions()


def admit_boot_locked(gate):
    withdraw_boot_receipt()
    installation = admission.requirement(gate.directory)
    admission.verify_activation(gate.directory, installation)
    verify_installed_host()
    verify_platform()
    gate.verify_operation_lock()
    verify_closed_sockets()
    if admission.requirement(gate.directory) != installation:
        raise PolicyError("Client platform installation changed during verification")
    admission.verify_activation(gate.directory, installation)
    replace_protected_file(admission.BOOT_RECEIPT, admission.expected_receipt(installation))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--verify", action="store_true", help="check the running platform without releasing admission")
    mode.add_argument("--boot", action="store_true", help="reverify a formally activated Client on this boot")
    args = parser.parse_args(argv)
    try:
        if os.getuid() or os.geteuid():
            raise PolicyError("DSS platform verification requires root")
        gate = PolicyActivation().gate
        if args.boot:
            admit_boot(gate)
        else:
            with gate.writer(timeout=35):
                verify_platform()
    except (KeyError, OSError, ValueError, subprocess.TimeoutExpired) as exc:
        print(f"dss-platform-admission: {exc}", file=sys.stderr)
        return 1
    return 0
