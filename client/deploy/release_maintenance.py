"""Fence and stop the installed Client for a recorded release transaction."""

import argparse
import base64
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

from dss_client.platform import kernel_apparmor, kernel_audit, network
from dss_client.platform.boot_admission import clear_boot_receipt, verify_platform
from dss_client.platform.persistent_file import create_if_missing, rename_without_replace
from dss_client.platform.service_readiness import verify_closed_sockets, verify_socket_modes
from dss_client.policy import platform_admission as admission
from dss_client.policy.activation import PolicyActivation, replace_protected_file
from dss_client.policy.snapshot import read_protected_file
from dss_client.shell.sessions import controlled_account, revoke_sessions
from dss_shared.policy import PolicyError

sys.path.insert(0, str(Path(__file__).resolve().parent))
import activate
import preflight
from extra_units import extra_units
from release_assets import apply_asset_changes, check_asset_changes, platform_asset_changed, verify_removed_units
from release_masks import authorized_masks, mask_units, unmask_units
from release_preview import _copy_state, check_captured_candidate
from release_switch import (
    MAINTENANCE_RECORD, RELEASE_HOLD, ReleaseExchange, _private_contents, _tree_identity, program_fingerprint,
)
from ssh_cutover import JOURNAL, _sync_directory, install_lock, new_file, saved_cutover, systemctl, verified_ssh_service
from uninstall import _boot_links, _check_sockets, _stop_candidates, _stop_units, _verify_assets, _verify_units
from user_manager import verify_recorded_account


_ACTIVATION_FENCE = b"release-maintenance:v1\n"
_TOKEN = re.compile(r"[a-f0-9]{64}")
_ERRORS = (KeyError, ValueError, OSError, subprocess.TimeoutExpired, KeyboardInterrupt)


def _writer(gate):
    # An installed pre-maintenance Client still understands the existing pause and writer lock.
    options = {"allow_release_maintenance": True} if hasattr(admission, "RELEASE_HOLD") else {}
    return gate.writer(timeout=35, **options)


def _token_bytes(token):
    if not _TOKEN.fullmatch(token):
        raise ValueError("invalid Client release transaction identifier")
    return token.encode("ascii")


def _require_no_emergency(gate):
    if os.path.lexists(gate.directory / admission.HOLD):
        raise PolicyError("Client platform admission has been stopped by emergency disable")


def _load_record(path, token, installation, source):
    record = json.loads(_private_contents(path, 2048))
    if (not isinstance(record, dict) or set(record) != {
        "version", "token", "installation", "source", "program", "admitted", "release_ticket", "ready",
        "restored",
    } or type(record["version"]) is not int or record["version"] != 1
            or any(type(record[key]) is not bool for key in ("admitted", "ready", "restored"))
            or (record["restored"] and not record["ready"])):
        raise ValueError("invalid Client release maintenance record")
    if (record["token"], record["installation"], record["source"]) != (token, installation, source):
        raise ValueError("Client maintenance belongs to a different release transaction")
    program = record["program"]
    if (not isinstance(program, list) or len(program) != 2 or type(program[0]) is not int or program[0] <= 0
            or not isinstance(program[1], str) or not _TOKEN.fullmatch(program[1])):
        raise ValueError("invalid Client release maintenance program identity")
    prior = record["release_ticket"]
    if prior is not None and (not isinstance(prior, str) or len(base64.b64decode(prior, validate=True)) > 512):
        raise ValueError("invalid Client release maintenance admission ticket")
    _sync_directory(path.parent)
    return record


def _activation(gate):
    try:
        return read_protected_file(gate.directory / admission.ACTIVATED, 33)
    except FileNotFoundError:
        return None


def _program():
    release, inode = _tree_identity(activate.PRODUCT)
    return release, [inode, program_fingerprint(activate.PRODUCT)]


def _verify_program(maintenance):
    if _program() != (maintenance["source"], maintenance["program"]):
        raise ValueError("Client program tree changed after maintenance began")


def _verify_selected(maintenance, source, target):
    if maintenance["program"] != list(source[1:]) or _program() != (target[0], list(target[1:])):
        raise ValueError("Client program tree differs from the verified version exchange")


def _publish_release_receipts(gate, identity, source, target):
    """Update the installed version while preserving the saved SSH configuration."""
    record = saved_cutover(activate.STATE)
    if record is None or record["config"] != str(preflight.SSH_CONFIG):
        raise ValueError("a verified Client installation preparation is required")
    journal = activate.STATE / JOURNAL
    path = activate.STATE / "wheel-installed"
    installed = _private_contents(path, 65)
    previous, selected = ((release + "\n").encode("ascii") for release in (source, target))
    if record["context"]["release"] not in (source, target) or installed not in (previous, selected):
        raise ValueError("Client installation receipts do not belong to the verified exchange")
    if (record["context"]["release"], installed) == (target, selected):
        _sync_directory(activate.STATE)
        return
    if _activation(gate) != _ACTIVATION_FENCE or not os.path.lexists(_hold_mark(gate, identity)):
        raise ValueError("Client must remain fenced while the selected release is registered")
    stored = json.loads(_private_contents(journal, 4_500_000))
    stored["context"]["release"] = target
    replace_protected_file(journal, json.dumps(stored, sort_keys=True).encode("utf-8"), mode=0o600)
    replace_protected_file(path, selected, mode=0o600)


def _restored_record(token):
    _token_bytes(token)
    return activate.STATE / f"release-maintenance-{token}.json"


def _enter_record(gate, token, *, installation, source, program, ssh_open):
    path = activate.STATE / MAINTENANCE_RECORD
    if os.path.lexists(_restored_record(token)):
        raise ValueError("Client release maintenance transaction was already restored")
    if os.path.lexists(path):
        record = _load_record(path, token, installation, source)
        if record["program"] != program:
            raise ValueError("Client program tree changed after maintenance began")
        return record
    active = _activation(gate)
    if active not in (None, installation.encode("ascii") + b"\n"):
        raise ValueError("Client formal activation differs from the installation")
    if active is not None:
        if not ssh_open:
            raise ValueError("formally activated Client still has the SSH installation hold")
        try:
            admission.check_admission(gate.directory)
        except (FileNotFoundError, PolicyError) as error:
            raise ValueError("formally activated Client lacks current boot admission") from error
    prior = None if gate.is_paused() else base64.b64encode(gate.release_ticket()).decode("ascii")
    record = {"version": 1, "token": token, "installation": installation, "source": source, "program": program,
              "admitted": active is not None, "release_ticket": prior,
              "ready": False, "restored": False}
    new_file(path, json.dumps(record, sort_keys=True).encode("ascii"), mode=0o600)
    return record


def _fence_activation(gate, record):
    original = (record["installation"] + "\n").encode("ascii") if record["admitted"] else None
    active = _activation(gate)
    if active != _ACTIVATION_FENCE:
        if active != original:
            raise ValueError("Client formal activation changed during release maintenance")
        # Even older Clients refuse both normal use and boot admission against this value.
        replace_protected_file(gate.directory / admission.ACTIVATED, _ACTIVATION_FENCE)
    _sync_directory(gate.directory)


def _hold_mark(gate, identity):
    mark = gate.directory / RELEASE_HOLD
    if os.path.lexists(mark) and read_protected_file(mark, 65) != identity + b"\n":
        raise ValueError("Client admission belongs to a different release transaction")
    return mark


def _account():
    account = controlled_account()
    verify_recorded_account(account, activate.STATE)
    return account


def _stop_client(units, *, masks=None, allow_invalid=False):
    if units:
        _stop_units(units)
    _verify_units(stopped=True, masks=masks, allow_invalid=allow_invalid)
    _check_sockets(cleanup=True)
    _check_sockets()


def _mask_release_units(token, exchange_dir):
    optional = set(extra_units(activate.PRODUCT)) | set(extra_units(exchange_dir / "candidate"))
    if optional:
        mask_units(activate.STATE, token, optional=optional)
    else:
        mask_units(activate.STATE, token)


def quiesce(token, *, install_fd=None, abort_dir=None):
    """Record prior admission, revoke the old release and prove it is stopped."""
    identity = _token_bytes(token)
    gate = PolicyActivation().gate
    with install_lock(activate.STATE, inherited=install_fd), _writer(gate):
        _require_no_emergency(gate)
        source, program = _program()
        record = activate._record() if abort_dir is None else saved_cutover(activate.STATE)
        if record is None or record["config"] != str(preflight.SSH_CONFIG):
            raise ValueError("a verified Client installation preparation is required")
        candidate, hold = activate._candidate(record), record["hold"]
        action, ports, _ = verified_ssh_service()
        if action == "start":
            activate.prepare_ssh_runtime()
        current = activate._ssh_inputs(record, (hold, candidate))
        installation = admission.requirement(gate.directory).decode("ascii").strip()
        if abort_dir is None:
            _verify_assets(activate.PRODUCT, removing=False)
        _boot_links(remove=False)
        masks = authorized_masks(activate.STATE, token)
        units = _stop_candidates(removing=True, masks=masks, allow_invalid=abort_dir is not None)
        _account()
        mark = _hold_mark(gate, identity)
        if abort_dir is None:
            maintenance = _enter_record(gate, token, installation=installation, source=source, program=program,
                                        ssh_open=current == candidate)
        else:
            previous, selected = ReleaseExchange(activate.PRODUCT, abort_dir)._record()
            path = activate.STATE / MAINTENANCE_RECORD
            maintenance = _load_record(path, token, installation, previous[0])
            if maintenance["program"] != list(previous[1:]) or (source, program) != (selected[0], list(selected[1:])):
                raise ValueError("Client program tree differs from the upgrade being aborted")
        if maintenance["restored"]:
            raise ValueError("Client release maintenance transaction was already restored")
        _fence_activation(gate, maintenance)
        clear_boot_receipt()
        if not gate.is_paused():
            gate.pause(ticket=b"release-maintenance:" + identity)
        create_if_missing(mark, identity + b"\n", mode=0o644)
        if read_protected_file(mark, 65) != identity + b"\n":
            raise ValueError("Client maintenance admission hold changed")
        activate._write_ssh(record, current, hold, ports)
        revoke_sessions(_account())
        with gate.drain(timeout=35):
            _stop_client(units, masks=masks, allow_invalid=abort_dir is not None)
            if abort_dir is not None:
                _mask_release_units(token, abort_dir)
                apply_asset_changes(abort_dir / "candidate", activate.PRODUCT, activate.STATE, abort_dir.name,
                                    forward=False, masks=authorized_masks(activate.STATE, token))
                _verify_assets(abort_dir / "candidate", removing=False)
        _require_no_emergency(gate)
        if abort_dir is not None and maintenance["ready"]:
            maintenance = {**maintenance, "ready": False}
            replace_protected_file(path, json.dumps(maintenance, sort_keys=True).encode("ascii"), mode=0o600)


def select_release(token, exchange_dir, destination, *, install_fd=None, aborting=False):
    """Hold the policy writer through the last live check and the program exchange."""
    identity = _token_bytes(token)
    activation = PolicyActivation()
    gate = activation.gate
    with install_lock(activate.STATE, inherited=install_fd), _writer(gate):
        _require_no_emergency(gate)
        exchange = ReleaseExchange(activate.PRODUCT, exchange_dir)
        if exchange.position() == destination:
            raise ValueError("the release was already exchanged before the final compatibility check")
        first, last = exchange._record()
        original = first if destination == "published" or aborting else last
        installation = admission.requirement(gate.directory).decode("ascii").strip()
        record = _load_record(activate.STATE / MAINTENANCE_RECORD, token, installation, original[0])
        if (record["program"] != list(original[1:]) or record["ready"] or record["restored"]
                or _activation(gate) != _ACTIVATION_FENCE
                or not os.path.lexists(_hold_mark(gate, identity))):
            raise ValueError("Client maintenance does not authorize this program exchange")
        cutover = saved_cutover(activate.STATE)
        if cutover is None or cutover["config"] != str(preflight.SSH_CONFIG):
            raise ValueError("a verified Client installation preparation is required")
        activate._ssh_inputs(cutover, (cutover["hold"],))
        # An aborted upgrade has already restored the old host files under the hold.
        masks = authorized_masks(activate.STATE, token)
        if aborting:
            check_asset_changes(exchange.candidate, activate.PRODUCT, activate.STATE, masks=masks)
        else:
            check_asset_changes(activate.PRODUCT, exchange.candidate, activate.STATE, masks=masks)
        with gate.drain(timeout=35), TemporaryDirectory(prefix=".compat-", dir=activate.STATE) as directory:
            area = Path(directory)
            previous = _copy_state(area, token, locked_activation=activation)
            check_captured_candidate(exchange.candidate, area, previous)
            _require_no_emergency(gate)
            _verify_units(stopped=True, masks=authorized_masks(activate.STATE, token))
            _check_sockets()
            _mask_release_units(token, exchange_dir)
            _require_no_emergency(gate)
            # No installed Client modules are loaded after moving the interpreter's directory.
            if destination == "published":
                exchange.publish()
            else:
                exchange.restore()


def _restore_policy_gate(gate, maintenance, identity):
    prior = maintenance["release_ticket"]
    expected = b"release-maintenance:" + identity
    if not gate.is_paused() or gate.pause_ticket() != expected or prior is None:
        return
    with gate.drain(timeout=35):
        if gate.release_ticket() != base64.b64decode(prior, validate=True):
            raise ValueError("Client policy release ticket changed during maintenance")
        gate.marker.unlink()
        _sync_directory(gate.directory)


def _verify_restored(gate, verify, identity):
    verify()
    if os.path.lexists(_hold_mark(gate, identity)) or _activation(gate) == _ACTIVATION_FENCE:
        raise ValueError("recorded Client maintenance restoration still has an active hold")


def _verify_restored_assets(maintenance, exchange_dir):
    _verify_assets(activate.PRODUCT, removing=False)
    _verify_live_platform_changes(exchange_dir)
    if maintenance["admitted"]:
        kernel_apparmor.enforce(check_only=True)
        kernel_audit.enforce(check_only=True)
        if platform_asset_changed(activate.PRODUCT, exchange_dir / "candidate", "sshd/devops.conf"):
            activate.verify_host()
        if platform_asset_changed(activate.PRODUCT, exchange_dir / "candidate", "network/devops.nft"):
            network.enforce(check_only=True, require_owned=True)
        else:
            network.enforce(check_only=True)


def _verify_live_platform_changes(exchange_dir):
    current, alternate = activate.PRODUCT, exchange_dir / "candidate"
    verify_removed_units(current, alternate)
    if platform_asset_changed(current, alternate, "tmpfiles/dss.conf"):
        from dss_client.platform.tmpfiles import verify_runtime

        verify_runtime(require_owned=True)
    if platform_asset_changed(current, alternate, "dbus/dss-devops-login.conf"):
        from user_manager import verify_bus_release

        policy = read_protected_file(current / "share/dss/dbus/dss-devops-login.conf", 8192)
        verify_bus_release(policy, activate.STATE)
    pam = "pam/dss-sshd-environment"
    if os.path.lexists(current / "share/dss" / pam) and platform_asset_changed(current, alternate, pam):
        from pam_cutover import verify_selected_pam

        verify_selected_pam(current / "share/dss" / pam, activate.STATE, require_owned=True)


def _archive_restoration(path, destination, maintenance):
    if not maintenance["restored"]:
        restored = {**maintenance, "restored": True}
        replace_protected_file(path, json.dumps(restored, sort_keys=True).encode("ascii"), mode=0o600)
    rename_without_replace(path, destination)
    _sync_directory(path.parent)


def _admission_committed(gate, maintenance, mark, *, ssh_restored):
    if not maintenance["ready"] or os.path.lexists(mark) or not ssh_restored:
        return False
    if maintenance["admitted"]:
        try:
            admission.check_admission(gate.directory)
        except (FileNotFoundError, PolicyError):
            return False
        return True
    return _activation(gate) is None and not os.path.lexists(admission.BOOT_RECEIPT)


def resume_source(token, *, install_fd=None, exchange_dir=None, destination=None, aborting=False):
    """Restore the same verified installation after pre-switch maintenance."""
    identity = _token_bytes(token)
    gate = PolicyActivation().gate
    with install_lock(activate.STATE, inherited=install_fd), _writer(gate):
        _require_no_emergency(gate)
        original = admission.requirement(gate.directory)
        installed, _ = _tree_identity(activate.PRODUCT)
        selection = None
        if exchange_dir is not None:
            pair = ReleaseExchange(activate.PRODUCT, exchange_dir)._record()
            previous, selected = pair if destination == "published" else pair[::-1]
            if installed != selected[0]:
                raise ValueError("the selected release is not installed at the Client program path")
            selection = (previous, selected)
        source = selection[0][0] if selection is not None and not aborting else installed
        installation = original.decode("ascii").strip()
        path = activate.STATE / MAINTENANCE_RECORD
        archive = _restored_record(token)
        pending = os.path.lexists(path)
        maintenance = _load_record(path if pending else archive, token, installation, source)

        def verify():
            if selection is None or aborting:
                _verify_program(maintenance)
            else:
                _verify_selected(maintenance, *selection)

        if not pending:
            if not maintenance["restored"]:
                raise ValueError("invalid Client maintenance restoration record")
            _verify_restored(gate, verify, identity)
            if selection is not None:
                _verify_restored_assets(maintenance, exchange_dir)
            return
        if maintenance["restored"]:
            _verify_restored(gate, verify, identity)
            if selection is not None:
                _verify_restored_assets(maintenance, exchange_dir)
            _archive_restoration(path, archive, maintenance)
            return
        verify()
        if selection is not None:
            _publish_release_receipts(gate, identity, selection[0][0], installed)
        record = activate._record()
        candidate, hold = activate._candidate(record), record["hold"]
        action, ports, _ = verified_ssh_service()
        if action == "start":
            activate.prepare_ssh_runtime()
        current = activate._ssh_inputs(record, (hold, candidate))
        _account()
        if selection is None:
            _verify_assets(activate.PRODUCT, removing=False)
        mark = _hold_mark(gate, identity)
        desired_ssh = candidate if maintenance["admitted"] else hold
        if _admission_committed(gate, maintenance, mark, ssh_restored=current == desired_ssh):
            if selection is not None:
                _verify_restored_assets(maintenance, exchange_dir)
            _sync_directory(gate.directory)
            _archive_restoration(path, archive, maintenance)
            return
        _fence_activation(gate, maintenance)
        clear_boot_receipt()
        create_if_missing(mark, identity + b"\n", mode=0o644)
        _hold_mark(gate, identity)
        masks = authorized_masks(activate.STATE, token)
        if selection is not None or masks:
            _stop_client(_stop_candidates(removing=True, masks=masks), masks=masks)
        if selection is not None:
            _mask_release_units(token, exchange_dir)
            prior = exchange_dir / "candidate"
            forward = destination == "published"
            old, new = (prior, activate.PRODUCT) if forward else (activate.PRODUCT, prior)
            apply_asset_changes(old, new, activate.STATE, exchange_dir.name, forward=forward,
                                masks=authorized_masks(activate.STATE, token))
            _verify_assets(activate.PRODUCT, removing=False)
        unmask_units(activate.STATE, token)
        services = ("dss-network.service", "dss-client.target") if maintenance["admitted"] else ("dss-client.target",)
        systemctl("start", *services)
        if maintenance["admitted"]:
            verify_platform()
        else:
            verify_socket_modes()
        gate.verify_operation_lock()
        verify_closed_sockets()
        activate._write_ssh(record, current, desired_ssh, ports)
        if maintenance["admitted"]:
            activate.verify_host(record, candidate)
        verify()
        if selection is not None:
            _verify_live_platform_changes(exchange_dir)
        if (selection is not None and maintenance["admitted"]
                and platform_asset_changed(activate.PRODUCT, exchange_dir / "candidate", "network/devops.nft")):
            network.enforce(check_only=True, require_owned=True)
        _require_no_emergency(gate)
        maintenance = {**maintenance, "ready": True}
        replace_protected_file(path, json.dumps(maintenance, sort_keys=True).encode("ascii"), mode=0o600)
        _restore_policy_gate(gate, maintenance, identity)
        if maintenance["admitted"]:
            replace_protected_file(admission.BOOT_RECEIPT, admission.expected_receipt(original))
        mark.unlink()
        _sync_directory(gate.directory)
        _require_no_emergency(gate)
        # Restoring formal activation is the last admission change, including on older Clients.
        authority = gate.directory / admission.ACTIVATED
        if maintenance["admitted"]:
            replace_protected_file(authority, original)
        else:
            authority.unlink()
            _sync_directory(gate.directory)
        _archive_restoration(path, archive, maintenance)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("action", choices=("quiesce", "resume-source", "select-release", "resume-release",
                                           "quiesce-abort", "select-abort", "resume-abort"))
    parser.add_argument("transaction")
    parser.add_argument("--install-lock-fd", type=int, help=argparse.SUPPRESS)
    parser.add_argument("--exchange-dir", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--destination", choices=("staged", "published"), help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    needs_exchange = args.action not in ("quiesce", "resume-source")
    if needs_exchange != (args.exchange_dir is not None and args.destination is not None):
        parser.error("resuming an exchanged release requires the verified exchange directory and destination")
    if args.action.endswith("-abort") and args.destination != "staged":
        parser.error("aborting an exchanged release requires its prior release")
    try:
        preflight._require_platform()
        if args.action in ("quiesce", "quiesce-abort"):
            quiesce(args.transaction, install_fd=args.install_lock_fd, abort_dir=args.exchange_dir)
        elif args.action in ("select-release", "select-abort"):
            select_release(args.transaction, args.exchange_dir, args.destination, install_fd=args.install_lock_fd,
                           aborting=args.action == "select-abort")
        else:
            resume_source(args.transaction, install_fd=args.install_lock_fd, exchange_dir=args.exchange_dir,
                          destination=args.destination, aborting=args.action == "resume-abort")
    except _ERRORS as error:
        print(f"dss-client release maintenance: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
