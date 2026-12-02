"""Switch a prepared DSS Client to its verified SSH configuration."""

import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys

from dss_client.platform import kernel_apparmor, kernel_audit
from dss_client.platform.boot_admission import admit_boot_locked, verify_platform, withdraw_boot_receipt
from dss_client.platform.persistent_file import create_if_missing
from dss_client.platform.service_readiness import verify_closed_sockets
from dss_client.policy import platform_admission as admission
from dss_client.policy.activation import PolicyActivation, replace_protected_file
from dss_client.policy.gate import standalone_admission_ticket
from dss_client.policy.snapshot import read_protected_file, require_root_directories
from dss_client.shell.sessions import controlled_account, require_executable, revoke_sessions
from dss_shared.policy import PolicyError

sys.path.insert(0, str(Path(__file__).resolve().parent))
import preflight
from local_entries import inspect_local_entries, verify_local_entries, verify_scheduler_access
from pam_cutover import inspect_pam, verify_prepared_pam, verify_selected_pam
from service_assets import platform_boot_link, publish_boot_link
from ssh_cutover import install_lock, reload_verified_ssh, replace_file, saved_cutover, systemctl, verified_ssh_service
from user_manager import verify_user_manager


STATE = Path("/var/lib/dss-install")
PRODUCT = Path("/opt/dss")
UNIT = "dss-platform-admission.service"
SYSTEMD = Path("/etc/systemd/system")
SSH_RUNTIME = Path("/run/sshd")


def _record():
    require_root_directories(STATE)
    record = saved_cutover(STATE)
    if record is None or record["config"] != str(preflight.SSH_CONFIG):
        raise PolicyError("a verified Client installation preparation is required")
    release = read_protected_file(PRODUCT / ".dss-release", 65).decode("ascii").strip()
    installed = read_protected_file(STATE / "wheel-installed", 65).decode("ascii").strip()
    if release != record["context"]["release"] or release != installed:
        raise PolicyError("the installed release differs from the prepared Client")
    return record


def _template(path):
    return read_protected_file(path, 16384).decode("utf-8")


def _candidate(record, *, template=None):
    if template is None:
        template = _template(PRODUCT / "share/dss/sshd/devops.conf")
    context = record["context"]
    return preflight.candidate_sshd(record["original"], template, context["networks"],
                                    allow_password=context["allow_password"])


def check_ssh_release(previous, offered, state):
    record = saved_cutover(state)
    if record is None or record["config"] != str(preflight.SSH_CONFIG):
        raise PolicyError("an SSH release requires the verified installation cutover record")
    first, second = map(_template, (previous, offered))
    prior, following = preflight.verify_ssh_template_exchange(first, second)
    before, after = (_candidate(record, template=template) for template in (first, second))
    action, ports, _ = verified_ssh_service()
    if action == "start":
        prepare_ssh_runtime()
    _ssh_inputs(record, (record["hold"], before))
    context = record["context"]
    local_address = None if context["local_address"] == "None" else context["local_address"]
    groups = preflight.inspect_account()[1]
    for candidate, interval in ((before, prior), (after, following)):
        preflight.inspect_ssh(preflight.SSH_CONFIG, context["networks"], controls=context["controls"],
                              allow_password=context["allow_password"], local_address=local_address,
                              port=context["port"], groups=groups,
                              candidate=candidate, service_ports=ports, keepalive=interval)
    _ssh_inputs(record, (record["hold"], before))


def _ssh_inputs(record, allowed):
    config = preflight.SSH_CONFIG
    sources, _, _ = preflight._ssh_inputs(config)
    hashes = {str(path): hashlib.sha256(data).hexdigest() for path, data in sources.items() if path != config}
    info = config.lstat()
    if (hashes != record["inputs"] or sources[config] not in allowed
            or [info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)] != record["metadata"]):
        raise PolicyError("OpenSSH main configuration or Include files differ from the prepared Client")
    return sources[config]


def _write_ssh(record, before, after, ports):
    def unchanged():
        _ssh_inputs(record, (before,))

    unchanged()
    if before != after:
        owner, group, mode = record["metadata"]
        replace_file(preflight.SSH_CONFIG, after, owner=owner, group=group, mode=mode, unchanged=unchanged)
    reload_verified_ssh(ports)
    _ssh_inputs(record, (after,))


def prepare_ssh_runtime():
    # sshd -t requires the privilege separation directory even before ssh.service starts.
    require_root_directories(SSH_RUNTIME.parent)
    SSH_RUNTIME.mkdir(mode=0o755, exist_ok=True)
    require_root_directories(SSH_RUNTIME)


def verify_host(record=None, candidate=None, *, reload_ssh=False):
    record = _record() if record is None else record
    candidate = _candidate(record) if candidate is None else candidate
    action, ports, _ = verified_ssh_service()
    if reload_ssh and action == "start":
        prepare_ssh_runtime()
    _ssh_inputs(record, (candidate,))
    preflight.inspect_account()
    account = controlled_account()
    pam_source = PRODUCT / "share/dss/pam/dss-sshd-environment"
    if os.path.lexists(pam_source):
        verify_selected_pam(pam_source, STATE)
    else:
        verify_prepared_pam(inspect_pam(STATE), STATE)
    verify_local_entries(inspect_local_entries(STATE), STATE)
    verify_scheduler_access(account)
    verify_user_manager(account, STATE, PRODUCT / "share/dss/dbus/dss-devops-login.conf")
    _ssh_inputs(record, (candidate,))
    if reload_ssh:
        _write_ssh(record, candidate, candidate, ports)
    return account


def _validate_probes(args, context):
    if args.control_user not in context["controls"]:
        raise PolicyError("the SSH control probe must use a prepared independent account")
    networks = [ipaddress.ip_network(value) for value in context["networks"]]
    if (not any(args.probe_source in network for network in networks)
            or any(args.denied_source in network for network in networks)
            or len({address.version for address in (args.probe_host, args.probe_source, args.denied_source)}) != 1):
        raise PolicyError("the SSH probe sources must cover both allowed and denied connections")
    if context["local_address"] != "None" and str(args.probe_host) != context["local_address"]:
        raise PolicyError("the SSH probe destination differs from the prepared address")
    for address in (args.probe_host, args.probe_source, args.denied_source):
        with socket.socket(socket.AF_INET if address.version == 4 else socket.AF_INET6) as probe:
            probe.bind((str(address), 0))
    read_protected_file(args.known_hosts, 65536)
    for path in (args.devops_key, args.control_key, args.password_file):
        if path is not None:
            with preflight._protected_file(path, 0) as stream:
                if os.fstat(stream.fileno()).st_mode & 0o077:
                    raise PolicyError("SSH probe credentials must be private to root")
            preflight._protected_directories(path.parent, 0)
    if context["allow_password"] != bool(args.password_file):
        raise PolicyError("the SSH probe credential must match the prepared authentication method")


def _ssh(args, context, *, user, source, key, command, password=False):
    env = preflight._ENV.copy()
    batch = "yes"
    if password:
        helper = PRODUCT / "share/dss/deploy/ssh-password"
        require_executable(helper)
        env.update(SSH_ASKPASS=str(helper), SSH_ASKPASS_REQUIRE="force", DISPLAY="dss-probe",
                   DSS_SSH_PASSWORD_FILE=str(args.password_file))
        batch = "no"
    return preflight._run(
        "/usr/bin/ssh", "-F", "/dev/null", "-T", "-i", key, "-b", source, "-p", context["port"],
        "-o", f"BatchMode={batch}", "-o", "NumberOfPasswordPrompts=1", "-o", "IdentitiesOnly=yes",
        "-o", "PreferredAuthentications=" + ("password" if password else "publickey"),
        "-o", "PubkeyAuthentication=" + ("no" if password else "yes"),
        "-o", "PasswordAuthentication=" + ("yes" if password else "no"),
        "-o", "ConnectTimeout=5", "-o", "ConnectionAttempts=1", "-o", "ClearAllForwardings=yes",
        "-o", "StrictHostKeyChecking=yes", "-o", "GlobalKnownHostsFile=/dev/null",
        "-o", f"UserKnownHostsFile={args.known_hosts}", "-o", "HostKeyAlias=dss-client-activation",
        "-l", user, args.probe_host, command, env=env, stdin=subprocess.DEVNULL, timeout=30,
    )


def _journal(*args):
    result = preflight._run("/usr/bin/journalctl", *args)
    if result.returncode:
        raise PolicyError("could not verify the local OpenSSH journal")
    return result.stdout


def _password_modes(args):
    return (False, True) if args.password_file is not None else (False,)


def _probe_denial(args, context, *, password):
    _journal("--sync")
    output = _journal("-b", "--no-pager", "-u", "ssh.service", "-n", "1", "--show-cursor")
    _, separator, cursor = output.rpartition("-- cursor: ")
    if not separator or not cursor.strip():
        raise PolicyError("could not establish an OpenSSH journal cursor for the rejection probe")
    denied = _ssh(args, context, user="devops", source=args.denied_source, key=args.devops_key,
                  command=admission.PROBE_COMMAND, password=password)
    _journal("--sync")
    evidence = _journal("-b", "--no-pager", "-u", "ssh.service", "--after-cursor", cursor.strip(), "-o", "cat")
    message = f"User devops from {args.denied_source} not allowed because listed in DenyUsers"
    if denied.returncode != 255 or denied.stdout or not any(line.startswith(message) for line in evidence.splitlines()):
        raise PolicyError("the denied source did not produce an OpenSSH authentication-stage rejection")


def _probe_controls(args, context):
    result = _ssh(args, context, user=args.control_user, source=args.probe_source,
                  key=args.control_key, command="/usr/bin/id -un")
    if result.returncode or result.stdout.strip() != args.control_user:
        raise PolicyError("the independent OpenSSH control connection failed")
    for password in _password_modes(args):
        _probe_denial(args, context, password=password)


def _bootstrap(activation):
    policy = activation.verify()
    store = activation._approval_store()
    if (policy.mode != "standalone" or policy.rules or store is None or store.provider() != "disabled"
            or store.binding_publication() is not None or store.policy_generation() != policy.generation):
        raise PolicyError("formal activation requires the prepared standalone policy and disabled authorization")
    digest = read_protected_file(activation.pin, 65).decode("ascii").strip()
    return policy.generation, standalone_admission_ticket(policy.generation, digest)


def _verified_status(reply, generation):
    if reply.returncode:
        return False
    try:
        body = json.loads(reply.stdout)
    except ValueError:
        return False
    expected = {"broker": True, "mode": "standalone", "policy_available": True,
                "policy_generation": generation, "authorization": "disabled"}
    if body != {"status": "ok", "code": "OK", "version": 1, "result": expected}:
        return False
    return type(body["result"]["policy_generation"]) is int


def _abort(activation, account, record, candidate, ports):
    failures = []

    def attempt(action):
        try:
            action()
        except (KeyError, ValueError, OSError, subprocess.TimeoutExpired) as exc:
            failures.append(str(exc))

    attempt(lambda: admission.BOOT_RECEIPT.unlink(missing_ok=True))
    attempt(lambda: activation.gate.pause())
    attempt(lambda: (activation.gate.directory / admission.ACTIVATED).unlink(missing_ok=True))
    attempt(lambda: revoke_sessions(account))
    hold = record["hold"]
    attempt(lambda: _write_ssh(record, _ssh_inputs(record, (hold, candidate)), hold, ports))
    return failures


def _configure_platform(gate):
    systemctl("start", "auditd.service")
    kernel_apparmor.enforce(check_only=False, locked_gate=gate)
    kernel_audit.enforce(check_only=False, locked_gate=gate)
    systemctl("start", "dss-network.service")


def activate(args):
    activation = PolicyActivation()
    gate = activation.gate
    with install_lock(STATE), gate.writer(timeout=35):
        admission.require_unheld(gate.directory)
        record = _record()
        candidate, hold = _candidate(record), record["hold"]
        context = record["context"]
        _validate_probes(args, context)
        installation = admission.requirement(gate.directory)
        authority = gate.directory / admission.ACTIVATED
        if os.path.lexists(authority):
            admission.verify_activation(gate.directory, installation)
            try:
                admission.check_admission(gate.directory)
            except (OSError, PolicyError):
                admit_boot_locked(gate)
            else:
                try:
                    verify_host(record, candidate)
                    verify_platform()
                    gate.verify_operation_lock()
                except Exception:
                    withdraw_boot_receipt()
                    raise
            return False
        _, ports, _ = verified_ssh_service()
        current = _ssh_inputs(record, (hold, candidate))
        account = controlled_account()
        # An interrupted transaction may have reached sshd but still has no durable activation.
        try:
            admission.BOOT_RECEIPT.unlink(missing_ok=True)
            gate.pause()
            if current != hold:
                _write_ssh(record, current, hold, ports)
            preflight.inspect_ssh(preflight.SSH_CONFIG, context["networks"], controls=context["controls"],
                                  allow_password=context["allow_password"], local_address=args.probe_host,
                                  port=context["port"], groups=preflight.inspect_account()[1],
                                  candidate=candidate, service_ports=ports,
                                  keepalive=preflight.ssh_keepalive(_template(PRODUCT / "share/dss/sshd/devops.conf")))
            generation, ticket = _bootstrap(activation)
            if args.configure_platform:
                _configure_platform(gate)
            verify_platform()
            verify_closed_sockets()
            revoke_sessions(account)
            _write_ssh(record, hold, candidate, ports)
            verify_host(record, candidate)
            _probe_controls(args, context)
            with gate.drain(timeout=35):
                gate.pause(ticket=ticket)
                replace_protected_file(admission.BOOT_RECEIPT, admission.probe_receipt(installation, pid=os.getpid()))
                gate.resume()
            for password in _password_modes(args):
                result = _ssh(args, context, user="devops", source=args.probe_source,
                              key=args.devops_key, command=admission.PROBE_COMMAND, password=password)
                if not _verified_status(result, generation):
                    method = "password" if password else "public key"
                    raise PolicyError(f"the allowed source could not complete the restricted DSS command with {method}")
            verify_host(record, candidate)
            verify_platform()
            verify_closed_sockets()
            publish_boot_link(platform_boot_link(SYSTEMD), SYSTEMD / UNIT, STATE)
            systemctl("daemon-reload")
            create_if_missing(authority, installation, mode=0o644)
            admission.verify_activation(gate.directory, installation)
            replace_protected_file(admission.BOOT_RECEIPT, admission.expected_receipt(installation))
        except (Exception, KeyboardInterrupt):
            failures = _abort(activation, account, record, candidate, ports)
            if failures:
                print("dss-client activation rollback: " + " | ".join(failures), file=sys.stderr)
            raise
    return True


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    setup = parser.add_mutually_exclusive_group()
    setup.add_argument("--verify-host", action="store_true", help=argparse.SUPPRESS)
    setup.add_argument("--configure-platform", action="store_true", help="configure Client platform security before activation")
    for name in ("probe-host", "probe-source", "denied-source"):
        parser.add_argument("--" + name, type=ipaddress.ip_address)
    for name in ("known-hosts", "devops-key", "control-key", "password-file"):
        parser.add_argument("--" + name, type=Path)
    parser.add_argument("--control-user")
    args = parser.parse_args(argv)
    try:
        preflight._require_platform()
        if args.verify_host:
            verify_host(reload_ssh=True)
        else:
            mandatory = (args.probe_host, args.probe_source, args.denied_source, args.known_hosts,
                         args.devops_key, args.control_key, args.control_user)
            if any(value is None for value in mandatory):
                parser.error("activation requires the probe addresses, host keys, credentials and control user")
            newly_activated = activate(args)
    except (ValueError, OSError, KeyError, subprocess.TimeoutExpired, KeyboardInterrupt) as exc:
        print(f"dss-client activation: {exc}", file=sys.stderr)
        return 1
    if not args.verify_host:
        print("DSS Client activation verified." if newly_activated
              else "DSS Client activation was already recorded. Platform configuration verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
