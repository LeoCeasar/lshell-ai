"""Prepare a read-only installation preview on a DSS Client host."""

import argparse
from difflib import unified_diff
from email.parser import BytesHeaderParser
import grp
import hashlib
import importlib.util
import ipaddress
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile, BadZipFile


CLIENT = Path(__file__).resolve().parents[1]
try:
    from dss_client.shell.integration import render_devops_rules, validate_effective_sshd_profile
except ModuleNotFoundError as error:
    if error.name not in ("dss_client", "dss_client.shell", "dss_client.shell.integration"):
        raise
    # Initial setup needs only the standalone SSH renderer from its protected release directory.
    source = CLIENT / "src/dss_client/shell/integration.py"
    spec = importlib.util.spec_from_file_location("dss_install_shell_integration", source)
    integration = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(integration)
    render_devops_rules = integration.render_devops_rules
    validate_effective_sshd_profile = integration.validate_effective_sshd_profile


SSHD = Path("/usr/sbin/sshd")
SSH_CONFIG = Path("/etc/ssh/sshd_config")
SSH_TEMPLATE = CLIENT / "security/sshd/devops.conf"
BEGIN = b"# BEGIN DSS devops"
END = b"# END DSS devops"
LSHELL_VERSION = "0.12.0rc1"
_MANIFEST_LINE = re.compile(r"([a-f0-9]{64})  ([A-Za-z0-9_.+-]+\.whl)")
_ADMIN_GROUPS = {
    "root", "adm", "sudo", "wheel", "docker", "disk", "lxd", "incus", "libvirt", "kvm", "shadow", "systemd-journal",
    "dss-runtime", "crontab", "daemon",
}
_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/root", "LC_ALL": "C"}


def candidate_sshd(current, template, networks, *, allow_password=False):
    rules = render_devops_rules(template, networks, allow_password=allow_password)
    block = BEGIN + b"\n" + rules.rstrip().encode("utf-8") + b"\n" + END + b"\n"
    lines = current.splitlines(keepends=True)
    starts = [index for index, line in enumerate(lines) if line.rstrip(b"\r\n") == BEGIN]
    ends = [index for index, line in enumerate(lines) if line.rstrip(b"\r\n") == END]
    if not starts and not ends:
        separator = b"\n" if current and not current.endswith(b"\n") else b""
        return current + separator + block
    if len(starts) != 1 or len(ends) != 1 or starts[0] >= ends[0]:
        raise ValueError("missing, duplicated or reversed DSS SSH block markers")
    directives = [line.partition(b"#")[0].strip().lower() for line in lines[starts[0] + 1:ends[0]]]
    directives = [line.split() for line in directives if line]
    matches = [line for line in directives if line[0].partition(b"=")[0] == b"match"]
    if (len(matches) != 3 or len(matches[0]) != 5 or matches[0][:4] != [b"match", b"user", b"devops", b"address"]
            or matches[1:] != [[b"match", b"user", b"devops"], [b"match", b"all"]]
            or directives[0] != matches[0] or directives[-1] != matches[-1]
            or any(line[0].partition(b"=")[0] == b"include" for line in directives)):
        raise ValueError("existing DSS SSH block is not confined to the dedicated account")
    return b"".join(lines[:starts[0]]) + block + b"".join(lines[ends[0] + 1:])


def ssh_keepalive(template):
    intervals = re.findall(r"^    ClientAliveInterval (240|300)$", template, flags=re.MULTILINE)
    if len(intervals) != 1:
        raise ValueError("invalid DSS SSH keepalive in the release template")
    return intervals[0]


def verify_ssh_template_exchange(previous, offered):
    """Keep automatic release changes within the marked devops SSH profile."""
    prior, next_interval = ssh_keepalive(previous), ssh_keepalive(offered)
    if offered != previous.replace(f"    ClientAliveInterval {prior}\n", f"    ClientAliveInterval {next_interval}\n"):
        raise ValueError("the SSH release changes settings outside the supported keepalive interval")
    return prior, next_interval


def source_probes(networks, *, additional=()):
    parsed = tuple(ipaddress.ip_network(source) for source in networks)
    examined = tuple(ipaddress.ip_network(source) for source in additional)
    if not parsed or any(network.prefixlen == 0 for network in parsed):
        raise ValueError("at least one specific trusted source network is required")
    probes = {}
    for version, address_type in ((4, ipaddress.IPv4Address), (6, ipaddress.IPv6Address)):
        family = [network for network in parsed if network.version == version]
        if any(network.prefixlen == 0 for network in ipaddress.collapse_addresses(family)):
            raise ValueError("specific trusted sources must leave a rejected range")
        maximum = (1 << address_type(0).max_prefixlen) - 1
        values = {0, maximum}
        for network in (*family, *(item for item in examined if item.version == version)):
            first, last = int(network.network_address), int(network.broadcast_address)
            values.update((first, last))
            if first:
                values.add(first - 1)
            if last < maximum:
                values.add(last + 1)
        for value in sorted(values):
            address = address_type(value)
            probes[str(address)] = any(address in network for network in family)
    return probes


def _ssh_pattern(pattern, name):
    return re.fullmatch(re.escape(pattern).replace(r"\*", ".*").replace(r"\?", "."), name) is not None


def check_devops_profile(effective, *, allowed, allow_password=False, groups=("devops",), keepalive="300"):
    validate_effective_sshd_profile(effective)
    fields = {}
    for line in effective.splitlines():
        key, _, value = line.partition(" ")
        fields.setdefault(key.lower(), []).append(value)
    expected = {
        "pubkeyauthentication": "yes", "passwordauthentication": "yes" if allow_password else "no",
        "authenticationmethods": "publickey password" if allow_password else "publickey",
        "kbdinteractiveauthentication": "no", "permitemptypasswords": "no", "permittty": "yes",
        "permituserrc": "no", "permituserenvironment": "no", "disableforwarding": "yes",
        "permittunnel": "no", "maxsessions": "1", "clientaliveinterval": keepalive, "clientalivecountmax": "1",
        "loglevel": "VERBOSE", "usepam": "yes",
    }
    for key, value in expected.items():
        if fields.get(key) != [value]:
            raise ValueError(f"unexpected effective SSH value for devops: {key}")
    for line in fields.get("acceptenv", []):
        if any(name not in ("LANG", "LC_*") for name in line.split()):
            raise ValueError("unexpected SSH environment variables for devops")
    denied = [name for line in fields.get("denyusers", []) for name in line.split()]
    if allowed and any(_ssh_pattern(name.partition("@")[0], "devops") for name in denied):
        raise ValueError("devops is denied on an allowed source")
    if not allowed and "devops" not in denied:
        raise ValueError("effective SSH profile lacks devops source denial")
    if allowed:
        users = " ".join(fields.get("allowusers", [])).split()
        if users and not any("@" not in pattern and _ssh_pattern(pattern, "devops") for pattern in users):
            raise ValueError("cannot verify devops access under effective SSH AllowUsers")
        group_allows = " ".join(fields.get("allowgroups", [])).split()
        group_denies = " ".join(fields.get("denygroups", [])).split()
        if group_allows and not any(_ssh_pattern(pattern, group) for group in groups for pattern in group_allows):
            raise ValueError("devops is excluded by effective SSH AllowGroups")
        if any(_ssh_pattern(pattern, group) for group in groups for pattern in group_denies):
            raise ValueError("devops is excluded by effective SSH DenyGroups")


def _protected_directories(directory, owner):
    if not directory.is_absolute() or ".." in directory.parts:
        raise ValueError("deployment paths must be absolute and normalized")
    for path in (directory, *directory.parents):
        info = path.lstat()
        system_temporary = info.st_uid == 0 and info.st_mode & stat.S_ISVTX and path != directory
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, owner)
                or (info.st_mode & 0o022 and not system_temporary)):
            raise ValueError(f"deployment directory is not protected: {path}")


def _protected_file(path, owner):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    stream = os.fdopen(fd, "rb")
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, owner) or info.st_mode & 0o022 or info.st_nlink != 1:
        stream.close()
        raise ValueError(f"deployment file is not protected: {path}")
    return stream


def file_sha256(stream):
    digest = hashlib.sha256()
    for chunk in iter(lambda: stream.read(1048576), b""):
        digest.update(chunk)
    return digest.hexdigest()


def inspect_wheels(directory, *, owner=0):
    _protected_directories(directory, owner)
    supplied = {}
    with _protected_file(directory / "SHA256SUMS", owner) as manifest:
        contents = manifest.read(65537)
    if len(contents) > 65536:
        raise ValueError("release manifest is too large")
    for line in contents.decode("ascii").splitlines():
        match = _MANIFEST_LINE.fullmatch(line)
        if not match or match[2] in supplied:
            raise ValueError("invalid or duplicate entry in release manifest")
        supplied[match[2]] = match[1]
    if set(supplied) != {wheel.name for wheel in directory.glob("*.whl")}:
        raise ValueError("wheelhouse does not match its release manifest")
    groups = {}
    for filename in supplied:
        project, _, version_tag = filename.partition("-")
        groups.setdefault(project.lower(), []).append(version_tag.partition("-")[0])
    if groups.get("limited_shell") != [LSHELL_VERSION]:
        raise ValueError(f"wheelhouse must contain the pinned lshell {LSHELL_VERSION} wheel")
    if any(len(groups.get(project, [])) != 1 for project in ("dss_client", "dss_shared")):
        raise ValueError("wheelhouse must contain one Client and one Shared wheel")
    wheels = []
    for filename in sorted(supplied):
        path = directory / filename
        with _protected_file(path, owner) as stream:
            if file_sha256(stream) != supplied[filename]:
                raise ValueError(f"release wheel checksum mismatch: {filename}")
        wheels.append(path)
    return wheels


def _run(program, *args, env=None, timeout=10, **options):
    return subprocess.run([str(program), *map(str, args)], capture_output=True, text=True,
                          timeout=timeout, env=_ENV if env is None else env, **options)


def _sshd(*args):
    result = _run(SSHD, *args)
    if result.returncode:
        raise ValueError("OpenSSH rejected the configuration: " + result.stderr.strip())
    return result


def _read_sshd(config):
    _protected_directories(config.parent, os.geteuid())
    with _protected_file(config, os.geteuid()) as stream:
        data = stream.read(1_048_577)
    if len(data) > 1_048_576:
        raise ValueError("OpenSSH main configuration exceeds 1 MiB")
    return data


def _ssh_inputs(config):
    trace = _sshd("-t", "-ddd", "-f", config).stderr
    includes = re.findall(r"^debug[123]: .*: including (.+)$", trace, flags=re.MULTILINE)
    current = {path: _read_sshd(path) for path in (config, *(Path(filename) for filename in includes))}
    addresses, local_addresses = [], []
    for condition in re.findall(r"^debug3: checking syntax for 'Match (.*)'$", trace, flags=re.MULTILINE | re.IGNORECASE):
        pieces = condition.split()
        for criterion, value in zip(pieces[::2], pieces[1::2]):
            key = criterion.lower()
            if key in ("address", "localaddress"):
                ranges = addresses if key == "address" else local_addresses
                for network in value.split(","):
                    network = network.removeprefix("!")
                    if network == "*":
                        continue
                    ranges.append(str(ipaddress.ip_network(network)))
            elif key in ("host", "rdomain"):
                raise ValueError(f"cannot verify the existing OpenSSH Match {criterion} with address probes")
    return current, addresses, local_addresses


def _listening_ports(config):
    # Listening directives are global. Supply a complete connection selector
    # because OpenSSH also evaluates existing Match conditions when dumping them.
    effective = _sshd("-T", "-f", config, "-C", "user=root,host=localhost,addr=127.0.0.1,laddr=127.0.0.1,lport=22").stdout
    ports = re.findall(r"^port ([0-9]+)$", effective, flags=re.MULTILINE)
    addresses = re.findall(r"^listenaddress (\S+)$", effective, flags=re.MULTILINE)
    return {int(port) for port in (*ports, *(address.rpartition(":")[2] for address in addresses))}


def inspect_ssh(config, networks, *, controls, allow_password=False, local_address=None, port=22, groups=("devops",),
                candidate=None, hold=False, service_ports=(), keepalive="300"):
    """Use the real parser and preserve existing non-DSS connection profiles."""
    current, prior_networks, prior_local_networks = _ssh_inputs(config)
    probes = source_probes(networks, additional=prior_networks)
    local_probes = source_probes(("127.0.0.1/32",), additional=prior_local_networks) if prior_local_networks else {}
    ports = sorted({port, *_listening_ports(config), *service_ports})
    if candidate is None:
        candidate = candidate_sshd(current[config], SSH_TEMPLATE.read_text(), networks, allow_password=allow_password)
    with TemporaryDirectory(prefix="dss-ssh-preview-") as area:
        path = Path(area) / "sshd_config"
        path.write_bytes(candidate)
        _sshd("-t", "-f", path)
        for address, allowed in probes.items():
            ipv6 = ":" in address
            locals_for_source = {item for item in local_probes if (":" in item) == ipv6}
            locals_for_source.add(str(local_address) if local_address else ("::" if ipv6 else "0.0.0.0"))
            for local in sorted(locals_for_source):
                for listen_port in ports:
                    connection = f"host={address},addr={address},laddr={local},lport={listen_port}"
                    _compare_profiles(config, path, controls, connection, allowed, allow_password, groups,
                                      hold=hold, keepalive=keepalive)
    if _ssh_inputs(config)[0] != current:
        raise ValueError("OpenSSH configuration or its Include files changed during preflight")
    return candidate


def _compare_profiles(config, candidate, controls, connection, allowed, allow_password, groups, *, hold, keepalive):
    devops = _sshd("-T", "-f", candidate, "-C", f"user=devops,{connection}").stdout
    if hold:
        denied = [name for line in devops.splitlines() if line.startswith("denyusers ") for name in line.split()[1:]]
        if "devops" not in denied:
            raise ValueError("OpenSSH installation hold does not deny the dedicated account")
    else:
        check_devops_profile(devops, allowed=allowed, allow_password=allow_password, groups=groups, keepalive=keepalive)
    for user in controls:
        selector = f"user={user},{connection}"
        previous = _sshd("-T", "-f", config, "-C", selector).stdout
        changed = _sshd("-T", "-f", candidate, "-C", selector).stdout
        if previous != changed:
            raise ValueError(f"effective SSH profile would change for {user} ({connection})")


def _sudo_denied(result):
    message = (result.stdout + result.stderr).strip()
    return result.returncode in (0, 1) and re.fullmatch(r"User devops is not allowed to run sudo on [A-Za-z0-9_.-]+\.", message)


def inspect_account():
    home = Path("/home/devops")
    try:
        account = pwd.getpwnam("devops")
    except KeyError:
        if os.path.lexists(home) or any(group.gr_name == "devops" for group in grp.getgrall()):
            raise ValueError("devops home or primary group exists without its account")
        return "create devops and its dedicated group; verify effective privileges after creating the locked account", ("devops",)
    if account.pw_uid <= 0 or account.pw_dir != str(home) or account.pw_gid <= 0:
        raise ValueError("existing devops account does not have the dedicated UID, GID and home layout")
    identities = pwd.getpwall()
    if any(item.pw_name != "devops" and item.pw_uid == account.pw_uid for item in identities):
        raise ValueError("devops shares a UID with another account")
    primary = grp.getgrgid(account.pw_gid)
    if (primary.gr_name != "devops" or any(member != "devops" for member in primary.gr_mem)
            or any(item.pw_name != "devops" and item.pw_gid == account.pw_gid for item in identities)
            or any(group.gr_gid == account.pw_gid and group.gr_name != "devops" for group in grp.getgrall())):
        raise ValueError("devops shares its primary group with another account")
    home_info = home.lstat()
    if not stat.S_ISDIR(home_info.st_mode) or home_info.st_uid != account.pw_uid or home_info.st_mode & 0o022:
        raise ValueError("existing devops home is not protected")
    gids = os.getgrouplist("devops", account.pw_gid)
    groups = tuple(grp.getgrgid(gid).gr_name for gid in gids)
    if _ADMIN_GROUPS.intersection(groups):
        raise ValueError("devops belongs to a privileged group")
    if not _sudo_denied(_run("/usr/bin/sudo", "-n", "-l", "-U", "devops")):
        raise ValueError("sudo rights for devops are granted or could not be verified")
    check_socket = """
import os, sys
sys.exit(any(os.access(path, os.W_OK) for path in sys.argv[1:]))
"""
    result = _run("/usr/bin/python3", "-I", "-c", check_socket, "/run/docker.sock",
                  f"/run/user/{account.pw_uid}/docker.sock", user=account.pw_uid, group=account.pw_gid, extra_groups=gids)
    if result.returncode:
        raise ValueError("Docker socket access for devops is granted or could not be verified")
    check_spool = """
import os, sys
sys.exit(any(os.access(path, os.X_OK) for path in sys.argv[1:]))
"""
    result = _run("/usr/bin/python3", "-I", "-c", check_spool, "/var/spool/cron/crontabs", "/var/spool/cron/atjobs",
                  "/var/spool/cron/atspool", user=account.pw_uid, group=account.pw_gid, extra_groups=gids)
    if result.returncode:
        raise ValueError("scheduler spool access for devops is granted or could not be verified")
    return "retain devops and its dedicated group", groups


def resolve_wheelhouse(wheels):
    for wheel in wheels:
        with _protected_file(wheel, os.geteuid()) as stream, ZipFile(stream) as archive:
            entries = [name for name in archive.namelist() if name.count("/") == 1 and name.endswith(".dist-info/METADATA")]
            if len(entries) != 1:
                raise ValueError(f"invalid dependency metadata in {wheel.name}")
            with archive.open(entries[0]) as metadata:
                contents = metadata.read(1_048_577)
            if len(contents) > 1_048_576:
                raise ValueError(f"dependency metadata is too large in {wheel.name}")
            if any("@" in field for field in BytesHeaderParser().parsebytes(contents).get_all("Requires-Dist", [])):
                raise ValueError(f"direct dependency source is forbidden in {wheel.name}")
    with TemporaryDirectory(prefix="dss-wheel-preview-") as target:
        result = _run("/usr/bin/python3", "-I", "-B", "-m", "pip", "--isolated", "download", "--dest", target,
                      "--only-binary=:all:", "--no-index", "--no-input", "--no-cache-dir", "--disable-pip-version-check", *wheels,
                      env={**_ENV, "PIP_CONFIG_FILE": os.devnull}, timeout=60)
    if result.returncode:
        raise ValueError("cannot resolve the Client wheelhouse offline: " + result.stderr.strip())


def _require_platform():
    if sys.platform != "linux" or os.geteuid() != 0 or os.getuid() != 0:
        raise ValueError("Client deployment requires root on a supported Linux host")
    release = dict(line.split("=", 1) for line in Path("/etc/os-release").read_text().splitlines() if "=" in line)
    version = release.get("VERSION_ID", "").strip('"')
    python = {"22.04": (3, 10), "24.04": (3, 12)}.get(version)
    if release.get("ID", "").strip('"') != "ubuntu" or python is None:
        raise ValueError("the current Client release targets Ubuntu 22.04 and 24.04")
    if sys.version_info[:2] != python:
        raise ValueError(f"Client deployment requires the Ubuntu {version} system Python {python[0]}.{python[1]}")


def deployment_parser(flag=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    if flag is None:
        mode = parser.add_mutually_exclusive_group(required=True)
        mode.add_argument("--preview", action="store_true", help="validate and preview the existing host")
        mode.add_argument("--prepare", action="store_true", help="prepare Client services with SSH admission held")
    else:
        parser.add_argument(flag, action="store_true", required=True)
    parser.add_argument("--user", default="devops", choices=("devops",))
    artifacts = parser.add_mutually_exclusive_group(required=True)
    artifacts.add_argument("--wheelhouse", type=Path)
    if flag is None:
        artifacts.add_argument("--from-source", action="store_true", help="build or reuse the local source wheelhouse")
    parser.add_argument("--source", action="append", help="approved SSH source CIDR, repeat as needed")
    parser.add_argument("--allow-password", action="store_true")
    parser.add_argument("--ssh-control-user", action="append", default=[])
    parser.add_argument("--ssh-local-address", type=ipaddress.ip_address)
    parser.add_argument("--ssh-port", type=int, default=22)
    return parser


def deployment_inputs(args):
    _require_platform()
    networks = args.source or ["192.168.0.0/16", "10.7.0.0/24"]
    if not 1 <= args.ssh_port <= 65535:
        raise ValueError("invalid OpenSSH port")
    controls = {"root", *args.ssh_control_user}
    if any(not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]*\$?", user) or user == "devops" for user in controls):
        raise ValueError("invalid OpenSSH control account")
    if any(item.pw_name == "aiops" for item in pwd.getpwall()):
        controls.add("aiops")
    for user in controls:
        pwd.getpwnam(user)
    return networks, sorted(controls)


def main(argv=None):
    return preview(deployment_parser("--preview").parse_args(argv))


def preview(args):
    from local_entries import inspect_local_entries
    from pam_cutover import inspect_pam

    try:
        networks, controls = deployment_inputs(args)
        pam = inspect_pam()
        local_entries = inspect_local_entries()
        wheels = inspect_wheels(args.wheelhouse.absolute())
        resolve_wheelhouse(wheels)
        account, groups = inspect_account()
        original = _read_sshd(SSH_CONFIG)
        candidate = inspect_ssh(SSH_CONFIG, networks, controls=sorted(controls), allow_password=args.allow_password,
                                local_address=args.ssh_local_address, port=args.ssh_port, groups=groups)
        if _read_sshd(SSH_CONFIG) != original:
            raise ValueError("OpenSSH main configuration changed during preflight")
    except (BadZipFile, KeyError, OSError, ValueError, subprocess.TimeoutExpired) as error:
        print(f"dss-client preflight: {error}", file=sys.stderr)
        return 1
    print(f"Account: {account}")
    print("Wheels:", ", ".join(wheel.name for wheel in wheels))
    print("Default policy: standalone / disabled")
    print("Target services: DSS Broker, Guard, HTTP worker and execution-log timer")
    print("devops user manager: mask its systemd instance and disable linger during installation")
    sys.stdout.writelines(unified_diff(original.decode("utf-8").splitlines(keepends=True),
                                      candidate.decode("utf-8").splitlines(keepends=True),
                                      fromfile=str(SSH_CONFIG), tofile=str(SSH_CONFIG) + " (candidate)"))
    sys.stdout.writelines(unified_diff(pam.original.decode("utf-8").splitlines(keepends=True),
                                      pam.candidate.decode("utf-8").splitlines(keepends=True),
                                      fromfile=str(pam.path), tofile=str(pam.path) + " (candidate)"))
    for name, after in local_entries.candidates.items():
        before = local_entries.originals[name][0]
        if before != after:
            path = str(local_entries.etc / name)
            sys.stdout.writelines(unified_diff((before or b"").decode("utf-8").splitlines(keepends=True),
                                              after.decode("utf-8").splitlines(keepends=True),
                                              fromfile=path, tofile=path + " (candidate)"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
