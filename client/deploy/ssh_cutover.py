"""Durable, fail-closed SSH maintenance admission for Client installation."""

import base64
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import stat
from tempfile import NamedTemporaryFile

from preflight import _protected_directories, _protected_file, _read_sshd, _run


JOURNAL = "ssh-cutover.json"
_HOLD = b"""# BEGIN DSS installation hold
Match User devops
    DenyUsers devops
Match all
# END DSS installation hold
"""
_SYSTEMCTL = Path("/usr/bin/systemctl")
_SSH_DEFAULTS = Path("/etc/default/ssh")


@contextmanager
def install_lock(directory, *, inherited=None):
    owner = os.geteuid()
    _protected_directories(directory.parent, owner)
    try:
        directory.mkdir(mode=0o700)
    except FileExistsError:
        pass
    else:
        _sync_directory(directory.parent)
    _protected_directories(directory, owner)
    info = directory.lstat()
    if info.st_uid != owner or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("Client install state directory is not private")
    path = directory / "install.lock"
    fd = inherited
    if fd is None:
        fd = os.open(path, os.O_CREAT | os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        if inherited is not None:
            current = path.lstat()
            if (info.st_dev, info.st_ino) != (current.st_dev, current.st_ino):
                raise ValueError("inherited Client install lock does not match the protected lock")
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o600):
            raise ValueError("Client install lock is not protected")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield fd
    finally:
        if inherited is None:
            os.close(fd)


def _sync_directory(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def replace_file(path, contents, *, mode, owner, group=-1, unchanged):
    """Stage permissions and data before replacing an expected file name."""
    _protected_directories(path.parent, owner)
    with NamedTemporaryFile(prefix=".dss-install-", dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            os.fchown(stream.fileno(), owner, group)
            os.fchmod(stream.fileno(), mode)
            stream.write(contents)
            stream.flush()
            os.fsync(stream.fileno())
            unchanged()
            os.replace(temporary, path)
            _sync_directory(path.parent)
        finally:
            temporary.unlink(missing_ok=True)


def new_file(path, contents, *, mode):
    def missing():
        if os.path.lexists(path):
            raise ValueError(f"refusing to overwrite an existing file: {path}")

    replace_file(path, contents, mode=mode, owner=os.geteuid(), unchanged=missing)


def saved_cutover(directory):
    path = directory / JOURNAL
    if not os.path.lexists(path):
        return None
    with _protected_file(path, os.geteuid()) as stream:
        if stat.S_IMODE(os.fstat(stream.fileno()).st_mode) != 0o600:
            raise ValueError("Client installation journal is not private")
        raw = stream.read(4_500_001)
    if len(raw) > 4_500_000:
        raise ValueError("Client installation journal exceeds the size limit")
    record = json.loads(raw)
    keys = {"version", "config", "original", "hold", "inputs", "context", "metadata"}
    if (not isinstance(record, dict) or record.keys() != keys or record["version"] != 1
            or not isinstance(record["inputs"], dict) or not isinstance(record["context"], dict)
            or not isinstance(record["metadata"], list) or len(record["metadata"]) != 3
            or any(type(value) is not int for value in record["metadata"])):
        raise ValueError("invalid Client installation journal")
    for key in ("original", "hold"):
        record[key] = base64.b64decode(record[key], validate=True)
    return record


def hold_ssh(config, directory, *, expected, inputs, context, verify, quarantine, reload_service):
    """Publish a verified hold after recording the original bytes durably."""
    owner = os.geteuid()

    def metadata():
        info = config.lstat()
        return [info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)]

    original_metadata = metadata()
    record = saved_cutover(directory)
    if record is None:
        if any(marker in expected for marker in (b"# BEGIN DSS installation hold", b"# END DSS installation hold")):
            raise ValueError("OpenSSH already has an installation hold without its journal")
        separator = b"\n" if expected and not expected.endswith(b"\n") else b""
        hold = expected + separator + _HOLD
        verify(hold)
        stored = {"version": 1, "config": str(config), "inputs": inputs, "context": context, "metadata": original_metadata,
                  "original": base64.b64encode(expected).decode("ascii"), "hold": base64.b64encode(hold).decode("ascii")}
        new_file(directory / JOURNAL, json.dumps(stored, sort_keys=True).encode("utf-8"), mode=0o600)
    else:
        if (record["config"] != str(config) or record["inputs"] != inputs or record["context"] != context):
            raise ValueError("pending installation uses different release or OpenSSH inputs")
        if expected not in (record["original"], record["hold"]) or record["metadata"] != original_metadata:
            raise ValueError("OpenSSH main configuration changed outside the installation")
        hold = record["hold"]
        verify(hold)

    def unchanged():
        if _read_sshd(config) != expected or metadata() != original_metadata:
            raise ValueError("OpenSSH main configuration changed during installation")

    unchanged()
    if expected != hold:
        replace_file(config, hold, mode=original_metadata[2], owner=owner, group=original_metadata[1], unchanged=unchanged)
    reload_service()
    if _read_sshd(config) != hold or metadata() != original_metadata:
        raise ValueError("OpenSSH installation hold changed at reload")
    quarantine()


def systemctl(*args):
    result = _run(_SYSTEMCTL, *args)
    if result.returncode:
        raise ValueError(f"systemctl {args[0]} failed: {(result.stderr or result.stdout).strip()}")
    return result.stdout


def _unit_fields(unit, *names):
    text = systemctl("show", unit, *(f"--property={name}" for name in names))
    fields = {}
    for line in text.splitlines():
        key, separator, value = line.partition("=")
        if separator:
            fields[key] = fields[key] + "\n" + value if key in fields else value
    return fields


def _commands(value):
    return re.findall(r"\bpath=(\S+) ; argv\[\]=(.*?) ;", value)


def _listener_identity(process):
    # OpenSSH can preserve its PID on HUP. Linux proc stat fields 22 and 28
    # identify the process start and the initial stack of the executed image.
    _, delimiter, fields = (process / "stat").read_text().rpartition(") ")
    fields = fields.split()
    if not delimiter or len(fields) < 26 or not fields[25].isdecimal() or int(fields[25]) == 0:
        raise ValueError("the running OpenSSH execution identity could not be established")
    return process.name, fields[19], fields[25]


def _verified_listener(process):
    identity = _listener_identity(process)
    executable = (process / "exe").readlink()
    title = (process / "cmdline").read_bytes().rstrip(b"\0")
    if executable != Path("/usr/sbin/sshd") or not re.fullmatch(
            rb"sshd: /usr/sbin/sshd -D \[listener\] [0-9]+ of [0-9]+-[0-9]+ startups", title):
        raise ValueError("the running OpenSSH listener does not use the supported configuration")
    if _listener_identity(process) != identity:
        raise ValueError("the running OpenSSH listener changed during verification")
    return identity


def verified_ssh_service():
    """Return the service action, socket ports and current listener execution identity."""
    empty = ("Environment", "PassEnvironment", "RootDirectory", "RootImage", "BindPaths", "BindReadOnlyPaths",
             "TemporaryFileSystem", "ExecStartPost", "ExecSearchPath")
    service = _unit_fields("ssh.service", "LoadState", "ActiveState", "MainPID", "ExecStart", "ExecStartPre", "ExecReload",
                           "EnvironmentFiles", *empty)
    definitions = {
        "ExecStart": [("/usr/sbin/sshd", "/usr/sbin/sshd -D $SSHD_OPTS")],
        "ExecStartPre": [("/usr/sbin/sshd", "/usr/sbin/sshd -t")],
        "ExecReload": [("/usr/sbin/sshd", "/usr/sbin/sshd -t"), ("/bin/kill", "/bin/kill -HUP $MAINPID")],
    }
    if (service.get("LoadState") != "loaded" or any(service.get(field, "") != "" for field in empty)
            or service.get("EnvironmentFiles") != "/etc/default/ssh (ignore_errors=yes)"
            or any(_commands(service.get(field, "")) != expected for field, expected in definitions.items())):
        raise ValueError("the active OpenSSH unit does not use the supported main configuration and reload commands")
    if os.path.lexists(_SSH_DEFAULTS):
        _protected_directories(_SSH_DEFAULTS.parent, os.geteuid())
        with _protected_file(_SSH_DEFAULTS, os.geteuid()) as stream:
            configured = [line.strip() for line in stream.read(16385).decode("ascii").splitlines()
                          if line.strip() and not line.lstrip().startswith("#")]
        if configured not in ([], ["SSHD_OPTS="], ['SSHD_OPTS=""'], ["SSHD_OPTS=''"]):
            raise ValueError("OpenSSH service options may override the verified configuration")
    socket = _unit_fields("ssh.socket", "ActiveState", "Accept", "Triggers", "Listen")
    ports = set()
    if socket.get("ActiveState") == "active":
        if socket.get("Accept") != "no" or socket.get("Triggers") != "ssh.service":
            raise ValueError("unsupported OpenSSH socket activation")
        addresses = re.findall(r"(\S+):([0-9]+) \(Stream\)", socket.get("Listen", ""))
        if not addresses:
            raise ValueError("could not verify the OpenSSH listening ports")
        ports.update(int(port) for _, port in addresses)
    if service.get("ActiveState") == "active":
        pid = service.get("MainPID", "")
        if not pid.isdecimal() or int(pid) <= 1:
            raise ValueError("OpenSSH listener PID is unavailable")
        return "reload", ports, _verified_listener(Path("/proc") / pid)
    if ports and service.get("ActiveState") == "inactive":
        return "start", ports, None
    raise ValueError("the local OpenSSH service and socket are unavailable")


def reload_verified_ssh(expected_ports):
    """Wait for the stock listener to finish executing its new configuration."""
    from time import monotonic, sleep

    selected, ports, previous = verified_ssh_service()
    if ports != expected_ports:
        raise ValueError("OpenSSH listening ports changed before reload")
    systemctl(selected, "ssh.service")
    deadline = monotonic() + 8
    while True:
        try:
            action, ports, listener = verified_ssh_service()
            if action == "reload" and ports == expected_ports and listener != previous:
                return
        except (OSError, ValueError):
            if monotonic() >= deadline:
                raise
        if monotonic() >= deadline:
            raise ValueError("OpenSSH listener did not reload the Client configuration")
        sleep(0.05)
