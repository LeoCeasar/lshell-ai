"""Identify optional DSS systemd services that can be installed by a release."""

import re


_CHECKS = {
    (b"/opt/dss/bin/dss-network", b"--check"),
    (b"/opt/dss/bin/dss-network", b"--help"),
    (b"/opt/dss/bin/dss-platform-admission", b"--verify"),
}


def extra_unit(name):
    return re.fullmatch(r"dss-extra-[a-z0-9][a-z0-9-]{0,47}\.service", name) is not None


def extra_units(root):
    directory = root / "share/dss/systemd"
    return tuple(sorted(path.name for path in directory.glob("dss-extra-*.service") if extra_unit(path.name)))


def verify_extra_unit(data):
    """Accept manually started one-shot services without lifecycle dependencies."""
    section = b""
    service = {}
    for line in data.splitlines():
        line = line.strip()
        if not line or line.startswith((b"#", b";")):
            continue
        if line.endswith(b"\\"):
            raise ValueError("optional Client service cannot use continuations")
        if line in (b"[Unit]", b"[Service]"):
            section = line
            continue
        key, separator, value = line.partition(b"=")
        if section == b"[Unit]" and key == b"Description" and separator and value:
            continue
        if (section != b"[Service]" or not separator or not value or key in service
                or key not in (b"Type", b"ExecStart", b"User", b"Group", b"UMask", b"NoNewPrivileges", b"TimeoutStartSec")):
            raise ValueError("optional Client service has unsupported settings or dependencies")
        service[key] = value
    command = tuple(service.get(b"ExecStart", b"").split())
    if (service.get(b"Type") != b"oneshot" or command not in _CHECKS
            or service.get(b"NoNewPrivileges") != b"yes"):
        raise ValueError("optional Client service must run a fixed DSS diagnostic with NoNewPrivileges")
