"""Render a candidate OpenSSH profile without modifying the active server."""

from collections.abc import Iterable
from ipaddress import ip_network
import re


SSH_FORCE_COMMAND = "/opt/dss/bin/dss-shell --ssh-session"


def _replace_line(text: str, pattern: str, replacement: str) -> str:
    result, matches = re.subn(pattern, lambda _: replacement, text, flags=re.MULTILINE)
    if matches != 1:
        raise ValueError(f"unexpected DSS SSH template, expected one {pattern!r} line")
    return result


def render_devops_rules(
    template: str,
    source_networks: Iterable[str] | None = None,
    *,
    allow_password: bool = False,
) -> str:
    """Render admin-supplied CIDRs and optional public-key-or-password login."""
    result = template
    if source_networks is not None:
        networks = tuple(dict.fromkeys(ip_network(source) for source in source_networks))
        if not networks or any(network.prefixlen == 0 for network in networks):
            raise ValueError("at least one specific trusted source network is required")
        match_list = ",".join(["*", *(f"!{network}" for network in networks)])
        result = _replace_line(
            result, r"^Match User devops Address [^\n]+$",
            f"Match User devops Address {match_list}",
        )
    if allow_password:
        result = _replace_line(
            result, r"^    PasswordAuthentication no$", "    PasswordAuthentication yes",
        )
        result = _replace_line(
            result, r"^    AuthenticationMethods publickey$",
            "    AuthenticationMethods publickey password",
        )
    return result


def validate_sftp_subsystem(effective_sshd_config: str) -> None:
    """Accept only the tested external Ubuntu SFTP subsystem, or no subsystem.

    The caller must obtain the effective configuration from a successful
    sshd evaluation and separately verify access with the installed lshell.
    """
    entries = []
    for line in effective_sshd_config.splitlines():
        fields = line.split()
        if [field.lower() for field in fields[:2]] == ["subsystem", "sftp"]:
            entries.append(fields[2:])
    if entries and entries != [["/usr/lib/openssh/sftp-server"]]:
        raise ValueError("unsupported SFTP subsystem for DSS shell enforcement")


def validate_effective_sshd_profile(effective_sshd_config: str) -> None:
    """Reject server-level SSH settings incompatible with the tested shell entry."""
    force_commands = []
    for line in effective_sshd_config.splitlines():
        fields = line.split(maxsplit=1)
        if fields and fields[0].lower() == "forcecommand":
            force_commands.append(fields[1:])
    if force_commands not in ([["none"]], [[SSH_FORCE_COMMAND]]):
        raise ValueError("unsupported forced SSH command for DSS shell enforcement")
    validate_sftp_subsystem(effective_sshd_config)
