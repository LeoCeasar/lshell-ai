"""Run the fixed DSS CLI when stock lshell starts an external command."""

import os
import shlex
import sys

from dss_client.policy.compiler import DSSCTL_ENTRY


def main(argv=None):
    arguments = sys.argv[1:] if argv is None else argv
    if len(arguments) != 2 or arguments[0] != "-c":
        return 126
    try:
        command = shlex.split(arguments[1])
    except ValueError:
        return 126
    if not command or command[0] != DSSCTL_ENTRY:
        return 126
    os.execv(DSSCTL_ENTRY, command)
