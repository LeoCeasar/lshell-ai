"""Retention maintenance for independently owned execution audit stores."""

import os
import pwd

from .execution_log import EXECUTION_LOG, GUARD_EXECUTION_LOG, ExecutionLog
from .native import NATIVE_EXECUTION_LOG


def main():
    uid = os.geteuid()
    if uid == 0:
        directories = (EXECUTION_LOG,)
        if os.path.lexists(NATIVE_EXECUTION_LOG):
            directories += (NATIVE_EXECUTION_LOG,)
    elif uid == pwd.getpwnam("dss-guard").pw_uid:
        directories = (GUARD_EXECUTION_LOG,)
    else:
        raise SystemExit("execution log rotation requires its service account")
    for directory in directories:
        ExecutionLog(directory).rotate()
    return 0
