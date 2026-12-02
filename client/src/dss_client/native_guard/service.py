"""Independent non-root Guard service with a private execution log."""

import logging
import os
from pathlib import Path
import pwd
import signal
from threading import Event

from dss_shared.protocol import Response

from dss_client.audit.execution_log import GUARD_EXECUTION_LOG, ExecutionEvent, ExecutionLog
from dss_client.broker.execution import OperationSlots
from dss_client.broker.socket_server import Endpoint, serve, socket_from_supervisor
from dss_client.handlers.gpu import GPU_COMMANDS
from dss_client.handlers.system import SYSTEM_COMMANDS
from dss_client.policy.diagnostics import load_activated_diagnostics
from dss_client.policy.gate import PublicationGate
from dss_client.policy.snapshot import ACTIVATED_GUARD_POLICY, load_execution_snapshot
from .lease import confirm_online
from .runner import Guard, _linux_no_new_privileges


GUARD_SOCKET = Path("/run/dss/guard.sock")
_LOG = logging.getLogger(__name__)


def dispatcher(policy_reader, execution_log, *, slots=OperationSlots.for_uid, diagnostics_reader=None):
    def audit(record):
        capture = record.capture
        try:
            execution_log.append(ExecutionEvent(
                uid=record.uid, pid=record.pid, generation=record.generation,
                backend="local_guard", operation=record.operation, argv=record.argv,
                parameters={}, exit_code=capture.exit_code, stdout=capture.stdout, stderr=capture.stderr,
                truncated=capture.truncated, timed_out=capture.timed_out, executor_uid=os.geteuid(),
                fields={"independent_diagnostic": True} if record.independent_diagnostic else {},
            ))
        except (OSError, ValueError):
            _LOG.error("local audit failed while completing a Guard operation")
            raise

    guard = Guard(
        policy_reader, slots=slots, audit=audit, redactor=execution_log.redactor,
        reviewed_commands={**SYSTEM_COMMANDS, **GPU_COMMANDS},
        verify_online=confirm_online,
        diagnostics_reader=diagnostics_reader,
    )

    def dispatch(peer, request):
        return guard.route(request, peer=peer) or Response("error", "WRONG_BACKEND")

    return dispatch


def main():
    owner = pwd.getpwnam("dss-guard")
    account = pwd.getpwnam("devops")
    if (os.geteuid() in (0, account.pw_uid) or os.geteuid() != owner.pw_uid
            or os.getuid() != owner.pw_uid or not _linux_no_new_privileges()):
        raise SystemExit("Guard requires its dedicated unprivileged service account")
    dispatch = dispatcher(
        lambda: load_execution_snapshot(ACTIVATED_GUARD_POLICY), ExecutionLog(GUARD_EXECUTION_LOG),
        diagnostics_reader=load_activated_diagnostics,
    )
    endpoint = Endpoint(frozenset({account.pw_uid}), PublicationGate().protect(dispatch))
    stop = Event()
    signal.signal(signal.SIGTERM, lambda _sig, _frame: stop.set())
    signal.signal(signal.SIGINT, lambda _sig, _frame: stop.set())
    with socket_from_supervisor(GUARD_SOCKET) as listener:
        serve(listener, endpoint, stop)
    return 0
