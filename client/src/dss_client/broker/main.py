"""Broker service entry and separate administrator socket."""

from contextlib import ExitStack
import grp
import logging
import os
import pwd
import signal
import sqlite3
from threading import Event, Thread

from dss_shared.protocol import Response

from dss_client.admin.approval import login_uid
from dss_client.admin.binding import BindingAdministrator
from dss_client.admin.policy import PolicyAdministrator
from dss_client.audit.execution_log import ExecutionLog
from dss_client.authorization.bindings import BindingStore
from dss_client.authorization.disabled import DisabledProvider
from dss_client.authorization.execute import ApprovalExecutor, ApprovalWorker
from dss_client.authorization.local import LocalApprovalAdmin, LocalProvider
from dss_client.authorization.remote import CenterPoller, RemoteProvider
from dss_client.authorization.store import LocalStore, local_machine_id
from dss_client.handlers.docker import DockerReads, DockerRestart
from dss_client.handlers.health_service import broker_check
from dss_client.handlers.system import KernelReads
from dss_client.policy.activation import PolicyActivation
from dss_client.policy.gate import RUNTIME_GROUP
from dss_client.policy.snapshot import ACTIVATED_POLICY, load_execution_snapshot
from .dispatch import Handler, UserDispatcher, guard_policy_dispatch
from .execution import OperationSlots
from .socket_server import (
    ADMIN_SOCKET, GUARD_POLICY_SOCKET, USER_SOCKET, Endpoint, bound_listener, broker_instance, serve, socket_from_supervisor,
)


_LOG = logging.getLogger(__name__)


def _admin_dispatch(peer, request):
    return Response("error", "ADMIN_OPERATION_UNAVAILABLE")


def read_handlers():
    docker, kernel = DockerReads(), KernelReads()
    bounded = frozenset({"max_output_bytes", "timeout_seconds"})
    containers = bounded | {"containers"}
    return {
        "system.dmesg.read": Handler(kernel.dmesg, bounded | {"max_lines"}),
        "system.journalctl.read": Handler(kernel.journalctl, bounded | {"max_lines"}),
        "docker.ps": Handler(docker.ps, containers),
        "docker.logs": Handler(docker.logs, containers | {"max_lines"}, {"containers": "container"}),
        "docker.inspect": Handler(docker.inspect, containers, {"containers": "container"}),
        "api.health": Handler(
            broker_check, bounded | {"services", "allow_redirects"}, {"services": "service"},
            bind_generation=True,
        ),
    }


def approval_handlers(docker=None):
    restart = DockerRestart() if docker is None else docker
    return {"docker.restart": Handler(
        None, frozenset({"containers", "cooldown_seconds", "timeout_seconds", "max_output_bytes"}),
        {"containers": "container"}, resolve_for_approval=restart.resolve, apply_approved=restart.run,
    )}


def approval_store():
    try:
        store = LocalStore(machine_id=local_machine_id())
        store.recover()
    except (OSError, ValueError, sqlite3.Error):
        _LOG.error("local authorization store unavailable at Broker startup")
        return None
    return store


def main():
    if os.geteuid() != 0 or os.getuid() != 0:
        raise SystemExit("DSS Broker must be started by its administrator")
    account = pwd.getpwnam("devops")
    guard_uid = pwd.getpwnam("dss-guard").pw_uid
    runtime_gid = grp.getgrnam(RUNTIME_GROUP).gr_gid
    if account.pw_uid == 0 or guard_uid in (0, account.pw_uid):
        raise SystemExit("DSS requires separate non-root user and Guard accounts")
    stop = Event()
    signal.signal(signal.SIGTERM, lambda _signum, _frame: stop.set())
    signal.signal(signal.SIGINT, lambda _signum, _frame: stop.set())
    endpoints = [(ADMIN_SOCKET, 0), (GUARD_POLICY_SOCKET, runtime_gid)]
    supervised = any(name in os.environ for name in ("DSS_BROKER_SUPERVISED", "LISTEN_PID", "LISTEN_FDS"))
    if not supervised:
        endpoints.append((USER_SOCKET, account.pw_gid))
    with (broker_instance(*endpoints),
          (socket_from_supervisor(USER_SOCKET) if supervised else bound_listener(USER_SOCKET, group=account.pw_gid))
          as user_listener,
          bound_listener(ADMIN_SOCKET, group=0, admin=True) as admin_listener,
          bound_listener(GUARD_POLICY_SOCKET, group=runtime_gid) as guard_listener):
        store = approval_store()
        activation = PolicyActivation()
        gate = activation.gate

        def policy_reader():
            return load_execution_snapshot(ACTIVATED_POLICY)

        remote = RemoteProvider(store, BindingStore(store)) if store else None
        if remote is not None:
            remote.journal.recover_reports()
        dispatch = UserDispatcher(policy_reader, LocalProvider(store) if store else DisabledProvider(),
                                  {**read_handlers(), **approval_handlers()}, slots=OperationSlots.for_uid,
                                  audit=ExecutionLog(), remote_provider=remote)
        user = Endpoint(frozenset({account.pw_uid}), gate.protect(dispatch, allow_status_probe=True))
        approval = ApprovalWorker(store, ApprovalExecutor(store, dispatch, gate, requester_uid=account.pw_uid)) if store else None
        admin_dispatch = (LocalApprovalAdmin(store, policy_reader, approval.notify, login_uid,
                                             requester_uid=account.pw_uid, remote_provider=remote) if approval else _admin_dispatch)
        denied = (lambda peer: dispatch.provider.access_denied(peer.uid)) if approval else None
        admin = Endpoint(frozenset({0}), gate.protect(admin_dispatch), denied=denied)
        guard = Endpoint(frozenset({guard_uid}), gate.protect(guard_policy_dispatch(policy_reader, remote)))
        with ExitStack() as lifecycle:
            if approval is not None:
                lifecycle.enter_context(approval)
                center_dispatch = ApprovalExecutor(remote.journal, dispatch, gate, requester_uid=account.pw_uid)
                center_worker = ApprovalWorker(remote.journal, center_dispatch)
                remote.notify = center_worker.notify
                lifecycle.enter_context(center_worker)
                lifecycle.enter_context(CenterPoller(remote.poll, name="dss-center-heartbeat", gate=gate))
                lifecycle.enter_context(CenterPoller(remote.report_one, name="dss-center-status", gate=gate))
                manager = BindingAdministrator(PolicyAdministrator(activation=activation), local=store)
                lifecycle.enter_context(CenterPoller(manager.maintain, name="dss-center-policy", interval=5))
            workers = [Thread(target=serve, args=(listener, endpoint, stop), kwargs={"workers": limit})
                       for listener, endpoint, limit in ((admin_listener, admin, 1), (guard_listener, guard, 3))]
            for worker in workers:
                worker.start()
            try:
                serve(user_listener, user, stop)
            finally:
                stop.set()
                for worker in workers:
                    worker.join()
    return 0
