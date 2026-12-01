"""Dispatch approvals once, independently of their originating shell."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
import logging
import os
import sqlite3
from threading import Event, Lock, Thread
from time import monotonic

from dss_shared.policy import Decision, PolicyError
from dss_shared.protocol import Request, Response

from dss_client.audit.execution_log import ExecutionEvent
from dss_client.broker.execution import OperationBusy
from dss_client.broker.socket_server import Peer
from dss_client.policy.gate import PublicationPaused
from .store import ApprovalError


_LOG = logging.getLogger(__name__)


class ApprovalExecutor:
    def __init__(self, store, dispatcher, gate, *, requester_uid=None):
        self.store = store
        self.dispatcher = dispatcher
        self.gate = gate
        self.requester_uid = requester_uid
        self._pending_results = {}
        self._pending_finalizations = {}
        self._results_lock = Lock()

    def __call__(self, binding):
        try:
            if not self.store.observe_dispatch(binding, started=True):
                return
            with self.gate.operation():
                slots = self.dispatcher.slots
                with slots(binding.requester_uid).hold() if slots is not None else nullcontext():
                    self._run(binding)
        except ApprovalError as err:
            if err.code != "INVALID_STATE":
                self.fail(binding, err.code)
        except PublicationPaused:
            self.fail(binding, "POLICY_PAUSED")
        except OperationBusy:
            self.fail(binding, "OPERATION_BUSY")
        except (OSError, sqlite3.Error, PolicyError):
            _LOG.error("local approval preflight could not be completed")
            self.fail(binding, "OPERATION_UNAVAILABLE")

    def fail(self, binding, reason):
        try:
            self.store.fail_before_submission(binding.request_id, reason)
        except (ApprovalError, OSError, sqlite3.Error):
            _LOG.error("could not retain the unsuccessful local dispatch attempt")

    def _run(self, binding):
        if self.requester_uid is not None and binding.requester_uid != self.requester_uid:
            raise ApprovalError("REQUESTER_CHANGED")
        operation = Request(binding.operation, binding.parameters)
        authorized = self.dispatcher.authorize(operation)
        if isinstance(authorized, Response):
            raise ApprovalError(authorized.code)
        policy, rule, handler, parameters = authorized
        if policy.generation != binding.policy_generation or parameters != binding.parameters:
            raise ApprovalError("BINDING_CHANGED")
        if rule.decision is not Decision.APPROVAL or handler.apply_approved is None or handler.resolve_for_approval is None:
            raise ApprovalError("POLICY_DENIED")
        view = self.store.lookup(binding.request_id, uid=binding.requester_uid)
        if view is None or view["state"] != "APPROVED":
            raise ApprovalError("INVALID_STATE")
        pid = view["requester_pid"]
        try:
            resource = handler.resolve_for_approval(Peer(pid or 0, binding.requester_uid, 0), parameters, rule.constraints)
        except (OSError, PolicyError) as error:
            raise ApprovalError("RESOURCE_UNAVAILABLE") from error
        if resource != binding.resource_id:
            raise ApprovalError("RESOURCE_CHANGED")

        audit = self.dispatcher.audit
        if audit is None:
            raise ApprovalError("AUDIT_UNAVAILABLE")
        details = dict(uid=binding.requester_uid, pid=pid, generation=binding.policy_generation,
                       operation=binding.operation, backend="broker", executor_uid=os.geteuid(),
                       parameters=parameters, argv=(binding.operation, binding.resource_id), request_id=binding.request_id,
                       stdout="", stderr="")
        try:
            audit.append(ExecutionEvent(**details, exit_code=None, phase="preflight"))
        except (OSError, ValueError):
            _LOG.error("execution log not writable before local approval submission")
            raise ApprovalError("AUDIT_UNAVAILABLE") from None

        self.store.consume(binding, cooldown=rule.constraints.values.get("cooldown_seconds", 1800))
        if policy.mode == "managed" and not policy.managed.valid_now():
            raise ApprovalError("POLICY_UNAVAILABLE")
        self.store.mark_submitted(binding)
        self._submit(binding, handler, rule.constraints, audit, details, policy.managed)

    def _submit(self, binding, handler, constraints, audit, details, managed):
        timed_out = False
        started = monotonic()
        if managed is not None and not managed.valid_now():
            status = None
            state, why, code = "FAILED", "POLICY_UNAVAILABLE", 1
        else:
            try:
                status = handler.apply_approved(binding.resource_id, constraints)
            except Exception as error:
                # After the durable submission marker, no adapter error proves absence of a side effect.
                status = None
                timed_out = isinstance(error, TimeoutError)
            if status == 204:
                state, why, code = "SUCCESS", None, 0
            elif status == 404:
                state, why, code = "FAILED", "TARGET_UNAVAILABLE", 1
            else:
                state, why, code = "UNKNOWN", "BACKEND_RESULT_UNKNOWN", None

        summary = {"resource_id": binding.resource_id, "status": status}
        event = ExecutionEvent(**details, exit_code=code, timed_out=timed_out, error_code=why, fields=summary)
        outcome = (state, why, summary, audit, event, int((monotonic() - started) * 1000))
        if not self._record_result(binding.request_id, outcome):
            with self._results_lock:
                self._pending_results[binding.request_id] = outcome

    def _record_result(self, request_id, outcome):
        state, reason, result, audit, event, elapsed_ms = outcome
        try:
            # Make known backend status durable before touching the independent output log.
            self.store.complete(request_id, state=state, reason=reason, result=result, log_missing=True)
        except (OSError, sqlite3.Error):
            _LOG.error("submitted local operation result could not be persisted; retaining result for reconciliation")
            return False
        except ApprovalError as error:
            if error.code == "INVALID_STATE":
                return True
            _LOG.error("could not validate the durable state of a submitted operation")
            return False
        log_recorded = False
        try:
            audit.append(event)
            log_recorded = True
        except (OSError, ValueError):
            _LOG.error("local execution output could not be recorded after submission")
        with self._results_lock:
            if not self._finalize(request_id, log_recorded, elapsed_ms):
                self._pending_finalizations[request_id] = (log_recorded, elapsed_ms)
        return True

    def _finalize(self, request_id, log_recorded, elapsed_ms):
        try:
            self.store.finalize_result(request_id, log_recorded=log_recorded, elapsed_ms=elapsed_ms)
        except (OSError, ApprovalError, sqlite3.Error):
            _LOG.error("could not confirm the output of a submitted local operation")
            return False
        return True

    def flush_results(self):
        """Retry recording results only. Never repeat the backend submission."""
        with self._results_lock:
            pending = tuple(self._pending_results.items())
            for request_id, details in tuple(self._pending_finalizations.items()):
                if not self._finalize(request_id, *details):
                    return False
                del self._pending_finalizations[request_id]
        for request_id, outcome in pending:
            if not self._record_result(request_id, outcome):
                return False
            with self._results_lock:
                del self._pending_results[request_id]
        return True


class ApprovalWorker:
    """Wake on approval and never retry a dispatch that cannot be recorded."""

    def __init__(self, store, execute):
        self.store = store
        self.execute = execute
        self.wake = Event()
        self.stop = Event()
        self.thread = Thread(target=self._run, name="dss-local-approval")

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.stop.set()
        self.wake.set()
        self.thread.join()

    def notify(self):
        self.wake.set()

    def _run(self):
        attempted = set()
        running = set()
        with ThreadPoolExecutor(max_workers=3) as pool:
            while not self.stop.is_set():
                self.wake.clear()
                try:
                    ready = self.store.ready()
                    attempted.intersection_update(binding.request_id for binding in ready)
                    completed = {future for future in running if future.done()}
                    for future in completed:
                        if future.exception() is not None:
                            _LOG.error("unhandled local approval execution failure; request will not be retried")
                    running.difference_update(completed)
                    if not self.execute.flush_results():
                        self.wake.wait(0.25)
                        continue
                    for binding in ready:
                        if binding.request_id in attempted:
                            continue
                        attempted.add(binding.request_id)
                        if self.stop.is_set() or len(running) >= 3:
                            self.execute.fail(binding, "OPERATION_BUSY")
                        elif self.store.observe_dispatch(binding):
                            future = pool.submit(self.execute, binding)
                            future.add_done_callback(lambda _: self.notify())
                            running.add(future)
                except (ApprovalError, OSError, sqlite3.Error, ValueError):
                    _LOG.error("local approval dispatch state unavailable")
                self.wake.wait(0.25)
