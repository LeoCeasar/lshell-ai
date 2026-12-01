"""Center-backed approval with a local, owner-scoped execution ledger."""

from contextlib import AbstractContextManager, nullcontext
import logging
import re
import sqlite3
from threading import Event, Thread
from time import monotonic, time

from dss_shared.authorization import OperationBinding, RequestState, identifier
from dss_shared.policy import PolicyError, require_fields
from dss_shared.protocol import Response

from dss_client.policy.lease import PolicyLease
from .center import CenterClient, CenterError, CenterProtocolError
from .remote_store import RemoteJournal
from .store import ApprovalError


_LOG = logging.getLogger(__name__)
_CODE = re.compile(r"[0-9]{8}")
_LIVE = {"PENDING", "CODE_ISSUED", "APPROVED"}


def _verified_view(reply, expected):
    require_fields(reply, {"binding", "digest", "state", "expires_at", "risk"}, {"result", "grant_expires_at", "issue_revision"})
    try:
        received = OperationBinding(**reply["binding"])
        state = RequestState(reply["state"])
    except (TypeError, ValueError) as exc:
        raise PolicyError("invalid center approval response") from exc
    if (received != expected or reply["digest"] != expected.digest or type(reply["expires_at"]) is not int
            or reply["expires_at"] <= 0):
        raise PolicyError("center approval response changed the binding")
    return state.value


class RemoteProvider:
    name = "remote"

    def __init__(self, local, bindings, *, client_factory=CenterClient, notify=None):
        self.local = local
        self.bindings = bindings
        self.client_factory = client_factory
        self.notify = notify or (lambda: None)
        self.journal = RemoteJournal(local, self._consume)
        self._next_delivery_warning = 0

    def _session(self, *, require_lease=True):
        session = self.bindings.current()
        if (session is None or session.phase != "managed" or session.identity.credential.expires_at <= session.observed_at
                or (require_lease and not session.lease.valid_at(session.observed_at))):
            raise ApprovalError("AUTHORIZATION_UNAVAILABLE")
        return session

    def _client(self, session):
        return self.client_factory(session.identity.trust, credential=session.identity.credential)

    def available_for(self, policy):
        try:
            session = self._session()
            return bool(policy.mode == "managed" and policy.managed and policy.managed.valid_now()
                        and policy.generation == session.local_generation and policy.managed.matches(session.serial, session.lease))
        except (OSError, ValueError, sqlite3.Error):
            return False

    def request(self, uid, request, *, policy, resource_id, pid):
        try:
            session = self._session()
            wire = self.journal.create(session, policy, uid, request, resource_id=resource_id, pid=pid)
        except ApprovalError as error:
            return Response("error", error.code)
        except (OSError, ValueError, sqlite3.Error):
            return Response("error", "AUTHORIZATION_UNAVAILABLE")
        try:
            state = _verified_view(self._client(session).submit_request(wire), wire)
            if state != "PENDING":
                raise PolicyError("unexpected new request state")
        except (OSError, ValueError):
            # The POST may have committed remotely. Retain the original ID and
            # reconcile only via status or an authenticated notice.
            return Response("error", "AUTHORIZATION_UNAVAILABLE", request_id=wire.request_id)
        return Response("pending", "APPROVAL_REQUIRED", request_id=wire.request_id, result={"state": "PENDING"})

    def refresh(self, request_id, view):
        if view is None or view["state"] not in _LIVE:
            return view
        try:
            session = self._session()
            wire = self.journal.wire_for(session.serial, request_id)
            state = _verified_view(self._client(session).view(request_id), wire)
            self.journal.note_terminal(session.serial, request_id, state)
            return self.local.lookup(request_id, uid=view["requester_uid"])
        except (OSError, ValueError, sqlite3.Error):
            return view

    def redeem(self, request_id, code, actor):
        if not isinstance(code, str) or not _CODE.fullmatch(code):
            raise ApprovalError("INVALID_CODE")
        session = self._session()
        wire = self.journal.wire_for(session.serial, request_id)
        if type(actor) is not int or not 0 <= actor < (1 << 32) - 1 or actor == wire.requester_uid:
            raise ApprovalError("ADMIN_IDENTITY_DENIED")
        client = self._client(session)
        try:
            result = client.redeem_request(request_id, code, actor)
            if _verified_view(result, wire) != "APPROVED":
                raise PolicyError("center did not approve the redeemed operation")
        except CenterError as error:
            allowed = {"INVALID_CODE", "CODE_UNAVAILABLE", "REDEEMER_DENIED", "RATE_LIMITED", "POLICY_DENIED"}
            raise ApprovalError(error.code if error.code in allowed else "AUTHORIZATION_UNAVAILABLE") from None
        try:
            self._notices(session, client.heartbeat(session.identity.generation))
        except (OSError, ValueError, sqlite3.Error):
            # The background heartbeat will pick up the same already-approved ID.
            pass

    def _consume(self, serial, wire):
        session = self._session()
        if (session.serial != serial or (session.identity.machine_id, session.identity.generation, session.lease.version)
                != (wire.machine_id, wire.binding_generation, wire.policy_generation)):
            raise ApprovalError("BINDING_CHANGED")
        client = self._client(session)
        try:
            reply = client.consume_request(wire)
            if _verified_view(reply, wire) != "CONSUMED":
                raise PolicyError("center did not confirm consumption")
        except CenterProtocolError as error:
            return error.code
        except CenterError as error:
            if (error.status, error.code) in ((403, "POLICY_DENIED"), (409, "REQUEST_EXPIRED"), (409, "INVALID_REQUEST_STATE")):
                try:
                    terminal = _verified_view(client.view(wire.request_id), wire)
                    if terminal in ("EXPIRED", "REVOKED"):
                        return terminal
                except (OSError, ValueError):
                    pass
            raise ApprovalError("AUTHORIZATION_UNAVAILABLE") from error
        except (OSError, ValueError) as error:
            raise ApprovalError("AUTHORIZATION_UNAVAILABLE") from error
        return None

    def confirms_online(self, policy):
        try:
            if not self.available_for(policy):
                return False
            session = self._session()
            identity = session.identity
            lease = PolicyLease.verify(self._client(session).current_policy(), identity.trust.signing_public_key(),
                                       machine_id=identity.machine_id, generation=identity.generation,
                                       now=max(int(time()), session.observed_at))
            return (lease.version, lease.digest) == (session.lease.version, session.lease.digest) and policy.managed.valid_now()
        except (OSError, ValueError, sqlite3.Error):
            return False

    def poll(self):
        try:
            session = self._session()
        except ApprovalError:
            return
        self._notices(session, self._client(session).heartbeat(session.identity.generation))

    def report_one(self):
        try:
            session = self._session(require_lease=False)
            pending = self.journal.next_report(session.serial)
            if pending is None:
                return
            summary, retry = pending
            client = self._client(session)
            if retry:
                reply = client.report_batch((summary,))
                require_fields(reply, {"acknowledgements"})
                acknowledgements = reply["acknowledgements"]
                if not isinstance(acknowledgements, (list, tuple)) or len(acknowledgements) != 1:
                    raise PolicyError("invalid center status acknowledgement")
                receipt = acknowledgements[0]
            else:
                receipt = client.report_summary(summary)
            require_fields(receipt, {"event_id", "state"}, {"duplicate", "ignored"})
            states = {summary.state.value}
            if summary.state is RequestState.UNKNOWN:
                states.add("FAILED")
            if summary.state in (RequestState.UNKNOWN, RequestState.FAILED):
                states.update(("REVOKED", "EXPIRED"))
            if (receipt["event_id"] != summary.event_id or not isinstance(receipt["state"], str)
                    or receipt["state"] not in states):
                raise PolicyError("center did not acknowledge the queued status")
            self.journal.acknowledge_report(session.serial, summary)
        except ApprovalError:
            return
        except (OSError, ValueError, sqlite3.Error):
            now = monotonic()
            if now >= self._next_delivery_warning:
                self._next_delivery_warning = now + 60
                _LOG.warning("center status delivery deferred; retained summaries will be retried")

    def _notices(self, session, response):
        require_fields(response, {"binding_generation", "approvals"}, {"policy_version", "policy_digest", "lease_expires_at"})
        if (type(response["binding_generation"]) is not int or response["binding_generation"] != session.identity.generation
                or not isinstance(response["approvals"], (tuple, list)) or len(response["approvals"]) > 128):
            raise PolicyError("invalid center approval heartbeat")
        for notice in response["approvals"]:
            require_fields(notice, {"request_id", "event_id", "digest", "grant_expires_at"})
            if identifier(notice["request_id"]) and self.journal.note_approved(session.serial, notice):
                self.notify()


class CenterPoller(AbstractContextManager):
    """Run one bounded network cycle independently of other center work."""

    def __init__(self, cycle, *, name, gate=None, interval=1):
        self.cycle = cycle
        self.gate = gate
        self.interval = interval
        self.stop = Event()
        self.worker = Thread(target=self._run, name=name)

    def __enter__(self):
        self.worker.start()
        return self

    def __exit__(self, *_args):
        self.stop.set()
        self.worker.join()

    def _run(self):
        while not self.stop.is_set():
            try:
                with self.gate.operation() if self.gate is not None else nullcontext():
                    self.cycle()
            except (OSError, ValueError, sqlite3.Error):
                _LOG.debug("%s cycle unavailable", self.worker.name)
            self.stop.wait(self.interval)
