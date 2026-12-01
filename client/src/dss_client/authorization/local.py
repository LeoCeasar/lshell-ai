"""Local authorization provider and its separate administrative IPC routes."""

import logging
import sqlite3

from dss_shared.authorization import identifier
from dss_shared.protocol import Response

from .store import ApprovalError


_LOG = logging.getLogger(__name__)


class LocalProvider:
    def __init__(self, store):
        self.store = store

    @property
    def name(self):
        try:
            return self.store.provider()
        except (OSError, sqlite3.Error):
            return "unavailable"

    @property
    def available(self):
        return self.name == "local"

    def request(self, uid, request, *, generation, resource_id, pid):
        try:
            binding = self.store.create(uid, request.operation, request.parameters, generation=generation,
                                        resource_id=resource_id, pid=pid)
        except ApprovalError as error:
            return Response("error", error.code)
        except (OSError, sqlite3.Error):
            _LOG.error("cannot persist local approval request")
            return Response("error", "AUTHORIZATION_UNAVAILABLE")
        return Response("pending", "APPROVAL_REQUIRED", request_id=binding.request_id,
                        result={"state": "PENDING", "approval_command": "dss-admin approval show"})

    def lookup(self, request_id, *, uid):
        try:
            result = self.store.lookup(request_id, uid=uid)
        except (OSError, sqlite3.Error):
            return Response("error", "AUTHORIZATION_UNAVAILABLE")
        if result is None:
            return Response("error", "REQUEST_NOT_FOUND")
        return Response("ok", "OK", request_id=request_id, result=result)

    def access_denied(self, uid):
        try:
            self.store.access_denied(uid)
        except (OSError, sqlite3.Error):
            _LOG.error("could not record denied administrative access for local uid %s", uid)


class LocalApprovalAdmin:
    def __init__(self, store, policy_reader, notify, identify_admin, *, requester_uid=None, remote_provider=None):
        self.store = store
        self.policy_reader = policy_reader
        self.notify = notify
        self.identify_admin = identify_admin
        self.requester_uid = requester_uid
        self.remote_provider = remote_provider

    def __call__(self, peer, request):
        try:
            if peer.uid != 0:
                self.store.access_denied(peer.uid)
                return Response("error", "ADMIN_IDENTITY_DENIED")
            return self._dispatch(peer, request)
        except ApprovalError as error:
            return Response("error", error.code)
        except (OSError, ValueError, sqlite3.Error):
            _LOG.error("local approval administration unavailable")
            return Response("error", "AUTHORIZATION_UNAVAILABLE")

    def _dispatch(self, peer, request):
        name, params = request.operation, request.parameters
        actor = self.identify_admin(peer)
        if actor == self.requester_uid:
            self.store.access_denied(actor)
            return Response("error", "ADMIN_IDENTITY_DENIED")
        if name == "admin.config.authorization":
            if params.keys() != {"provider"} or params["provider"] not in ("local", "disabled"):
                return Response("error", "INVALID_PARAMETERS")
            if params["provider"] == "local":
                policy = self.policy_reader()
                if policy.mode != "standalone":
                    return Response("error", "AUTHORIZATION_UNAVAILABLE")
                self.store.advance_policy(policy.generation)
            selected = self.store.configure(params["provider"], actor=actor)
            return Response("ok", "OK", result={"authorization": selected})

        if name == "admin.approval.list" and not params:
            return Response("ok", "OK", result={"requests": self.store.list_recent()})
        valid = {"request_id", "code"} if name == "admin.approval.redeem" else {"request_id"}
        if params.keys() != valid or not identifier(params["request_id"]):
            return Response("error", "INVALID_PARAMETERS")
        request_id = params["request_id"]
        if name == "admin.approval.show":
            view = self.store.lookup(request_id)
            return Response("ok", "OK", request_id=request_id, result=view) if view else Response("error", "REQUEST_NOT_FOUND")
        policy = self.policy_reader()
        if policy.mode != "standalone":
            if (policy.mode == "managed" and name == "admin.approval.redeem" and self.remote_provider is not None
                    and self.remote_provider.available_for(policy)):
                self.remote_provider.redeem(request_id, params["code"], actor)
                return Response("ok", "OK", request_id=request_id, result={"state": "APPROVED"})
            return Response("error", "AUTHORIZATION_UNAVAILABLE")
        self.store.advance_policy(policy.generation)
        if name == "admin.approval.generate_code":
            code = self.store.issue(request_id, actor=actor)
            return Response("ok", "OK", request_id=request_id, result={"code": code})
        if name == "admin.approval.approve":
            self.store.approve(request_id, actor=actor)
        elif name == "admin.approval.redeem":
            self.store.redeem(request_id, params["code"], actor=actor)
        elif name in ("admin.approval.reject", "admin.approval.revoke"):
            state = "REJECTED" if name == "admin.approval.reject" else "REVOKED"
            self.store.terminate(request_id, state, actor=actor)
            return Response("ok", "OK", request_id=request_id, result={"state": state})
        else:
            return Response("error", "UNKNOWN_OPERATION")
        self.notify()
        return Response("ok", "OK", request_id=request_id, result={"state": "APPROVED"})
