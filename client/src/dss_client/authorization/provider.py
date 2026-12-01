"""Approval entry used after the current policy and parameters are checked."""

from typing import Protocol

from dss_shared.protocol import Request, Response


class ApprovalProvider(Protocol):
    available: bool
    name: str

    def request(self, uid: int, request: Request, *, generation: int, resource_id: str, pid: int) -> Response:
        """Request approval. The returned state does not authorize execution."""

    def lookup(self, request_id: str, *, uid: int) -> Response:
        """Return a status or result only to its authenticated requester."""
