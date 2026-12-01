"""Default provider for a new standalone DSS Client."""

from dss_shared.protocol import Response


class DisabledProvider:
    available = False
    name = "disabled"

    def request(self, uid, request, *, generation, resource_id, pid=None):
        return Response("error", "AUTHORIZATION_UNAVAILABLE")

    def lookup(self, request_id, *, uid):
        return Response("error", "AUTHORIZATION_UNAVAILABLE")
