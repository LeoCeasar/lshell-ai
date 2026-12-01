"""Pinned endpoint health checks without response bodies, proxies or redirects."""

from dataclasses import dataclass
import http.client
from ipaddress import ip_address
import os
import re
import socket
import ssl
from time import monotonic
from types import MappingProxyType

from dss_shared.policy import PolicyError

from .http_transport import exchange, remaining_time
from .inputs import limit, require_scope
from .result import ReadResult


_PATH = re.compile(r"/[A-Za-z0-9._/-]{0,255}")


@dataclass(frozen=True)
class HealthEndpoint:
    address: str
    port: int
    path: str
    tls: bool = False

    def __post_init__(self):
        if not isinstance(self.address, str) or "%" in self.address:
            raise PolicyError("invalid pinned health address")
        try:
            address = ip_address(self.address)
        except ValueError as exc:
            raise PolicyError("health endpoint requires an IP literal") from exc
        address = getattr(address, "ipv4_mapped", None) or address
        if address.is_link_local or address.is_unspecified or address.is_multicast or address.is_reserved:
            raise PolicyError("unsupported type of health endpoint address")
        if type(self.port) is not int or not 1 <= self.port <= 65535 or type(self.tls) is not bool:
            raise PolicyError("invalid health endpoint transport")
        if (not isinstance(self.path, str) or not _PATH.fullmatch(self.path)
                or "//" in self.path or any(part in (".", "..") for part in self.path.split("/"))):
            raise PolicyError("invalid health endpoint path")
        object.__setattr__(self, "address", str(address))


class _PinnedConnection(http.client.HTTPConnection):
    def __init__(self, endpoint, deadline):
        super().__init__(endpoint.address, endpoint.port, timeout=remaining_time(deadline))
        self.endpoint = endpoint
        self.deadline = deadline

    def connect(self):
        address = self.endpoint.address
        family = socket.AF_INET6 if ":" in address else socket.AF_INET
        stream = socket.socket(family, socket.SOCK_STREAM)
        try:
            stream.settimeout(remaining_time(self.deadline))
            stream.connect((address, self.endpoint.port))
            if self.endpoint.tls:
                stream = ssl.create_default_context().wrap_socket(
                    stream, server_hostname=address, do_handshake_on_connect=False,
                )
                stream.settimeout(remaining_time(self.deadline))
                stream.do_handshake()
            self.sock = stream
        except BaseException:
            stream.close()
            raise


def _status(endpoint, *, deadline):
    if os.geteuid() == 0:
        raise PolicyError("HTTP health requires a non-root worker")
    connection = _PinnedConnection(endpoint, deadline)
    try:
        return exchange(connection, endpoint.path, deadline=deadline, limit=0, status_only=True)
    except http.client.HTTPException as exc:
        raise PolicyError("invalid health response") from exc


class HealthReads:
    def __init__(self, endpoints, status=_status):
        if any(not isinstance(endpoint, HealthEndpoint) for endpoint in endpoints.values()):
            raise PolicyError("invalid health service configuration")
        self.endpoints = MappingProxyType(dict(endpoints))
        self.status = status

    def check(self, _peer, params, constraints):
        service = params.get("service")
        require_scope(constraints, "services", service)
        endpoint = self.endpoints.get(service)
        if endpoint is None:
            raise PolicyError("health service has no configured endpoint")
        status = self.status(endpoint, deadline=monotonic() + limit(constraints, "timeout_seconds", 30))
        if type(status) is not int or not 100 <= status <= 599:
            raise PolicyError("invalid health status")
        return ReadResult(
            ("api.health", service), fields={"service": service, "status": status, "healthy": 200 <= status < 300},
        )
