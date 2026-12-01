"""A small read-only surface for the local Docker Engine."""

import http.client
import json
from pathlib import Path
import re
import socket
import stat
import struct
from time import monotonic
from urllib.parse import urlencode

from dss_shared.policy import PolicyError

from dss_client.audit.redaction import omit_incomplete_line
from dss_client.policy.snapshot import require_root_directories
from .http_transport import exchange, remaining_time
from .inputs import limit, output_limit, require_scope
from .result import ReadResult
from .system import line_budget


_SOCKET = Path("/run/docker.sock")
_ID = re.compile(r"[a-f0-9]{64}")
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
_STATE = {"created", "restarting", "running", "removing", "paused", "exited", "dead"}
_HEADER = struct.Struct("!B3xI")
_MAX_METADATA = 256 * 1024
_MAX_OBJECTS = 64


class _UnixConnection(http.client.HTTPConnection):
    def connect(self):
        require_root_directories(_SOCKET.parent)
        info = _SOCKET.lstat()
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o002:
            raise PolicyError("Docker socket is not protected")
        stream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            stream.settimeout(self.timeout)
            stream.connect(str(_SOCKET))
            self.sock = stream
        except BaseException:
            stream.close()
            raise


def _get(path, *, limit, deadline):
    try:
        connection = _UnixConnection("docker", timeout=remaining_time(deadline))
        return exchange(connection, path, deadline=deadline, limit=limit)
    except http.client.HTTPException as exc:
        raise PolicyError("invalid Docker response") from exc


def _streams(body, tty, truncated):
    if tty:
        return body.decode("utf-8", errors="replace"), "", truncated
    parts = {1: bytearray(), 2: bytearray()}
    cursor = 0
    while cursor < len(body):
        if len(body) - cursor < _HEADER.size:
            if truncated:
                break
            raise PolicyError("incomplete Docker log header")
        channel, size = _HEADER.unpack_from(body, cursor)
        cursor += _HEADER.size
        if channel not in parts:
            raise PolicyError("unsupported Docker log channel")
        end = cursor + size
        if end > len(body) and not truncated:
            raise PolicyError("incomplete Docker log body")
        parts[channel].extend(body[cursor:end])
        cursor = end
    return (parts[1].decode("utf-8", errors="replace"),
            parts[2].decode("utf-8", errors="replace"), truncated)


class DockerReads:
    def __init__(self, get=_get):
        self.get = get

    def _resolve(self, target, constraints, deadline):
        require_scope(constraints, "containers", target)
        if not isinstance(target, str) or not _NAME.fullmatch(target):
            raise PolicyError("invalid configured container reference")
        body, truncated = self.get(
            f"/v1.44/containers/{target}/json", limit=_MAX_METADATA, deadline=deadline,
        )
        if truncated:
            raise PolicyError("Docker inspection exceeds byte limit")
        try:
            obj = json.loads(body)
            stable = obj["Id"]
            name = obj["Name"].removeprefix("/")
            status = obj["State"]["Status"]
            running = obj["State"]["Running"]
            tty = obj.get("Config", {}).get("Tty", False)
        except (ValueError, TypeError, AttributeError, KeyError, RecursionError) as exc:
            raise PolicyError("malformed Docker inspection") from exc
        if (
            not isinstance(stable, str) or not _ID.fullmatch(stable) or not _NAME.fullmatch(name)
            or not isinstance(status, str) or status not in _STATE or type(running) is not bool
            or type(tty) is not bool
        ):
            raise PolicyError("unexpected Docker container metadata")
        if target != (stable if _ID.fullmatch(target) else name):
            raise PolicyError("Docker returned a different container identity")
        return {"id": stable, "name": name, "state": status, "running": running}, tty

    def ps(self, _peer, params, constraints):
        targets = constraints.values.get("containers", ())
        if params or not 1 <= len(targets) <= _MAX_OBJECTS:
            raise PolicyError("Docker list requires a finite configured scope")
        deadline = monotonic() + limit(constraints, "timeout_seconds", 30)
        objects = {}
        for target in targets:
            entry, _tty = self._resolve(target, constraints, deadline)
            objects[entry["id"]] = entry
        return ReadResult(("docker.ps",), fields={"containers": list(objects.values())})

    def inspect(self, _peer, params, constraints):
        deadline = monotonic() + limit(constraints, "timeout_seconds", 30)
        entry, _tty = self._resolve(params.get("container"), constraints, deadline)
        return ReadResult(("docker.inspect", entry["id"]), fields=entry)

    def logs(self, _peer, params, constraints):
        deadline = monotonic() + limit(constraints, "timeout_seconds", 30)
        lines = params.get("tail", 100)
        if type(lines) is not int or not 1 <= lines <= 2000:
            raise PolicyError("invalid Docker log tail")
        lines = min(lines, limit(constraints, "max_lines", 2000))
        entry, tty = self._resolve(params.get("container"), constraints, deadline)
        query = urlencode({"stdout": 1, "stderr": 1, "details": 0, "follow": 0, "tail": lines})
        body, truncated = self.get(
            f"/v1.44/containers/{entry['id']}/logs?{query}",
            limit=output_limit(constraints), deadline=deadline,
        )
        stdout, stderr, clipped = _streams(body, tty, truncated)
        if clipped:
            stdout, stderr = omit_incomplete_line(stdout), omit_incomplete_line(stderr)
        stdout, stderr, line_clipped = line_budget(stdout, stderr, lines)
        return ReadResult(
            ("docker.logs", entry["id"], f"tail={lines}"), fields={"id": entry["id"]},
            stdout=stdout, stderr=stderr, truncated=clipped or line_clipped,
        )


def _post_restart(resource_id, deadline):
    connection = _UnixConnection("docker", timeout=remaining_time(deadline))
    return exchange(connection, f"/v1.44/containers/{resource_id}/restart?t=5", deadline=deadline,
                    limit=0, status_only=True, method="POST")


class DockerRestart:
    """Only the fixed restart operation, using a policy-approved full container ID."""

    def __init__(self, reads=None, post=_post_restart):
        self.reads = reads if reads is not None else DockerReads()
        self.post = post

    def resolve(self, _peer, params, constraints):
        deadline = monotonic() + limit(constraints, "timeout_seconds", 30)
        entry, _tty = self.reads._resolve(params.get("container"), constraints, deadline)
        return entry["id"]

    def run(self, resource_id, constraints):
        if not isinstance(resource_id, str) or not _ID.fullmatch(resource_id):
            raise PolicyError("restart requires a complete container identity")
        deadline = monotonic() + limit(constraints, "timeout_seconds", 30)
        return self.post(resource_id, deadline)
