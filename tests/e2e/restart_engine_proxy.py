"""Expose only fixed routes for the two disposable containers in a restart test."""

from http.server import BaseHTTPRequestHandler
import http.client
import json
import os
from pathlib import Path
import re
import socket
from socketserver import TCPServer, UnixStreamServer
import sys


ROOT = Path("/run/dss-engine")
UPSTREAM = Path("/run/engine.sock")
TARGETS = json.loads(os.environ["DSS_RESTART_TARGETS"])
TCP = sys.argv[1:] == ["--mediated-tcp"]
MEDIATED = TCP or sys.argv[1:] == ["--mediated"]
if (len(TARGETS) != 2 or any(not re.fullmatch(r"dss-t(?:06|09|10)-[0-9a-f]{10}-(direct|manual)", name)
                              or not re.fullmatch(r"[0-9a-f]{64}", target) for name, target in TARGETS.items())):
    raise ValueError("expected two dedicated DSS fixture containers")


class EngineConnection(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(15)
        self.sock.connect(str(UPSTREAM))


class RestrictedEngine(BaseHTTPRequestHandler):
    def log_message(self, *_):
        return

    def _reply(self, status, data=b""):
        self.send_response(status)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        routes = {f"/v1.44/containers/{name}/json": full_id for name, full_id in TARGETS.items()}
        if self.path not in routes:
            self._reply(403)
            return
        self._forward("GET", self.path, routes[self.path])

    def do_POST(self):
        routes = {f"/v1.44/containers/{full_id}/restart?t=5": full_id for full_id in TARGETS.values()}
        if self.path not in routes or self.headers.get("Content-Length") != "0" or "Transfer-Encoding" in self.headers:
            self._reply(403)
            return
        self._forward("POST", self.path, routes[self.path])

    def _forward(self, method, path, full_id):
        try:
            if method == "POST":
                with (ROOT / "submissions.txt").open("a", encoding="ascii") as stream:
                    stream.write(full_id + "\n")
            status, body = _mediated(method, full_id) if MEDIATED else _direct(method, path)
            if len(body) > 256 * 1024:
                raise ValueError("Docker fixture response exceeded its bound")
            if method == "GET" and status == 200:
                data = json.loads(body)
                if data["Id"] != full_id:
                    raise ValueError("Docker fixture identity changed")
                # Return only fields required for Broker resolution and fixture assertions.
                body = json.dumps({"Id": data["Id"], "Name": data["Name"], "State": {
                    "StartedAt": data["State"]["StartedAt"], "Status": data["State"]["Status"],
                    "Running": data["State"]["Running"],
                }}).encode()
            self._reply(status, body)
        except (OSError, http.client.HTTPException, ValueError, KeyError):
            self._reply(502)


def _direct(method, path):
    connection = EngineConnection("docker")
    try:
        connection.request(method, path)
        with connection.getresponse() as response:
            return response.status, response.read(256 * 1024 + 1)
    finally:
        connection.close()


def _mediated(method, full_id):
    print(json.dumps({"method": method, "id": full_id}), flush=True)
    reply = json.loads(sys.stdin.readline(4096))
    status, body = reply["status"], reply["body"]
    if status not in (200, 204, 403, 502) or not isinstance(body, str):
        raise ValueError("invalid mediated Engine response")
    return status, body.encode("ascii")


if __name__ == "__main__":
    os.umask(0o077)
    if not Path("/.dockerenv").is_file() or os.geteuid() != 0:
        raise SystemExit("this is a disposable Linux test fixture")
    ROOT.mkdir(mode=0o700, exist_ok=True)
    server_class, address = (TCPServer, ("0.0.0.0", 9445)) if TCP else (UnixStreamServer, str(ROOT / "docker.sock"))
    with server_class(address, RestrictedEngine) as server:
        server.serve_forever()
