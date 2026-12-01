"""Relay fixture requests to the center's Unix socket and suppress selected replies."""

from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler
import json
import os
from pathlib import Path
import socket
from socketserver import ThreadingUnixStreamServer
from threading import Lock
from time import time_ns


ROOT = Path("/run/dss-center")
SOURCE = ROOT / "center.sock"
LISTENER = ROOT / "fixture-ingress.sock"
RULES = ROOT / "fixture-faults.json"
EVIDENCE = ROOT / "fixture-observations.jsonl"
LOCK = Lock()
HOP = {"connection", "keep-alive", "transfer-encoding", "upgrade", "te", "trailer", "content-length"}
BATCH = "/api/v1/audit/batch"
HEARTBEAT = "/api/v1/clients/heartbeat"


def _approval_poll(body):
    data = json.loads(body or b"{}")
    return set(data) == {"kind", "binding_generation"} and data["kind"] == "heartbeat"


class CenterSocket(HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect(str(SOURCE))


class Relay(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        self._forward()

    def do_POST(self):
        self._forward()

    def do_PUT(self):
        self._forward()

    def _forward(self):
        length = int(self.headers.get("Content-Length", "0"))
        if not 0 <= length <= 65536 or "Transfer-Encoding" in self.headers:
            self.send_error(400)
            return
        body = self.rfile.read(length) if length else None
        path = self.path.partition("?")[0]
        tracked = self.command == "POST" and (path in (BATCH, HEARTBEAT) or path.endswith(("/consume", "/result")))
        rules = json.loads(RULES.read_bytes()) if RULES.is_file() else {}
        if path in rules.get("before", ()):
            self._record(path, body, None, {}, "before")
            return

        connection = CenterSocket("dss-center", timeout=5)
        headers = {key: value for key, value in self.headers.items() if key.lower() not in HOP}
        try:
            connection.request(self.command, self.path, body=body, headers={**headers, "Connection": "close"})
            with connection.getresponse() as response:
                status, fields, payload = response.status, response.getheaders(), response.read(2 * 1024 * 1024 + 1)
        finally:
            connection.close()
        if len(payload) > 2 * 1024 * 1024:
            self.send_error(502)
            return
        suppress = 200 <= status < 300 and path in rules.get("after", ())
        if tracked:
            data = json.loads(payload) if payload else {}
            replay = rules.get("approval_notices", ())
            if status == 200 and path == HEARTBEAT and replay and _approval_poll(body):
                data["approvals"] = [*replay, *data["approvals"]]
                payload = json.dumps(data).encode("utf-8")
            self._record(path, body, status, data, "after" if suppress else None)
        if suppress:
            # Force Nginx's upstream-error location to close the client's TLS connection.
            return
        self.send_response_only(status)
        for key, value in fields:
            if key.lower() not in HOP:
                self.send_header(key, value)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    @staticmethod
    def _record(path, body, status, reply, drop):
        record = {"path": path, "status": status, "drop": drop, "time_ns": time_ns()}
        if path == HEARTBEAT:
            if not _approval_poll(body):
                return
            record["notices"] = [item["request_id"] for item in reply.get("approvals", ())]
        elif path == BATCH or path.endswith("/result"):
            data = json.loads(body or b"{}")
            rows = data.get("events", ()) if path == BATCH else (data,)
            record["summaries"] = [{"keys": sorted(row), "event_id": row.get("event_id"), "request_id": row.get("request_id")}
                                   for row in rows]
            record["duplicates"] = [item["event_id"] for item in reply.get("acknowledgements", ()) if item.get("duplicate")]
        else:
            record["state"] = reply.get("state")
            record["error"] = reply.get("code")
        with LOCK, EVIDENCE.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(record) + "\n")


if __name__ == "__main__":
    if not Path("/.dockerenv").is_file():
        raise SystemExit("requires the isolated Linux fixture")
    os.umask(0o077)
    with ThreadingUnixStreamServer(str(LISTENER), Relay) as server:
        LISTENER.chmod(0o660)
        server.serve_forever()
