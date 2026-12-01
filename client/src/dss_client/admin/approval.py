"""Private administrative control for the Broker's local approval provider."""

import getpass
import json
from pathlib import Path
import warnings

from dss_shared.canonical import canonical_bytes
from dss_shared.policy import PolicyError
from dss_shared.protocol import ProtocolError, Request

from dss_client.broker.socket_server import ADMIN_SOCKET
from dss_client.broker.transport import request_once


def login_uid(peer):
    # The Broker reads kernel audit attribution. The wire message carries no identity.
    value = int(Path(f"/proc/{peer.pid}/loginuid").read_text(encoding="ascii"))
    if value == (1 << 32) - 1:
        return peer.uid
    if not 0 <= value < (1 << 32) - 1:
        raise PolicyError("administrator login identity unavailable")
    return value


def _send(name, params):
    try:
        reply = request_once(ADMIN_SOCKET, Request(name, params), timeout=4)
    except ProtocolError as error:
        raise PolicyError("invalid administrative Broker response") from error
    if reply.status != "ok":
        raise PolicyError(reply.code)
    return reply.result or {}


def configure(provider):
    return dict(_send("admin.config.authorization", {"provider": provider}))


def terminal_secret(prompt, terminal):
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            return getpass.getpass(prompt, stream=terminal)
    except (EOFError, getpass.GetPassWarning) as error:
        raise PolicyError("credential entry requires a protected terminal") from error


def approval_command(verb, request_id=None):
    operation = "admin.approval." + verb.replace("-", "_")
    params = {} if request_id is None else {"request_id": request_id}
    if verb not in ("generate-code", "redeem"):
        reply = _send(operation, params)
        # The socket schema freezes nested JSON data for safe reuse.
        return json.loads(canonical_bytes(reply))
    # Opening /dev/tty insists on an independent controlling terminal even with
    # redirected stdout. Refuse getpass's potentially echoing fallback.
    with open("/dev/tty", "w", encoding="utf-8") as terminal:
        if verb == "redeem":
            params["code"] = terminal_secret("Approval code: ", terminal)
            return dict(_send(operation, params))
        reply = _send(operation, params)
        terminal.write(f"Approval code: {reply['code']}\n")
        terminal.flush()
        return {"request_id": request_id, "state": "CODE_ISSUED"}
