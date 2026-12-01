"""Fixed dssctl command grammar and structured result output."""

import argparse
import sys

from dss_shared.canonical import canonical_bytes
from dss_shared.protocol import ProtocolError, Request, Response

from dss_client.broker.socket_server import USER_SOCKET
from dss_client.broker.transport import request_once
from dss_client.native_guard.service import GUARD_SOCKET


class _InvalidArguments(ValueError):
    pass


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise _InvalidArguments(message)


class _Once(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest, None) is not None:
            raise _InvalidArguments("duplicate option")
        setattr(namespace, self.dest, values)


def _parser():
    root = _Parser(prog="dssctl", allow_abbrev=False)
    groups = root.add_subparsers(dest="group", required=True)
    status = groups.add_parser("status", allow_abbrev=False)
    status.set_defaults(operation="client.status", fields=())

    for group, commands in (
        ("system", ("uptime", "cpu", "disk_usage", "memory", "dmesg", "journalctl")),
        ("gpu", ("status",)), ("docker", ("ps", "logs", "inspect", "restart")),
        ("api", ("health",)), ("approval", ("status", "result")),
    ):
        family = groups.add_parser(group, allow_abbrev=False)
        subparser = family.add_subparsers(dest="command", required=True)
        for name in commands:
            command = subparser.add_parser(name.replace("_", "-"), allow_abbrev=False)
            fields = []
            if group == "docker" and name != "ps":
                command.add_argument("container")
                fields.append("container")
            if group == "docker" and name == "logs":
                command.add_argument("--tail", type=int, action=_Once)
                fields.append("tail")
            if group == "api":
                command.add_argument("service")
                fields.append("service")
            if group == "approval":
                command.add_argument("request_id")
                fields.append("request_id")
            operation = f"system.{name}.read" if name in ("dmesg", "journalctl") else f"{group}.{name}"
            command.set_defaults(operation=operation, fields=tuple(fields))
    return root


def _direct(request):
    if request.operation.startswith(("system.", "gpu.")):
        try:
            response = request_once(GUARD_SOCKET, request)
        except (FileNotFoundError, ConnectionRefusedError):
            pass
        else:
            if response.code != "WRONG_BACKEND":
                return response
    return request_once(USER_SOCKET, request)


def main(argv=None, *, send=None, guard=None):
    if send is None:
        send = _direct
    try:
        args = _parser().parse_args(argv)
        request = Request(args.operation, {
            name: getattr(args, name) for name in args.fields if getattr(args, name) is not None
        })
    except (_InvalidArguments, ProtocolError):
        reply = Response("error", "INVALID_ARGUMENTS")
    else:
        try:
            reply = guard.route(request) if guard is not None else None
            if reply is None:
                reply = send(request)
        except (OSError, ProtocolError):
            reply = Response("error", "BROKER_UNAVAILABLE")
    print(canonical_bytes(reply.as_data()).decode("utf-8"))
    return 1 if reply.status == "error" else 0


if __name__ == "__main__":
    sys.exit(main())
