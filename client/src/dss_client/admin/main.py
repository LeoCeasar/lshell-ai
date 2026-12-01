"""Fixed local policy-management entrypoint."""

import argparse
import json
import os
from pathlib import Path
import sys

from dss_shared.policy import PolicyError

from dss_client.policy.config import MAX_CONFIG_BYTES
from dss_client.policy.snapshot import read_protected_file
from .approval import approval_command, configure, terminal_secret
from .policy import PolicyAdministrator, _login_uid


def _parser():
    parser = argparse.ArgumentParser(prog="dss-admin")
    modes = parser.add_subparsers(dest="mode", required=True)
    modes.add_parser("pause", help="pause devops and revoke existing sessions")
    approval = modes.add_parser("approval", help="authorize a local request")
    approval_verbs = approval.add_subparsers(dest="approval_verb", required=True)
    approval_verbs.add_parser("list")
    for verb in ("show", "approve", "generate-code", "redeem", "reject", "revoke"):
        approval_verbs.add_parser(verb).add_argument("request_id")
    config = modes.add_parser("config", help="select the local provider")
    settings = config.add_subparsers(dest="action", required=True).add_parser("set")
    settings.add_argument("setting", choices=("authorization.provider",))
    settings.add_argument("value", choices=("disabled", "local"))
    server = modes.add_parser("server", help="manage a center binding")
    server_commands = server.add_subparsers(dest="server_action", required=True)
    registration = server_commands.add_parser("register", allow_abbrev=False)
    registration.add_argument("--url", required=True)
    registration.add_argument("--machine-id", required=True)
    registration.add_argument("--tls-ca", required=True)
    registration.add_argument("--machine-ca", required=True)
    registration.add_argument("--signing-key", required=True)
    server_commands.add_parser("sync").add_argument("--confirm-local-sources", metavar="DIGEST")
    for verb in ("status", "resume", "unregister", "retry-retirements"):
        server_commands.add_parser(verb)
    policy = modes.add_parser("policy", help="manage local policy")
    commands = policy.add_subparsers(dest="command", required=True)
    for verb in ("list", "validate", "diff", "history"):
        commands.add_parser(verb)
    commands.add_parser("show").add_argument("operation")
    set_rule = commands.add_parser("set")
    set_rule.add_argument("operation")
    set_rule.add_argument("--decision", choices=("allow", "restrict", "approval", "deny"), required=True)
    set_rule.add_argument("--max-lines", type=int)
    commands.add_parser("edit", help="read a YAML draft from standard input or a protected file").add_argument("--file")
    explain = commands.add_parser("explain").add_mutually_exclusive_group(required=True)
    explain.add_argument("--operation")
    explain.add_argument("--command", dest="shell_command")
    commands.add_parser("apply").add_argument("--confirm", metavar="DIGEST")
    rollback = commands.add_parser("rollback")
    rollback.add_argument("--version", required=True, type=int)
    intent = rollback.add_mutually_exclusive_group()
    intent.add_argument("--preview", action="store_true")
    intent.add_argument("--confirm", metavar="DIGEST")
    return parser


def _dispatch(admin, args):
    if args.mode == "pause":
        admin.activation.emergency_pause()
        return {"paused": True}
    if args.command in ("list", "show"):
        return admin.inspect(getattr(args, "operation", None))
    if args.command == "explain":
        return admin.explain(operation=args.operation, command=args.shell_command)
    if args.command == "set":
        return admin.set(args.operation, args.decision, args.max_lines)
    if args.command == "edit":
        data = (read_protected_file(Path(args.file).absolute(), MAX_CONFIG_BYTES) if args.file
                else sys.stdin.buffer.read(MAX_CONFIG_BYTES + 1))
        if len(data) > MAX_CONFIG_BYTES:
            raise PolicyError("policy draft exceeds size limit")
        return admin.edit(data.decode("utf-8"))
    if args.command == "history":
        return admin.history()
    if args.command == "rollback":
        if args.preview:
            return admin.preview(args.version)
        return admin.apply(args.confirm, rollback_of=args.version)
    if args.command == "apply":
        return admin.apply(args.confirm)
    return admin.preview()


def _server(args):
    from .binding import BindingAdministrator, trust_from_files

    admin = BindingAdministrator(PolicyAdministrator())
    actor = _login_uid()
    actor = os.getuid() if actor is None else actor
    if args.server_action == "register":
        trust = trust_from_files(args.url, args.tls_ca, args.machine_ca, args.signing_key)
        with open("/dev/tty", "w", encoding="utf-8") as terminal:
            token = terminal_secret("Enrollment token: ", terminal)
        return admin.register(trust, args.machine_id, token, actor=actor)
    if args.server_action == "unregister":
        return admin.unregister(actor=actor)
    if args.server_action == "resume":
        return admin.resume()
    if args.server_action == "sync":
        return admin.sync(confirm_local_sources=args.confirm_local_sources)
    if args.server_action == "retry-retirements":
        return admin.retry_retirements()
    return admin.status()


def main(argv=None):
    args = _parser().parse_args(argv)
    if os.getuid() != 0 or os.geteuid() != 0:
        print("dss-admin requires an independent local administrator", file=sys.stderr)
        return 1
    try:
        if args.mode == "config":
            result = configure(args.value)
        elif args.mode == "approval":
            result = approval_command(args.approval_verb, getattr(args, "request_id", None))
        elif args.mode == "server":
            result = _server(args)
        else:
            result = _dispatch(PolicyAdministrator(), args)
        print(json.dumps(result, sort_keys=True, ensure_ascii=False))
        return 0
    except (OSError, PolicyError, ValueError) as exc:
        print(f"dss-admin: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
