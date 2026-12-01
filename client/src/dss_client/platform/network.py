"""Load and verify the standalone nftables table restricting the dedicated UID."""

import argparse
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

from dss_shared.policy import PolicyError

from dss_client.platform.nft_transaction import read_generation, replace_owned_rule
from dss_client.policy.snapshot import read_protected_file
from dss_client.shell.sessions import controlled_account, require_dedicated_uid, require_executable


NFT = Path("/usr/sbin/nft")
TEMPLATE = Path("/opt/dss/share/dss/network/devops.nft")
OWNERSHIP = Path("/var/lib/dss-install/nftables-owner")
_TABLE = "dss_devops"
_TARGET = ("inet", _TABLE)
_ENV = {"PATH": "/usr/bin:/usr/sbin", "LC_ALL": "C"}
_POLICY_TEMPLATE = (b"create table inet dss_devops\n"
                    b"add chain inet dss_devops output { type filter hook output priority 0; policy accept; }\n"
                    b"add rule inet dss_devops output meta skuid @DEVOPS_UID@ counter drop\n")
_REVISION = re.compile(rb' comment "DSS egress ([a-z0-9][a-z0-9-]{0,31})"\n')


def _run(*args, input=None):
    return subprocess.run([NFT, *args], input=input, capture_output=True, timeout=5, env=_ENV, check=False)


def _error(result):
    return result.stderr.decode("utf-8", errors="replace").strip()


def _objects(data):
    try:
        entries = json.loads(data)["nftables"]
        if not isinstance(entries, list) or any(not isinstance(entry, dict) or len(entry) != 1 for entry in entries):
            raise ValueError("expected a list of nftables objects")
    except (KeyError, TypeError, ValueError) as exc:
        raise PolicyError("could not read the loaded nftables configuration") from exc
    return [entry for entry in entries if "metainfo" not in entry]


def _matches_policy(objects, uid, *, chain="output", revision=None):
    def definition(entry, name):
        fields = entry.get(name)
        return {key: value for key, value in fields.items() if key != "handle"} if isinstance(fields, dict) else {}

    if objects is None or len(objects) != 3:
        return False
    table, live_chain, rule = objects
    group = {"family": "inet", "table": _TABLE}
    properties = definition(rule, "rule")
    expressions = properties.pop("expr", None)
    expected = {**group, "chain": chain}
    if revision is not None:
        expected["comment"] = "DSS egress " + revision
    if (definition(table, "table") != {"family": "inet", "name": _TABLE}
            or definition(live_chain, "chain") != {**group, "name": chain, "type": "filter", "hook": "output",
                                                   "prio": 0, "policy": "accept"}
            or properties != expected
            or not isinstance(expressions, list) or len(expressions) != 3):
        return False
    match, count, verdict = expressions
    counter = count.get("counter") if isinstance(count, dict) and count.keys() == {"counter"} else None
    return (match == {"match": {"op": "==", "left": {"meta": {"key": "skuid"}}, "right": uid}}
            and isinstance(counter, dict) and counter.keys() == {"packets", "bytes"}
            and all(type(value) is int and value >= 0 for value in counter.values())
            and verdict == {"drop": None})


def _live_table():
    result = _run("-a", "-n", "-j", "list", "table", *_TARGET)
    if not result.returncode:
        return _objects(result.stdout)
    tables = _run("-n", "-j", "list", "tables")
    if tables.returncode:
        raise PolicyError("could not read nftables tables: " + _error(tables))
    for entry in _objects(tables.stdout):
        table = entry.get("table")
        if not isinstance(table, dict):
            raise PolicyError("unexpected data in nftables table listing")
        if (table.get("family"), table.get("name")) == _TARGET:
            result = _run("-a", "-n", "-j", "list", "table", *_TARGET)
            if not result.returncode:
                return _objects(result.stdout)
            raise PolicyError("could not inspect the existing DSS nftables table: " + _error(result))
    return None


def _revision(template):
    if template == _POLICY_TEMPLATE:
        return None
    prefix = _POLICY_TEMPLATE.removesuffix(b"\n")
    if template.startswith(prefix) and (match := _REVISION.fullmatch(template[len(prefix):])):
        return match[1].decode("ascii")
    raise PolicyError("invalid DSS nftables rule template")


def _render_rules(template, uid, *, chain="output"):
    _revision(template)
    rules = template.replace(b"@DEVOPS_UID@", str(uid).encode("ascii"))
    if chain != "output":
        rules = rules.replace(b"dss_devops output ", f"dss_devops {chain} ".encode("ascii"))
    return rules


def _managed_chain(*, required=False):
    try:
        owner = read_protected_file(OWNERSHIP, 33)
    except FileNotFoundError as exc:
        if required:
            raise PolicyError("the DSS nftables table has no ownership reservation") from exc
        return "output"
    if not re.fullmatch(rb"[a-f0-9]{32}\n", owner) or stat.S_IMODE(OWNERSHIP.lstat().st_mode) != 0o600:
        raise PolicyError("invalid DSS nftables ownership reservation")
    return "output_" + owner[:-1].decode("ascii")


def _network_account():
    account = controlled_account()
    require_dedicated_uid(account)
    require_executable(NFT)
    return account.pw_uid


def check_network_release(previous, offered):
    uid = _network_account()
    chain = _managed_chain(required=True)
    prior = _revision(read_protected_file(previous, 4096))
    _revision(read_protected_file(offered, 4096))
    if not _matches_policy(_live_table(), uid, chain=chain, revision=prior):
        raise PolicyError("the live DSS nftables rule is not owned by this installation or differs from its release")


def check_legacy_candidate():
    uid = _network_account()
    active = _live_table()
    if not _matches_policy(active, uid):
        raise PolicyError("the Client candidate requires an existing legacy nftables rule")


def apply_network_release(previous, offered, *, forward):
    uid = _network_account()
    chain = _managed_chain(required=True)
    old, new = (read_protected_file(path, 4096) for path in (previous, offered))
    selected, alternate = (new, old) if forward else (old, new)
    target, prior = _revision(selected), _revision(alternate)
    generation = read_generation()
    active = _live_table()
    if read_generation() != generation:
        raise PolicyError("the nftables ruleset changed during inspection")
    if _matches_policy(active, uid, chain=chain, revision=target):
        return
    if active is None:
        result = _run("-f", "-", input=_render_rules(selected, uid, chain=chain))
        if result.returncode:
            raise PolicyError("could not install the selected DSS nftables rule: " + _error(result))
    else:
        if not _matches_policy(active, uid, chain=chain, revision=prior):
            raise PolicyError("the live DSS nftables table is outside the owned release pair")
        handle = active[2]["rule"].get("handle")
        if type(handle) is not int or not 0 < handle < 2**64:
            raise PolicyError("could not identify the owned DSS nftables rule")
        replace_owned_rule(_TABLE, chain, handle, uid, generation=generation, revision=target)
    if not _matches_policy(_live_table(), uid, chain=chain, revision=target):
        raise PolicyError("the live DSS nftables rule differs from the selected release")


def enforce(*, check_only, require_owned=False):
    if os.getuid() != 0 or os.geteuid() != 0:
        raise PolicyError("DSS network setup requires root")
    uid = _network_account()
    template = read_protected_file(TEMPLATE, 4096)
    revision = _revision(template)
    chain = _managed_chain(required=require_owned or revision is not None)
    active = _live_table()
    if active is None and not check_only:
        result = _run("-f", "-", input=_render_rules(template, uid, chain=chain))
        active = _live_table()
        if result.returncode and not _matches_policy(active, uid, chain=chain, revision=revision):
            raise PolicyError("could not install the DSS nftables table: " + _error(result))
    if not (_matches_policy(active, uid, chain=chain, revision=revision)
            or (not require_owned and revision is None and _matches_policy(active, uid))):
        raise PolicyError("DSS nftables table is missing or differs from the dedicated-account egress policy")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="check the active kernel policy without changing it")
    args = parser.parse_args(argv)
    try:
        enforce(check_only=args.check)
    except (KeyError, OSError, PolicyError, subprocess.TimeoutExpired) as exc:
        print(f"dss-network: {exc}", file=sys.stderr)
        return 1
    return 0
