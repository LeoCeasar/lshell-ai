"""Validate a protected copy of current deployment state with this Client release."""

import argparse
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys

from dss_shared.policy import PolicyError, PolicyTable
from dss_shared.protocol import CENTER_API_VERSIONS, PROTOCOL_VERSION

from dss_client.admin.binding import BindingAdministrator
from dss_client.admin.policy import PolicyAdministrator
from dss_client.authorization.bindings import BindingStore
from dss_client.authorization.store import ApprovalError, LocalStore, local_machine_id
from dss_client.policy.activation import PolicyActivation, validate_candidate, verify_active_ledger
from dss_client.policy.compiler import CompiledPolicy
from dss_client.policy.snapshot import (
    ACTIVATED_DIAGNOSTICS, read_approved_artifact, read_approved_manifest, read_protected_file, require_root_directories,
)
from dss_client.shell.sessions import verify_candidate_shell


def verify_release_state(area, product):
    require_root_directories(area)
    config = area / "config"
    activation = PolicyActivation(state=area / "state", shell_config=config / "lshell-devops.conf",
                                  health_config=config / "health.json")
    active = activation.verify()
    approval = LocalStore(activation.state / "authorization", machine_id=local_machine_id(), clock=lambda: 0)
    verify_active_ledger(active, approval)
    if approval.provider() not in ("disabled", "local"):
        raise PolicyError("unknown installed authorization provider")

    admin = PolicyAdministrator(config=config, product=product / "share/dss", activation=activation)
    admin._inputs()
    if admin.draft_path.exists():
        PolicyTable.from_data(admin._draft())
    if active.managed is not None:
        bindings = BindingStore(approval)
        current = bindings.current()
        serial = active.managed.serial
        if (current is None or not active.managed.matches(serial, current.lease)
                or bindings.applied_stamp(serial) != active.managed):
            raise PolicyError("candidate cannot verify the installed signed binding and policy stamp")
        sources = bindings.sync_sources(serial)
        if sources is None:
            raise PolicyError("candidate lacks the approved sources of the managed binding")
        manager = BindingAdministrator(admin, local=approval)
        admin._inputs(manager._checked_sync_sources(sources))
    manifest = read_approved_manifest(activation.active, activation.pin)

    def artifact(name):
        return read_approved_artifact(activation.active / name, pin=activation.pin)[0]

    diagnostics = ACTIVATED_DIAGNOSTICS.name
    fragment = artifact("lshell.conf")
    candidate = CompiledPolicy(active.generation, artifact("effective.json"), artifact("guard.json"),
                               fragment.decode("utf-8"), manifest.get("health_config"),
                               artifact(diagnostics) if diagnostics in manifest["files"] else None)
    health = read_protected_file(activation.health_config, 65536) if "health_config" in manifest else None
    commands = validate_candidate(candidate, health)
    verify_candidate_shell(area / "diagnostics", fragment, commands, program=product / "bin/lshell")
    return {"generation": active.generation, "mode": active.mode, "center_versions": CENTER_API_VERSIONS,
            "protocol": PROTOCOL_VERSION, "manifest": read_protected_file(activation.pin, 65).decode("ascii").strip()}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("area", type=Path)
    args = parser.parse_args(argv)
    try:
        if os.getuid() or os.geteuid():
            raise PolicyError("Client release verification requires root")
        result = verify_release_state(args.area, Path(sys.prefix))
    except (ApprovalError, KeyError, OSError, ValueError, sqlite3.Error, subprocess.TimeoutExpired) as error:
        print(f"dss-client release state: {error}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
