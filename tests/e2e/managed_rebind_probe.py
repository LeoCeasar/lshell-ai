"""Fixture-only probes for switching between independent centers."""

import json
import os
from pathlib import Path
import sys

from dss_client.admin.binding import BindingAdministrator
from dss_client.admin.policy import PolicyAdministrator
from dss_client.authorization.bindings import BindingStore
from dss_client.authorization.center import CenterClient, CenterError, CenterTrust, MachineCredential
from dss_shared.protocol import ExecutionSummary


STATE = Path("/run/dss-p0/fixture-retired-identity.json")


def _binding(manager):
    current = manager.bindings.current()
    return {"serial": current.serial, "machine": current.identity.machine_id, "generation": current.identity.generation,
            "policy": current.lease.version, "local": current.local_generation}


def _failure(call, *args):
    try:
        call(*args)
    except CenterError as error:
        return {"code": error.code, "status": error.status}
    raise RuntimeError("fixture accepted traffic from the retired binding")


def main():
    assert os.geteuid() == 0 and os.environ.get("DSS_P0_FIXTURE") == "1" and Path("/.dockerenv").is_file()
    command, *args = sys.argv[1:]
    manager = BindingAdministrator(PolicyAdministrator())
    if command == "remember":
        current = manager.bindings.current()
        with manager.local._transaction() as (db, _, _now):
            queued = db.execute("SELECT payload FROM remote_outbox WHERE request_id=?", (args[0],)).fetchone()
        identity = current.identity
        record = {"trust": identity.trust.as_data(), "credential": identity.credential.as_data(),
                  "retirement": [identity.retirement_token, current.serial, identity.machine_id, identity.generation],
                  "summary": json.loads(queued["payload"])}
        fd = os.open(STATE, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(record, stream)
        result = _binding(manager)
    elif command == "interrupt-unbind":
        original = BindingStore.begin_unbind

        def interrupt(self, *, actor):
            original(self, actor=actor)
            os._exit(77)

        BindingStore.begin_unbind = interrupt
        manager.unregister(actor=0)
        raise RuntimeError("retirement interruption did not run")
    elif command == "register":
        data = json.load(sys.stdin)
        ack = manager.register(CenterTrust(**data["trust"]), data["machine"], data["token"], actor=0)
        assert ack["policy_acknowledged"]
        result = _binding(manager)
    elif command == "binding":
        result = _binding(manager)
    elif command == "results-and-receipt":
        old = json.loads(STATE.read_bytes())
        current = manager.bindings.current()
        before = _binding(manager)
        old_trust, old_credential = CenterTrust(**old["trust"]), MachineCredential(**old["credential"])
        new_trust = current.identity.trust
        retired = CenterClient(old_trust, credential=old_credential)
        new = CenterClient(new_trust, credential=current.identity.credential)
        summary = ExecutionSummary.from_data(old["summary"])
        old_identity_on_new = CenterClient(new_trust, credential=old_credential)
        result = {"old_identity_at_new": _failure(old_identity_on_new.heartbeat, current.identity.generation),
                  "old_result_at_new": _failure(new.report_summary, summary),
                  "old_batch_at_new": _failure(new.report_batch, (summary,)),
                  "retired_result_at_old": _failure(retired.report_summary, summary),
                  "old_retirement_at_new": _failure(CenterClient(new_trust).retire, *old["retirement"])}
        receipt = CenterClient(old_trust).retire(*old["retirement"])
        assert CenterClient(old_trust).retire(*old["retirement"]) == receipt
        assert not manager.bindings.ack_retirement(receipt["event_id"], receipt["machine_id"], receipt["binding_generation"])
        result["receipt"] = receipt["event_id"]
        assert _binding(manager) == before and STATE.stat().st_mode & 0o777 == 0o600
        STATE.unlink()
    else:
        raise RuntimeError("unknown binding fixture action")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
