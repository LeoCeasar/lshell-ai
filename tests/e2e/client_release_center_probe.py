"""Drive signed policy and durable approvals from the installed release in the fixture."""

import hashlib
import json
from pathlib import Path
import pwd
import sys

from dss_client.admin.binding import BindingAdministrator
from dss_client.admin.policy import PolicyAdministrator
from dss_client.authorization.center import CenterClient, CenterError, CenterTrust
from dss_client.authorization.disabled import DisabledProvider
from dss_client.authorization.remote import RemoteProvider
from dss_client.authorization.store import ApprovalError
from dss_client.broker.dispatch import UserDispatcher
from dss_client.broker.main import approval_handlers
from dss_shared.policy import Decision
from dss_shared.protocol import Request


def main():
    if not Path("/.dockerenv").is_file() or not Path("/source-release/SHA256SUMS").is_file():
        raise SystemExit("this probe requires the disposable release fixture")
    verb, *arguments = sys.argv[1:]
    manager = BindingAdministrator(PolicyAdministrator())
    if verb == "register":
        supplied = json.load(sys.stdin)
        overrides = manager.policy.overrides_path
        overrides.write_text("version: 2\ndefault_action: deny\npermissions:\n  system.uptime:\n    decision: deny\n")
        manager.policy.apply(manager.policy.preview()["confirmation"])
        reply = manager.register(CenterTrust(**supplied["trust"]), supplied["machine"], supplied["token"], actor=0)
        assert reply["policy_acknowledged"]
        print(json.dumps(reply))
        return

    binding = manager.bindings.current()
    assert binding is not None and binding.phase == "managed"
    identity = binding.identity
    client = CenterClient(identity.trust, credential=identity.credential)
    if verb == "state":
        active = manager.activation.verify()
        remote = client.heartbeat(identity.generation)
        assert active.managed == manager.bindings.applied_stamp(binding.serial)
        assert active.managed.matches(binding.serial, binding.lease)
        assert (remote["binding_generation"], remote["policy_version"], remote["policy_digest"]) == (
            identity.generation, binding.lease.version, binding.lease.digest,
        )
        overrides = manager.policy.overrides_path
        print(json.dumps({**manager.status(), "serial": binding.serial,
                          "certificate": hashlib.sha256(identity.credential.certificate.encode()).hexdigest(),
                          "policy_digest": binding.lease.digest,
                          "restart_targets": sorted(active.rules["docker.restart"].constraints.values["containers"]),
                          "pin": manager.activation.pin.read_text().strip(),
                          "overrides": [overrides.stat().st_ino, overrides.read_text()],
                          "ledger": manager.local.path.stat().st_ino}))
    elif verb in ("request", "deny-target"):
        [name] = arguments
        active = manager.activation.verify()
        request = Request("docker.restart", {"container": name})
        provider = RemoteProvider(manager.local, manager.bindings)
        dispatch = UserDispatcher(lambda: active, DisabledProvider(), approval_handlers(), remote_provider=provider)
        allowed = dispatch.authorize(request)
        if verb == "deny-target":
            assert allowed.code == "POLICY_DENIED"
            return
        _, rule, _, _ = allowed
        assert rule.decision is Decision.APPROVAL
        response = provider.request(pwd.getpwnam("devops").pw_uid, request, policy=active,
                                    resource_id=hashlib.sha256(name.encode()).hexdigest(), pid=None)
        assert response.status == "pending", response.code
        print(response.request_id)
    elif verb == "reject-old-code":
        [request] = arguments
        code = sys.stdin.read().strip()
        provider = RemoteProvider(manager.local, manager.bindings)
        try:
            provider.redeem(request, code, 0)
        except ApprovalError as error:
            assert error.code == "BINDING_CHANGED", error.code
        else:
            raise AssertionError("the installed Client allowed redemption from the previous policy")
        try:
            client.redeem_request(request, code, 0)
        except CenterError as error:
            assert error.code == "POLICY_DENIED", error.code
        else:
            raise AssertionError("the center allowed redemption from the previous policy")
        assert manager.local.lookup(request)["state"] == "REVOKED"
    else:
        raise AssertionError(f"Unknown fixture action {verb}")


if __name__ == "__main__":
    main()
