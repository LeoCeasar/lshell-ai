"""Exercise the managed Client transport against the packaged center and real TLS ingress."""

from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import ssl
from threading import Event, Thread
from time import monotonic, sleep, time
from types import SimpleNamespace
from urllib.error import HTTPError, URLError
from urllib.request import Request as HTTPSRequest, urlopen

from cryptography.hazmat.primitives import serialization
import pytest

from dss_client.authorization.center import CenterClient, CenterError, CenterTrust, MachineCredential, enroll, new_csr
from dss_client.policy.lease import PolicyLease
from dss_shared.canonical import canonical_bytes
from dss_shared.policy import PolicyError


IMAGE = os.environ.get("DSS_T10_CENTER_IMAGE", "lshell-dss-t09-server:local")
pytestmark = pytest.mark.skipif(os.environ.get("DSS_P0_FIXTURE") == "1", reason="requires a host with a Docker daemon")


@contextmanager
def packaged_center(*, network=None, bootstrap_script=None, ingress_faults=False, test_host="fixture-center",
                    lease_seconds=None, admin_lifetime=900):
    from run_tls_ingress import BOOTSTRAP, INGRESS, _docker, _pki

    label_value = "dss-t09-" + secrets.token_hex(6)
    label = "org.dss.fixture=" + label_value
    center, proxy = label_value + "-center", label_value + "-ingress"
    relay = label_value + "-relay"
    destinations = {"state": "/var/lib/dss-center", "pki": "/etc/dss-center/pki",
                    "socket": "/run/dss-center", "ingress": "/etc/dss-ingress"}
    volumes = {}
    try:
        for name, path in destinations.items():
            volume = f"{label_value}-{name}"
            _docker("volume", "create", "--label", label, volume)
            volumes[name] = ["--mount", f"type=volume,source={volume},target={path}"]
        names = ("localhost", test_host) if network else ("localhost",)
        keys, server_ca = _pki(browser=True, server_names=names)
        if ingress_faults:
            ingress = keys[destinations["ingress"]]
            config = bytes.fromhex(ingress["nginx.conf"]).decode("ascii")
            config = config.replace("    access_log off;", "    access_log off;\n"
                                    "    log_format fixture_drop '$request_method $uri $status';")
            config = config.replace("        location / {", "        location @fixture_drop {\n"
                                    "            access_log /dev/stdout fixture_drop;\n"
                                    "            return 444;\n        }\n\n        location / {")
            config = config.replace("            proxy_pass http://unix:/run/dss-center/center.sock;",
                                    "            proxy_intercept_errors on;\n"
                                    "            error_page 502 = @fixture_drop;\n"
                                    "            proxy_pass http://unix:/run/dss-center/fixture-ingress.sock;")
            ingress["nginx.conf"] = config.encode("ascii").hex()
        material = keys[destinations["pki"]]
        client_ca = bytes.fromhex(material["client-ca.pem"]).decode("ascii")
        key = serialization.load_pem_private_key(bytes.fromhex(material["policy-signing.key"]), password=None)
        signer = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        loaded = _docker("run", "--rm", "-i", "--network", "none", "--label", label, "--user", "0",
                         "--env", f"DSS_FIXTURE_ADMIN_SESSION_SECONDS={admin_lifetime}",
                         *(entry for mount in volumes.values() for entry in mount), "--entrypoint", "python", IMAGE,
                         "-c", bootstrap_script or BOOTSTRAP, value=json.dumps(keys))
        bootstrap = json.loads(loaded.stdout)
        _docker("run", "-d", "--publish", "127.0.0.1::8443", "--label", label, "--name", proxy,
                *volumes["ingress"], *volumes["socket"], "--entrypoint", "nginx", INGRESS,
                "-c", "/etc/dss-ingress/nginx.conf", "-g", "daemon off;")
        if network:
            _docker("network", "connect", "--alias", test_host, network, proxy)
        port = _docker("port", proxy, "8443/tcp").stdout.strip().rsplit(":", 1)[1]
        url = f"https://localhost:{port}"
        web = ["serve", "--web-origin", url] if bootstrap_script is not None else []
        entry, command = [], web
        if lease_seconds is not None:
            entry = ["--entrypoint", "python"]
            command = ["-c", """
from functools import partial
import sys
from dss_server import main
main.Policies = partial(main.Policies, lease_seconds=int(sys.argv.pop(1)))
raise SystemExit(main.main(sys.argv[1:]))
""", str(lease_seconds), *(web or ["serve"])]
        _docker("run", "-d", "--network", "none", "--label", label, "--name", center,
                *volumes["state"], *volumes["pki"], *volumes["socket"], *entry, IMAGE, *command)
        if ingress_faults:
            script = Path(__file__).with_name("managed_ingress_faults.py").read_text(encoding="utf-8")
            _docker("run", "-d", "--network", "none", "--label", label, "--name", relay,
                    *volumes["socket"], "--entrypoint", "python", IMAGE, "-c", script)
        context = ssl.create_default_context(cadata=server_ca)
        deadline = monotonic() + 15
        while monotonic() < deadline:
            try:
                with urlopen(url, timeout=2, context=context):
                    break
            except HTTPError as error:
                if error.code == 404 and not web:
                    break
            except (URLError, OSError):
                pass
            sleep(.1)
        else:
            pytest.fail("isolated center did not become ready")

        def issue(machine_id, *, lifetime=300):
            token = _docker("exec", "-t", center, "dss-server", "enroll", machine_id, "--lifetime", str(lifetime)).stdout.strip()
            assert re.fullmatch(r"[A-Za-z0-9_-]{43}", token) is not None
            return token

        def administrator(method, path, payload=None):
            fields = {"Authorization": "Bearer " + bootstrap["admin"], "Content-Type": "application/json"}
            request = HTTPSRequest(url + "/api/v1" + path, data=canonical_bytes(payload) if payload is not None else None,
                                   headers=fields, method=method)
            try:
                reply = urlopen(request, timeout=5, context=context)
            except HTTPError as error:
                reply = error
            with reply:
                return reply.code, json.load(reply)

        def rules(*, before=(), after=(), approval_notices=()):
            _docker("exec", "-i", relay, "sh", "-c", "umask 077; cd /run/dss-center && "
                    "cat > fixture-faults.new && mv fixture-faults.new fixture-faults.json",
                    value=json.dumps({"before": list(before), "after": list(after), "approval_notices": list(approval_notices)}))

        def observations():
            output = _docker("exec", relay, "cat", "/run/dss-center/fixture-observations.jsonl", check=False).stdout
            return [json.loads(line) for line in output.splitlines()]

        def closed_connections():
            return _docker("logs", proxy).stdout.splitlines()

        def clock_ns():
            return int(_docker("exec", relay, "python", "-c", "from time import time_ns; print(time_ns())").stdout)

        yield SimpleNamespace(
            trust=CenterTrust(url, server_ca, client_ca, signer.decode("ascii")),
            client_url=f"https://{test_host}:8443" if network else url,
            token=bootstrap["enrollment"], issue=issue, administrator=administrator, container=center,
            administrator_token=bootstrap["admin"],
            ingress=proxy, test_host=test_host,
            rules=rules, observations=observations, closed_connections=closed_connections, clock_ns=clock_ns,
        )
    finally:
        containers = _docker("ps", "--all", "--quiet", "--filter", "label=" + label, check=False).stdout.split()
        if containers:
            _docker("rm", "-f", *containers, check=False)
        for name in volumes:
            volume = f"{label_value}-{name}"
            owner = _docker("volume", "inspect", "--format", '{{index .Labels "org.dss.fixture"}}', volume, check=False)
            if owner.returncode == 0 and owner.stdout.strip() == label_value:
                _docker("volume", "rm", volume, check=False)


@pytest.fixture
def tls_center():
    with packaged_center() as center:
        yield center.trust, center.token, center.issue, center.administrator


@pytest.mark.parametrize(("response_mode", "expected"), [
    ("closed", "CENTER_PROTOCOL_INCOMPATIBLE"),
    ("stalled", "CENTER_UNAVAILABLE"),
])
def test_negotiation_never_sends_business_request_after_close_or_timeout(tmp_path, response_mode, expected):
    from run_tls_ingress import _pki

    material, root = _pki(browser=True)
    center, ingress = material["/etc/dss-center/pki"], material["/etc/dss-ingress"]
    signer = serialization.load_pem_private_key(bytes.fromhex(center["policy-signing.key"]), password=None).public_key()
    signer_pem = signer.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii")
    for name in ("server.pem", "server.key"):
        (tmp_path / name).write_bytes(bytes.fromhex(ingress[name]))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(tmp_path / "server.pem", tmp_path / "server.key")
    seen = []
    finish = Event()

    class Negotiation(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_args):
            pass

        def do_GET(self):
            seen.append(("GET", self.path))
            response = b'{"version":1}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(response)))
            if response_mode == "closed":
                self.send_header("Connection", "close")
                self.close_connection = True
            self.end_headers()
            if response_mode == "stalled":
                finish.wait(4)
            try:
                self.wfile.write(response)
            except OSError:
                pass

        def do_POST(self):
            seen.append(("POST", self.path))
            self.send_error(500)

    with ThreadingHTTPServer(("127.0.0.1", 0), Negotiation) as server:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        try:
            trust = CenterTrust(f"https://localhost:{server.server_port}", root,
                                bytes.fromhex(center["client-ca.pem"]).decode("ascii"), signer_pem)
            with pytest.raises(CenterError, match=expected):
                CenterClient(trust, timeout=.8).register("a" * 43, "fixture csr")
            assert seen == [("GET", "/api/compatibility")]
        finally:
            finish.set()
            server.shutdown()
            thread.join()


def test_managed_client_pins_two_bindings_and_can_retire_old_identity(tls_center):
    trust, token_a, issue, _ = tls_center
    wrong_ca = CenterTrust(trust.url, trust.machine_ca, trust.machine_ca, trust.policy_signer)
    with pytest.raises(CenterError, match="CENTER_IDENTITY_DENIED"):
        enroll(wrong_ca, "live-fixture", token_a)
    wrong_name = CenterTrust(trust.url.replace("localhost", "127.0.0.1"), trust.tls_ca, trust.machine_ca, trust.policy_signer)
    with pytest.raises(CenterError, match="CENTER_IDENTITY_DENIED"):
        enroll(wrong_name, "live-fixture", token_a)

    first = enroll(trust, "live-fixture", token_a)
    second = enroll(trust, "second-fixture", issue("second-fixture"))
    a, b = (CenterClient(trust, credential=identity.credential) for identity in (first, second))
    signer = trust.signing_public_key()

    for client, identity in ((a, first), (b, second)):
        lease = PolicyLease.verify(client.current_policy(), signer, machine_id=identity.machine_id,
                                   generation=identity.generation, now=int(time()))
        assert lease.digest == identity.lease.digest
        acknowledged = client.heartbeat(identity.generation, {
            "applied_version": lease.version, "application_state": "applied", "policy_digest": lease.digest,
            "lease_expires_at": lease.expires_at, "ack_sequence": 1,
        })
        assert acknowledged["policy_digest"] == lease.digest and acknowledged["approvals"] == ()
    with pytest.raises(PolicyError):
        PolicyLease.verify(b.current_policy(), signer, machine_id=first.machine_id, generation=first.generation, now=int(time()))
    with pytest.raises(CenterError, match="STALE_BINDING"):
        a.heartbeat(first.generation + 1)

    csr, private = new_csr(first.machine_id)
    rotated = a.renew(first.generation, csr)
    repeated = a.renew(first.generation, csr)
    assert repeated == rotated and rotated["binding_generation"] == first.generation
    renewed = MachineCredential.checked(rotated["certificate"], private, rotated["certificate_expires_at"],
                                        authority=trust.machine_ca, machine_id=first.machine_id, now=int(time()))
    with pytest.raises(CenterError, match="MACHINE_IDENTITY_DENIED"):
        a.current_policy()
    assert CenterClient(trust, credential=renewed).current_policy()["document"]["machine_id"] == first.machine_id

    retirement = CenterClient(trust)
    event = "fixture-explicit-unbind"
    receipt = retirement.retire(first.retirement_token, event, first.machine_id, first.generation)
    assert receipt["event_id"] == event
    next_binding = enroll(trust, first.machine_id, issue(first.machine_id))
    assert next_binding.generation == first.generation + 1
    assert retirement.retire(first.retirement_token, event, first.machine_id, first.generation) == receipt
    next_client = CenterClient(trust, credential=next_binding.credential)
    assert next_client.current_policy()["document"]["binding_generation"] == next_binding.generation
    assert b.current_policy()["document"]["machine_id"] == second.machine_id


def test_automatic_certificate_rotation_recovers_same_csr_over_mtls(tls_center, tmp_path, monkeypatch):
    from dss_client.admin.binding import BindingAdministrator
    from dss_client.authorization.bindings import BindingStore
    from dss_client.authorization.store import LocalStore
    from dss_client.policy import snapshot
    from dss_client.policy.gate import PublicationGate

    trust, token, _issue, _admin = tls_center
    identity = enroll(trust, "live-fixture", token)
    credential = identity.credential
    assert not credential.renewal_due(int(time()), authority=trust.machine_ca)
    assert credential.renewal_due(credential.expires_at - 1, authority=trust.machine_ca)
    assert not credential.renewal_due(credential.expires_at, authority=trust.machine_ca)
    monkeypatch.setattr(MachineCredential, "renewal_due", lambda self, *_args, **_options: self == credential)
    monkeypatch.setattr(snapshot, "boot_clock", lambda: ("11111111-1111-1111-1111-111111111111", int(monotonic() * 1000)))
    root = tmp_path.resolve()
    state = {"machine_id": identity.machine_id, "owner": os.geteuid()}
    local = LocalStore(root / "state", **state)
    bindings = BindingStore(local)
    joining = bindings.begin(identity, actor=0)
    stamp = snapshot.ManagedStamp.from_lease(joining.serial, identity.lease, observed_at=int(time()))
    active = snapshot.Snapshot("managed", 1, {}, stamp)
    local.advance_policy(1)
    bindings.activate(joining.serial, verified=active)
    gate = PublicationGate(root / "control", owner=os.geteuid(), operation_group=os.getegid())
    gate.initialize()
    activation = SimpleNamespace(gate=gate, verify=lambda: active)

    replies = []

    class LostRenewal(CenterClient):
        def renew(self, generation, csr):
            receipt = super().renew(generation, csr)
            replies.append((csr, receipt))
            if len(replies) == 1:
                raise CenterError("CENTER_UNAVAILABLE")
            return receipt

    def manager_for(store):
        return BindingAdministrator(SimpleNamespace(activation=activation), local=store, client_factory=LostRenewal)

    with pytest.raises(CenterError, match="CENTER_UNAVAILABLE"):
        manager_for(local).maintain()
    assert bindings.current().identity.credential == credential
    old = CenterClient(trust, credential=credential)
    with pytest.raises(CenterError, match="MACHINE_IDENTITY_DENIED"):
        old.current_policy()

    reopened = manager_for(LocalStore(root / "state", **state))
    assert reopened.maintain()["policy_acknowledged"]
    renewed = reopened.bindings.current()
    assert renewed.phase == "managed" and renewed.local_generation == 1
    assert renewed.identity.credential.certificate == replies[0][1]["certificate"]
    assert renewed.identity.credential.private_key != credential.private_key
    assert len(replies) == 2 and replies[0] == replies[1]
    assert reopened.maintain()["policy_acknowledged"] and len(replies) == 2


def test_committed_mtls_consume_with_lost_reply_is_never_submitted(tls_center, tmp_path, monkeypatch):
    from dss_client.audit.execution_log import ExecutionLog
    from dss_client.authorization.bindings import BindingStore
    from dss_client.authorization.execute import ApprovalExecutor
    from dss_client.authorization.local import LocalProvider
    from dss_client.authorization.remote import RemoteProvider
    from dss_client.authorization.store import LocalStore
    from dss_client.broker.dispatch import Handler, UserDispatcher
    from dss_client.broker.socket_server import Peer
    from dss_client.policy.gate import PublicationGate
    from dss_client.policy.snapshot import ManagedStamp, Snapshot
    from dss_shared.protocol import Request

    trust, token, _issue, admin = tls_center
    identity = enroll(trust, "live-fixture", token)
    client = CenterClient(trust, credential=identity.credential)
    operation = "docker.restart"
    draft = {"machine_id": identity.machine_id, "expected_binding_generation": identity.generation, "expected_version": 1,
             "policy": {"version": 2, "default_action": "deny", "permissions": {
                 operation: {"decision": "approval", "constraints": {"containers": ["fixture"]}},
             }}}
    code, preview = admin("PUT", "/policies", draft)
    assert code == 409 and preview["code"] == "POLICY_CONFIRMATION_REQUIRED"
    confirm = {**draft, "confirmation_digest": preview["details"]["confirmation_digest"]}
    assert admin("PUT", "/policies", confirm)[0] == 200

    # Use a controlled boot clock on the host. The mTLS transport, center,
    # durable journals and execution decision remain real.
    from dss_client.policy import snapshot as snapshot_module
    monkeypatch.setattr(snapshot_module, "boot_clock", lambda: ("11111111-1111-1111-1111-111111111111", int(monotonic() * 1000)))
    directory = tmp_path.resolve()
    state = {"machine_id": identity.machine_id, "owner": os.geteuid()}
    local = LocalStore(directory / "state", **state)
    bindings = BindingStore(local)
    joining = bindings.begin(identity, actor=0)

    def snapshot(lease, generation):
        stamp = ManagedStamp.from_lease(joining.serial, lease, observed_at=int(time()))
        return Snapshot.from_bytes(canonical_bytes({"mode": "managed", "generation": generation, "managed": stamp.as_data(),
            "rules": {} if lease.version == 1 else {operation: {"decision": "approval",
                "constraints": {"containers": ["fixture"], "cooldown_seconds": 1800},
                "route": {"backend": "broker", "handler": operation}, "requires_online": False,
                "reason": "fixture", "parameters": {"container": {"type": "text"}},
            }},
        }))

    local.advance_policy(1)
    bindings.activate(joining.serial, verified=snapshot(identity.lease, 1))
    lease = bindings.stage_policy(joining.serial, client.current_policy())
    local.advance_policy(2)
    active = snapshot(lease, 2)
    bindings.install_policy(joining.serial, verified=active)
    applied = bindings.application_ack(joining.serial, lease, state="applied")
    assert client.heartbeat(identity.generation, applied)["policy_version"] == 2

    committed_consumption = []
    sent = []

    class LostReplies(CenterClient):
        def consume_request(self, binding):
            reply = super().consume_request(binding)
            committed_consumption.append(reply["state"])
            raise CenterError("CENTER_UNAVAILABLE")

        def report_summary(self, summary):
            receipt = super().report_summary(summary)
            sent.append((summary.as_data(), receipt))
            raise CenterError("CENTER_UNAVAILABLE")

        def report_batch(self, summaries):
            reply = super().report_batch(summaries)
            sent.append((summaries[0].as_data(), reply["acknowledgements"][0]))
            return reply

    gate = PublicationGate(directory / "control", owner=os.geteuid(), operation_group=os.getegid())
    gate.initialize()
    (directory / "audit").mkdir(mode=0o700)
    audit = ExecutionLog(directory / "audit")
    backend_calls = []
    handler = Handler(None, frozenset({"containers", "cooldown_seconds"}), {"containers": "container"},
                      resolve_for_approval=lambda *_: "a" * 64, apply_approved=lambda *args: backend_calls.append(args) or 204)
    user = Peer(1, 1234, 1234)

    def runtime(store):
        provider = RemoteProvider(store, BindingStore(store), client_factory=LostReplies)
        dispatch = UserDispatcher(lambda: active, LocalProvider(store), {operation: handler}, audit=audit, remote_provider=provider)
        return provider, dispatch, ApprovalExecutor(provider.journal, dispatch, gate, requester_uid=user.uid)

    remote, dispatch, execute = runtime(local)
    request = dispatch(user, Request(operation, {"container": "fixture"}))
    assert request.status == "pending"
    path = "/requests/" + request.request_id
    code, approved = admin("POST", path + "/approve", {})
    assert code == 200 and approved["state"] == "APPROVED"
    remote.poll()
    binding, = remote.journal.ready()
    execute(binding)
    assert committed_consumption == ["CONSUMED"] and backend_calls == []
    assert client.view(request.request_id)["state"] == "CONSUMED"
    assert dispatch(user, Request("approval.result", {"request_id": request.request_id})).result["state"] == "UNKNOWN"
    remote.report_one()
    assert len(sent) == 1 and sent[0][1]["state"] == "UNKNOWN"

    recovered = LocalStore(directory / "state", **state)
    recovered.recover()
    remote, dispatch, execute = runtime(recovered)
    remote.journal.recover_reports()
    remote.poll()
    assert remote.journal.ready() == []
    execute(binding)
    remote.report_one()
    remote.report_one()
    assert committed_consumption == ["CONSUMED"] and backend_calls == []
    assert len(sent) == 2 and sent[0][0] == sent[1][0] and sent[1][1]["duplicate"] is True
    assert admin("GET", path)[1]["result"]["state"] == "UNKNOWN"
    events = admin("GET", "/audit")[1]["events"]
    actions = [item["action"] for item in events if item["request_id"] == request.request_id]
    assert actions.count("grant_consumed") == actions.count("execution_summary") == 1

    incompatible_request = dispatch(user, Request(operation, {"container": "fixture"}))
    assert incompatible_request.status == "pending"
    incompatible_path = "/requests/" + incompatible_request.request_id
    assert admin("POST", incompatible_path + "/approve", {})[1]["state"] == "APPROVED"
    remote.poll()
    rejected, = remote.journal.ready()
    from dss_client.authorization import center as center_transport
    with monkeypatch.context() as incompatible:
        incompatible.setattr(center_transport, "CENTER_API_VERSIONS", (9,))
        execute(rejected)
    assert committed_consumption == ["CONSUMED"] and backend_calls == []
    assert admin("GET", incompatible_path)[1]["state"] == "APPROVED"
    assert not any(event["request_id"] == rejected.request_id and event["action"] == "grant_consumed"
                   for event in admin("GET", "/audit")[1]["events"])
    denied = recovered.lookup(rejected.request_id, uid=user.uid)
    assert (denied["state"], denied["reason"]) == ("FAILED", "CENTER_PROTOCOL_INCOMPATIBLE")
    with recovered._transaction() as (database, _, _now):
        assert database.execute("SELECT count(*) FROM submitted_resources").fetchone()[0] == 0
    remote.report_one()
    assert sent[-1][0]["error_code"] == "CENTER_PROTOCOL_INCOMPATIBLE"
    assert admin("GET", incompatible_path)[1]["result"]["state"] == "FAILED"
