"""Run the released center Compose entry points with isolated TLS and persistent data."""

import ipaddress
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest


ROOT = "/api/v1"
DEPLOY = Path(__file__).resolve().parents[2] / "server" / "deploy"
pytestmark = pytest.mark.skipif(not os.environ.get("DSS_T10_CENTER_IMAGE") or os.environ.get("DSS_P0_FIXTURE") == "1",
                                reason="set DSS_T10_CENTER_IMAGE on a Docker host to run center lifecycle checks")
_LOAD_KEYS = """
import json, os, sys
from pathlib import Path
for directory, assets in json.load(sys.stdin).items():
    root = Path(directory)
    for name, value in assets.items():
        path = root / name
        path.write_bytes(bytes.fromhex(value))
        path.chmod(0o600)
        os.chown(path, 101, 101)
    root.chmod(0o700)
    os.chown(root, 101, 101)
"""
_PREPARE_LOGIN = """
import json, sys
from pathlib import Path
from dss_server.database.storage import Database
from dss_server.main import _center
db = Database(sys.argv[1])
service = _center(db, Path('/etc/dss-center/pki'))
with db.write() as tx:
    actor = service.administrators.create(tx, sys.argv[2], 'fixture console password')
    administrator = service.administrators.sign_in(tx, sys.argv[2], 'fixture console password')
    enrollment = service.registry.enroll(tx, 'fixture-machine', 300, actor=actor)
print(json.dumps({'admin': administrator, 'enrollment': enrollment}))
"""
_SEED_AUDIT = """
from time import time
from dss_server.audit.records import record
from dss_server.database.storage import Database
now = int(time())
database = Database('/var/lib/dss-center/center.sqlite3')
with database.write() as tx:
    record(tx, now - 91 * 86400, 'fixture-outside-retention', 'system')
    record(tx, now - 89 * 86400, 'fixture-inside-retention', 'system')
"""
_TLS_SERIAL = """
import socket, ssl, sys
context = ssl.create_default_context(cadata=sys.stdin.read())
with socket.create_connection(('ingress', 8443), timeout=4) as connection:
    with context.wrap_socket(connection, server_hostname='ingress') as secured:
        print(secured.getpeercert()['serialNumber'])
"""
_FAIL_AFTER_MIGRATION = """
import os, sqlite3, sys
from contextlib import closing
from dss_server.database.storage import SCHEMA_VERSION
if sys.argv[-1] == 'serve':
    with closing(sqlite3.connect(sys.argv[2])) as database:
        database.execute(f'PRAGMA user_version={SCHEMA_VERSION + 1}')
        database.commit()
    sys.exit('fixture exits after an incompatible migration')
os.execvp('dss-server', ['dss-server', *sys.argv[1:]])
"""
_HTTPS = """
import json, ssl, sys
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.error import HTTPError
from urllib.request import Request, urlopen
args = json.load(sys.stdin)
tls = ssl.create_default_context(cadata=args['ca'])
with TemporaryDirectory() as directory:
    if args['credential']:
        certificate, key = args['credential']
        path = Path(directory)
        (path / 'leaf.pem').write_text(certificate)
        (path / 'key.pem').write_text(key)
        (path / 'key.pem').chmod(0o600)
        tls.load_cert_chain(path / 'leaf.pem', path / 'key.pem')
    data = json.dumps(args['body']).encode() if args['body'] is not None else None
    request = Request('https://ingress:8443' + args['path'], data=data, method=args['method'],
                      headers={'Content-Type':'application/json', **args['headers']})
    try:
        reply = urlopen(request, timeout=4, context=tls)
    except HTTPError as error:
        reply = error
    with reply:
        body = reply.read().decode()
        if reply.headers.get_content_type() == 'application/json':
            body = json.loads(body)
        print(json.dumps([reply.status, reply.headers.get(args['response_header']) if args['response_header'] else body]))
"""


def test_packaged_compose_center_restore_and_network_boundary(tmp_path):
    from run_tls_ingress import INGRESS, _docker, _key, _pki
    from test_api_contract import OPERATION, RESTART
    from test_machine_identity import authority_material, make_csr

    image = os.environ["DSS_T10_CENTER_IMAGE"]
    install_flags = ("--from-source",) if os.environ.get("DSS_T10_CENTER_FROM_SOURCE") == "1" else ()
    project = "dss-t10-" + secrets.token_hex(5)
    recovered_project = project + "-recovery"
    previous_image = project + "-previous:local"
    candidate_image = project + "-candidate:local"
    incompatible_image = project + "-future-schema:local"
    rotated_ingress = project + "-renewed-tls"
    label = "org.dss.fixture=" + project
    subnet = ipaddress.ip_network(os.environ.get("DSS_T10_SUBNET", "10.252.254.0/28"))
    allowed, denied = (str(subnet.network_address + offset) for offset in (10, 11))
    sources = tmp_path / "management.sources"
    sources.write_text(f"{allowed}/32 1;\n", encoding="ascii")
    candidate_bundle = tmp_path / "candidate-deploy"
    shutil.copytree(DEPLOY, candidate_bundle, ignore=shutil.ignore_patterns("__pycache__"))
    nginx = candidate_bundle / "nginx.conf"
    nginx.write_text(nginx.read_text().replace("    server_tokens off;",
                    "    server_tokens off;\n    add_header X-DSS-Fixture-Release candidate always;"), encoding="ascii")
    network_config = tmp_path / "network.json"
    network_config.write_text(json.dumps({"networks": {"default": {"ipam": {"config": [{"subnet": str(subnet)}]}}}}))
    restore_config = tmp_path / "restore.json"
    original_path = "/var/lib/dss-center/center.sqlite3"
    restore_config.write_text(json.dumps({
        "services": {"center": {"volumes": ["recovery-source:/var/backups/dss-restore:ro"]}},
        "volumes": {"recovery-source": {"external": True, "name": project + "_backups"}},
    }))
    names = {phase: {part: project + "-" + phase + "-" + part for part in ("center", "ingress")} for phase in ("old", "new")}
    env = {**os.environ, "DSS_CENTER_IMAGE": image, "DSS_INGRESS_IMAGE": INGRESS,
           "DSS_WEB_ORIGIN": "https://ingress:8443", "DSS_TLS_PORT": "0", "DSS_BIND_ADDRESS": "127.0.0.1",
           "DSS_MANAGEMENT_SOURCES": str(sources)}

    def env_file(name, phase="old", **overrides):
        variables = {key: env[key] for key in ("DSS_CENTER_IMAGE", "DSS_INGRESS_IMAGE", "DSS_WEB_ORIGIN", "DSS_TLS_PORT",
                                                "DSS_BIND_ADDRESS", "DSS_MANAGEMENT_SOURCES")}
        variables.update(DSS_CENTER_PKI_VOLUME=names[phase]["center"], DSS_INGRESS_PKI_VOLUME=names[phase]["ingress"],
                         DSS_DATABASE_PATH=original_path)
        variables.update(overrides)
        path = tmp_path / (name + ".env")
        path.write_text("".join(f"{key}={json.dumps(value)}\n" for key, value in variables.items()), encoding="utf-8")
        return path

    def operation(name, environment, *options, phase="old", check=True):
        script = DEPLOY / (name + "-server.sh")
        name = recovered_project if phase == "new" else project
        result = subprocess.run([str(script), "--project", name, "--env-file", str(environment),
                                 "--overlay", str(network_config), *options], text=True, capture_output=True, timeout=150,
                                env={**os.environ, "DSS_DATABASE_PATH": "/var/lib/dss-center/ambient-must-not-win.sqlite3"})
        if check:
            assert result.returncode == 0, result.stdout + result.stderr
        return result

    def compose(*args, phase="old", restore=False, check=True):
        name = recovered_project if phase == "new" else project
        argv = ["docker", "compose", "--project-name", name, "-f", str(DEPLOY / "compose.yaml"), "-f", str(network_config)]
        if restore:
            argv.extend(("-f", str(restore_config)))
        variables = {**env, "DSS_CENTER_PKI_VOLUME": names[phase]["center"], "DSS_INGRESS_PKI_VOLUME": names[phase]["ingress"]}
        result = subprocess.run([*argv, *args], env=variables, text=True, capture_output=True, timeout=90)
        if check and result.returncode:
            diagnostics = subprocess.run([*argv, "logs", "--no-color"], env=variables, text=True, capture_output=True, timeout=15)
            pytest.fail(result.stderr + diagnostics.stdout)
        return result

    def provision_pki(volumes):
        paths = {}
        mounts = []
        for volume, (path, assets) in volumes.items():
            _docker("volume", "create", "--label", label, volume)
            owner = _docker("volume", "inspect", "--format", '{{index .Labels "org.dss.fixture"}}', volume)
            assert owner.stdout.strip() == project
            paths[path] = assets
            mounts.extend(("--mount", f"type=volume,source={volume},target={path}"))
        _docker("run", "--rm", "-i", "--network", "none", "--label", label, "--user", "0:0",
                *mounts, "--entrypoint", "python", image, "-c", _LOAD_KEYS, value=json.dumps(paths))

    def pki(phase, site_authority=None):
        bundle, root = _pki(browser=True, server_names=("localhost", "ingress"), site_authority=site_authority)
        center_path, ingress_path = "/etc/dss-center/pki", "/etc/dss-ingress"
        bundle[ingress_path].pop("nginx.conf")
        provision_pki({names[phase]["center"]: (center_path, bundle[center_path]),
                       names[phase]["ingress"]: (ingress_path, bundle[ingress_path])})
        return root, bundle[ingress_path]["client-ca.pem"]

    def invoke(side, method, path, *, headers=None, body=None, credential=None, response_header=None):
        data = {"ca": roots[phase], "method": method, "path": path, "headers": headers or {},
                "body": body, "credential": credential, "response_header": response_header}
        response = _docker("exec", "-i", probes[side], "python", "-c", _HTTPS, value=json.dumps(data), check=False)
        assert response.returncode == 0, response.stderr
        return json.loads(response.stdout)

    def administrator(path, user):
        data = compose("exec", "-T", "center", "python", "-c", _PREPARE_LOGIN, path, user, phase=phase).stdout
        return json.loads(data)

    def enroll(session):
        key = Ed25519PrivateKey.generate()
        status, identity = invoke("denied", "POST", ROOT + "/clients/register",
                                  headers={"Authorization": "Enrollment " + session["enrollment"]},
                                  body={"csr": make_csr(key=key)})
        assert status == 201, (status, identity)
        return (identity["certificate"], _key(key).decode("ascii")), identity

    def start_probes(phase):
        name = recovered_project if phase == "new" else project
        for side, address in (("allowed", allowed), ("denied", denied)):
            _docker("run", "-d", "--label", label, "--network", name + "_default", "--ip", address,
                    "--name", probes[side], "--entrypoint", "sleep", image, "600")

    phase = "old"
    probes = {name: project + "-probe-" + name for name in ("allowed", "denied")}
    try:
        site_authority = authority_material(ec.generate_private_key(ec.SECP256R1()), hashes.SHA256())
        roots = {}
        roots["old"], machine_ca = pki("old", site_authority)
        roots["new"], _ = pki("new")
        if not install_flags:
            _docker("image", "tag", image, previous_image)
        _docker("build", "-q", "-t", candidate_image, "-", value=f'FROM {image}\nLABEL org.dss.fixture="{project}"\n')
        installed_env = env_file("installed", DSS_CENTER_IMAGE=previous_image)
        candidate_env = env_file("candidate", DSS_CENTER_IMAGE=candidate_image)
        wrong_database = env_file("wrong-database", DSS_DATABASE_PATH="/var/lib/dss-center/wrong.sqlite3")
        bad_sources = tmp_path / "malformed-management.sources"
        bad_sources.write_text("include /etc/nginx/nginx.conf;\n", encoding="ascii")
        bad_management = env_file("bad-management", DSS_MANAGEMENT_SOURCES=str(bad_sources))
        assert "one CIDR" in operation("install", bad_management, "--preview", check=False).stderr
        bad_sources.write_text(f"{allowed}/32 1;\n", encoding="ascii")
        bad_sources.chmod(0o666)
        assert "CIDR list is not protected" in operation("install", bad_management, "--preview", check=False).stderr
        preview = operation("install", installed_env, "--preview", *install_flags)
        assert previous_image in preview.stdout and original_path in preview.stdout
        assert not compose("ps", "-a", "-q").stdout.strip()
        if install_flags:
            assert _docker("image", "inspect", previous_image, check=False).returncode != 0
        operation("install", installed_env, *install_flags)
        center_id = compose("ps", "-q", "center").stdout.strip()
        operation("install", installed_env, *install_flags)
        assert compose("ps", "-q", "center").stdout.strip() == center_id
        start_probes(phase)
        info = json.loads(_docker("inspect", center_id).stdout)[0]
        assert info["HostConfig"]["NetworkMode"] == "none"
        assert all("docker.sock" not in entry["Destination"] for entry in info["Mounts"])
        allowed_result, _ = invoke("allowed", "GET", "/")
        denied_result, _ = invoke("denied", "GET", "/")
        assert (allowed_result, denied_result) == (200, 403)
        operator = administrator(original_path, "fixture-admin")
        auth = {"Authorization": "Bearer " + operator["admin"]}
        assert invoke("allowed", "GET", ROOT + "/audit", headers=auth)[0] == 200
        assert invoke("denied", "GET", ROOT + "/audit", headers=auth)[0] == 403
        assert invoke("denied", "GET", ROOT + "/audit", headers={**auth, "X-Forwarded-For": allowed})[0] == 403
        assert invoke("denied", "GET", "/_dss/ready")[0] == 403
        for offered, expected in (("1,9", 200), ("9", 426)):
            assert invoke("denied", "GET", "/api/compatibility", headers={"X-DSS-API-Versions": offered})[0] == expected
        credential, identity = enroll(operator)
        assert invoke("denied", "GET", ROOT + "/policies/current", credential=credential)[0] == 200
        assert invoke("denied", "GET", ROOT + "/audit", headers=auth, credential=credential)[0] == 403

        edit = {"machine_id": "fixture-machine", "expected_binding_generation": 1, "expected_version": 1, "policy": RESTART}
        status, preview = invoke("allowed", "PUT", ROOT + "/policies", headers=auth, body=edit)
        assert status == 409
        edit["confirmation_digest"] = preview["details"]["confirmation_digest"]
        status, policy = invoke("allowed", "PUT", ROOT + "/policies", headers=auth, body=edit)
        assert status == 200
        signed = policy["document"]
        ack = {"kind": "heartbeat", "binding_generation": 1, "applied_version": 2, "application_state": "applied",
               "policy_digest": signed["policy_digest"], "lease_expires_at": signed["expires_at"], "ack_sequence": 1}
        assert invoke("denied", "POST", ROOT + "/clients/heartbeat", body=ack, credential=credential)[0] == 200
        request_path = ROOT + "/requests/rehearsal"
        assert invoke("denied", "POST", ROOT + "/requests", body={**OPERATION, "request_id": "rehearsal"}, credential=credential)[0] == 201
        assert invoke("allowed", "POST", request_path + "/approve", headers=auth, body={})[0] == 200
        bundle = "/var/backups/dss-center/rehearsal"
        compose("exec", "-T", "center", "dss-server", "backup", bundle)
        assert invoke("denied", "POST", request_path + "/consume", body=OPERATION, credential=credential)[0] == 200

        prior_id = _docker("image", "inspect", "--format", "{{.Id}}", previous_image).stdout.strip()
        next_id = _docker("image", "inspect", "--format", "{{.Id}}", candidate_image).stdout.strip()
        assert prior_id != next_id and info["Image"] == prior_id
        assert operation("install", candidate_env, check=False).returncode == 1
        _docker("image", "tag", candidate_image, previous_image)
        wrong_previous = operation("upgrade", candidate_env, "--previous-env-file", str(installed_env), check=False)
        assert wrong_previous.returncode == 1 and "match the installed center and ingress release" in wrong_previous.stderr
        _docker("image", "tag", prior_id, previous_image)
        failed_env = env_file("failed-candidate", DSS_CENTER_IMAGE=candidate_image, DSS_WEB_ORIGIN="http://invalid.example")
        alternate = tmp_path / "alternate-management.sources"
        alternate.write_text(f"{subnet} 1;\n", encoding="ascii")
        other_previous = env_file("other-previous", DSS_CENTER_IMAGE=previous_image, DSS_MANAGEMENT_SOURCES=str(alternate))
        wrong_configuration = operation("upgrade", failed_env, "--previous-env-file", str(other_previous), check=False)
        assert wrong_configuration.returncode == 1 and "match the installed center and ingress release" in wrong_configuration.stderr
        sources.write_text(f"{subnet} 1;\n", encoding="ascii")
        try:
            modified_sources = operation("upgrade", failed_env, "--previous-env-file", str(installed_env), check=False)
            assert modified_sources.returncode == 1 and "match the installed center and ingress release" in modified_sources.stderr
        finally:
            sources.write_text(f"{allowed}/32 1;\n", encoding="ascii")
        assert invoke("denied", "GET", ROOT + "/audit", headers=auth)[0] == 403
        failed = operation("upgrade", failed_env, "--bundle", str(candidate_bundle),
                           "--previous-bundle", str(DEPLOY), "--previous-env-file", str(installed_env), check=False)
        assert failed.returncode == 1 and "previous release resumed using current state" in failed.stderr, failed.stdout + failed.stderr
        assert invoke("allowed", "GET", request_path, headers=auth)[1]["state"] == "CONSUMED"
        assert invoke("allowed", "GET", "/", response_header="X-DSS-Fixture-Release") == [200, None]
        completed = operation("upgrade", candidate_env, "--bundle", str(candidate_bundle),
                              "--previous-bundle", str(DEPLOY), "--previous-env-file", str(installed_env))
        assert "Center upgrade backup saved" in completed.stdout
        candidate_id = compose("ps", "-q", "center").stdout.strip()
        assert _docker("inspect", "--format", "{{.Image}}", candidate_id).stdout.strip() == next_id
        assert invoke("allowed", "GET", "/", response_header="X-DSS-Fixture-Release") == [200, "candidate"]
        rejected = operation("rollback", wrong_database, check=False)
        assert rejected.returncode == 1 and "canonical database" in rejected.stderr
        assert compose("ps", "-q", "center").stdout.strip() == candidate_id
        operation("rollback", installed_env, "--bundle", str(DEPLOY))
        rolled_back_id = compose("ps", "-q", "center").stdout.strip()
        assert _docker("inspect", "--format", "{{.Image}}", rolled_back_id).stdout.strip() == prior_id
        assert invoke("allowed", "GET", "/", response_header="X-DSS-Fixture-Release") == [200, None]
        assert invoke("allowed", "GET", request_path, headers=auth)[1]["state"] == "CONSUMED"
        compose("exec", "-T", "center", "python", "-c", _SEED_AUDIT)
        assert compose("exec", "-T", "center", "dss-server", "prune-audit", "--retention-days", "90").stdout.strip() == "1"
        events = {event["action"] for event in invoke("allowed", "GET", ROOT + "/audit", headers=auth)[1]["events"]}
        assert {"fixture-inside-retention", "audit_retention_pruned"} <= events
        assert "fixture-outside-retention" not in events
        assert invoke("allowed", "GET", request_path, headers=auth)[1]["state"] == "CONSUMED"
        old_serial = _docker("exec", "-i", probes["allowed"], "python", "-c", _TLS_SERIAL, value=roots["old"]).stdout.strip()
        renewal, _ = _pki(browser=True, server_names=("localhost", "ingress"), site_authority=site_authority)
        ingress_path = "/etc/dss-ingress"
        renewed_files = renewal[ingress_path]
        renewed_files.pop("nginx.conf")
        renewed_files["client-ca.pem"] = machine_ca
        provision_pki({rotated_ingress: (ingress_path, renewed_files)})
        renewal_env = env_file("renewal", DSS_CENTER_IMAGE=previous_image, DSS_INGRESS_PKI_VOLUME=rotated_ingress)
        operation("upgrade", renewal_env, "--previous-env-file", str(installed_env))
        new_serial = _docker("exec", "-i", probes["allowed"], "python", "-c", _TLS_SERIAL, value=roots["old"]).stdout.strip()
        expected_serial = x509.load_pem_x509_certificate(bytes.fromhex(renewed_files["server.pem"])).serial_number
        assert new_serial != old_serial and int(new_serial, 16) == expected_serial
        wrong_site_root = _docker("exec", "-i", probes["allowed"], "python", "-c", _TLS_SERIAL, value=roots["new"], check=False)
        assert wrong_site_root.returncode != 0 and "CERTIFICATE_VERIFY_FAILED" in wrong_site_root.stderr
        assert invoke("allowed", "GET", request_path, headers=auth)[1]["state"] == "CONSUMED"
        assert invoke("denied", "GET", ROOT + "/policies/current", credential=credential)[0] == 200
        assert invoke("denied", "GET", ROOT + "/audit", headers=auth)[0] == 403

        migration_entrypoint = json.dumps(["python", "-c", _FAIL_AFTER_MIGRATION])
        _docker("build", "-q", "-t", incompatible_image, "-",
                value=f"FROM {image}\nENTRYPOINT {migration_entrypoint}\n")
        migration_env = env_file("future-schema", DSS_CENTER_IMAGE=incompatible_image, DSS_INGRESS_PKI_VOLUME=rotated_ingress)
        incompatible = operation("upgrade", migration_env, "--previous-env-file", str(renewal_env), check=False)
        assert incompatible.returncode == 1 and "previous image cannot read current state" in incompatible.stderr, (
            incompatible.stdout + incompatible.stderr
        )
        assert not compose("ps", "--status", "running", "-q", "center", "ingress").stdout.strip()
        rejected = operation("rollback", renewal_env, check=False)
        assert rejected.returncode == 1 and "unsupported center backup database version" in rejected.stderr
        assert not compose("ps", "--status", "running", "-q", "center", "ingress").stdout.strip()
        _docker("rm", "-f", *probes.values())
        operation("uninstall", renewal_env)
        assert not compose("ps", "-a", "-q").stdout.strip()
        assert "canonical database" in operation("install", wrong_database, check=False).stderr
        for volume in (project + "_state", project + "_backups", rotated_ingress, *names["old"].values()):
            assert _docker("volume", "inspect", volume).returncode == 0

        compose("run", "--rm", "--no-deps", "-T", "initialize", phase="new", restore=True)
        compose("run", "--rm", "--no-deps", "-T", "center", "restore",
                "/var/backups/dss-restore/rehearsal", phase="new", restore=True)
        phase = "new"
        new_env = env_file("recovered", phase="new")
        operation("install", new_env, phase="new")
        start_probes(phase)
        assert invoke("allowed", "GET", ROOT + "/audit", headers=auth)[0] == 401
        assert invoke("denied", "POST", request_path + "/consume", body=OPERATION, credential=credential)[0] in (400, 401)
        assert invoke("denied", "POST", ROOT + "/clients/heartbeat", headers={"Authorization": "Retirement " + identity["retirement_token"]},
                      body={"kind": "unbind", "machine_id": "fixture-machine", "binding_generation": 1,
                            "event_id": "old-rehearsal"})[0] == 401
        replacement = administrator(original_path, "restored-admin")
        auth = {"Authorization": "Bearer " + replacement["admin"]}
        restored = invoke("allowed", "GET", request_path, headers=auth)[1]
        assert restored["state"] == restored["result"]["state"] == "UNKNOWN"
        new_credential, new_identity = enroll(replacement)
        assert new_identity["binding_generation"] == 2
        assert invoke("denied", "GET", ROOT + "/policies/current", credential=new_credential)[1]["document"]["policy"]["permissions"] == {}
        assert invoke("denied", "GET", request_path, credential=new_credential)[0] == 404
        assert any(event["action"] == "center_restored" for event in invoke("allowed", "GET", ROOT + "/audit", headers=auth)[1]["events"])

        _docker("rm", "-f", *probes.values())
        operation("uninstall", new_env, phase="new")
        assert not compose("ps", "-a", "-q", phase="new").stdout.strip()
        for volume in (recovered_project + "_state", recovered_project + "_backups", *names["new"].values()):
            assert _docker("volume", "inspect", volume).returncode == 0
    finally:
        for name in probes.values():
            owner = _docker("inspect", "--format", '{{index .Config.Labels "org.dss.fixture"}}', name, check=False)
            if owner.returncode == 0 and owner.stdout.strip() == project:
                _docker("rm", "-f", name, check=False)
        compose("down", "--volumes", "--remove-orphans", phase="new", check=False)
        compose("down", "--volumes", "--remove-orphans", phase="old", check=False)
        _docker("image", "rm", incompatible_image, candidate_image, previous_image, check=False)
        for volume in (rotated_ingress, *(item for volumes in names.values() for item in volumes.values())):
            owner = _docker("volume", "inspect", "--format", '{{index .Labels "org.dss.fixture"}}', volume, check=False)
            if owner.returncode == 0 and owner.stdout.strip() == project:
                _docker("volume", "rm", volume, check=False)
