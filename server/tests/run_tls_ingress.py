"""Exercise the packaged center on real TLS with an isolated Nginx ingress."""

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import secrets
import subprocess

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from test_machine_identity import authority_material


SERVER = "lshell-dss-t07-server:local"
INGRESS = "nginx:stable-alpine"
HERE = Path(__file__).resolve().parent

BOOTSTRAP = """
import json, os, sys
from pathlib import Path
from dss_server.database.storage import Database
from dss_server.main import _center

data = json.load(sys.stdin)
for folder, files in data.items():
    root = Path(folder)
    root.chmod(0o700)
    for name, value in files.items():
        path = root / name
        path.write_bytes(bytes.fromhex(value))
        path.chmod(0o600)
state, pki, socket = map(Path, ('/var/lib/dss-center', '/etc/dss-center/pki', '/run/dss-center'))
database = Database(state / 'center.sqlite3')
center = _center(database, pki)
with database.write() as db:
    actor = center.administrators.create(db, 'tester', 'fixture password initial')
    lifetime = int(os.environ.get('DSS_FIXTURE_ADMIN_SESSION_SECONDS', '900'))
    admin = center.administrators.sign_in(db, 'tester', 'fixture password initial', ttl=lifetime)
    enrollment = center.registry.enroll(db, 'live-fixture', 300, actor=actor)
for root in (state, pki, socket):
    for path in (root, *root.iterdir()):
        os.chown(path, 101, 101)
print(json.dumps({'admin': admin, 'enrollment': enrollment}))
"""


def _docker(*args, value=None, check=True):
    return subprocess.run(["docker", *args], input=value, text=True, capture_output=True, timeout=90, check=check)


def _pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM)


def _key(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def _pki(*, browser=False, server_names=("localhost",), site_authority=None):
    client_ca, client_key = authority_material()
    if browser:
        algorithm = hashes.SHA256()
        server_ca, issuer = site_authority or authority_material(ec.generate_private_key(ec.SECP256R1()), algorithm)
        leaf_key = ec.generate_private_key(ec.SECP256R1())
    else:
        algorithm = None
        server_ca, issuer = site_authority or authority_material()
        leaf_key = Ed25519PrivateKey.generate()
    now = datetime.now(timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    certificate = (x509.CertificateBuilder().issuer_name(server_ca.subject).subject_name(name).public_key(leaf_key.public_key())
                   .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=5))
                   .not_valid_after(now + timedelta(days=1))
                   .add_extension(x509.SubjectAlternativeName([x509.DNSName(host) for host in server_names]), False)
                   .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
                   .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), True).sign(issuer, algorithm))
    source = {
        "/var/lib/dss-center": {}, "/run/dss-center": {},
        "/etc/dss-center/pki": {"client-ca.pem": _pem(client_ca), "client-ca.key": _key(client_key),
                                 "policy-signing.key": _key(Ed25519PrivateKey.generate()), "enrollment.key": secrets.token_bytes(32),
                                 "short-code.key": secrets.token_bytes(32)},
        "/etc/dss-ingress": {"server.pem": _pem(certificate), "server.key": _key(leaf_key), "client-ca.pem": _pem(client_ca),
                              "nginx.conf": (HERE.parent / "deploy" / "nginx.conf").read_bytes()},
    }
    return {folder: {name: data.hex() for name, data in assets.items()} for folder, assets in source.items()}, _pem(server_ca).decode("ascii")


def main():
    prefix = "dss-t07-" + secrets.token_hex(6)
    label = "org.dss.fixture=" + prefix
    server, ingress = prefix + "-server", prefix + "-ingress"
    destinations = {"state": "/var/lib/dss-center", "pki": "/etc/dss-center/pki", "sock": "/run/dss-center",
                    "ingress": "/etc/dss-ingress", "client": "/run/dss-client"}
    volumes = {}
    try:
        for name, directory in destinations.items():
            volume = prefix + "-" + name
            _docker("volume", "create", "--label", label, volume)
            volumes[name] = ["--mount", f"type=volume,source={volume},target={directory}"]
        material, root = _pki()
        bootstrap = _docker("run", "--rm", "-i", "--network", "none", "--label", label, "--user", "0",
                            *volumes["state"], *volumes["pki"], *volumes["sock"], *volumes["ingress"],
                            "--entrypoint", "python", SERVER, "-c", BOOTSTRAP, value=json.dumps(material))
        session = {**json.loads(bootstrap.stdout), "server_ca": root}
        _docker("run", "-d", "--network", "none", "--label", label, "--name", server,
                *volumes["state"], *volumes["pki"], *volumes["sock"], SERVER)
        _docker("run", "-d", "--network", "none", "--label", label, "--name", ingress,
                *volumes["sock"], *volumes["ingress"], "--entrypoint", "nginx", INGRESS,
                "-c", "/etc/dss-ingress/nginx.conf", "-g", "daemon off;")
        test = (HERE / "tls_probe.py").read_text(encoding="utf-8")
        command = ["run", "--rm", "-i", "--network", "container:" + ingress, "--label", label, "--user", "0",
                   *volumes["client"], "--entrypoint", "python", SERVER, "-c", test]
        subprocess_result = _docker(*command, "active", value=json.dumps(session))
        print(subprocess_result.stdout, end="")
        _docker("exec", server, "dss-server", "revoke", "live-fixture", "1")
        _docker("kill", "--signal=KILL", server)
        _docker("start", server)
        print(_docker(*command, "revoked", value=json.dumps({"server_ca": root})).stdout, end="")
        mounts = _docker("inspect", "--format", "{{json .Mounts}}", server).stdout
        assert all("docker.sock" not in item["Destination"] and "docker.sock" not in item["Source"] for item in json.loads(mounts))
        print("Center installed and verified without a Docker daemon socket")
    except subprocess.CalledProcessError as error:
        message = (error.stderr or "").strip()
        # Command arguments and successful bootstrap output may carry fixture data.
        raise SystemExit(f"isolated TLS fixture failed: {message}") from None
    finally:
        active = _docker("ps", "--all", "--quiet", "--filter", "label=" + label, check=False).stdout.split()
        if active:
            _docker("rm", "-f", *active, check=False)
        for name in volumes:
            volume = prefix + "-" + name
            owner = _docker("volume", "inspect", "--format", '{{index .Labels "org.dss.fixture"}}', volume, check=False)
            if owner.returncode == 0 and owner.stdout.strip() == prefix:
                _docker("volume", "rm", volume, check=False)


if __name__ == "__main__":
    main()
