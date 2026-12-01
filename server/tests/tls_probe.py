"""Client probe executed inside the network-isolated test ingress namespace."""

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import ssl
import sys
from time import monotonic, sleep
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import HTTPSHandler, ProxyHandler, Request, build_opener

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


ROOT = Path("/run/dss-client")
BASE = "https://localhost:8443/api/v1"


def tls(root, credential=None):
    context = ssl.create_default_context(cadata=root)
    if credential is not None:
        context.load_cert_chain(ROOT / (credential + ".pem"), ROOT / (credential + ".key"))
    return build_opener(ProxyHandler({}), HTTPSHandler(context=context))


def call(opener, path, *, headers=None, data=None):
    prepared = {"Content-Type": "application/json", **(headers or {})}
    wire = json.dumps(data).encode("utf-8") if data is not None else None
    try:
        reply = opener.open(Request(BASE + path, data=wire, headers=prepared), timeout=5)
    except HTTPError as error:
        return error.code, None
    with reply:
        return reply.status, json.load(reply)


def csr(label):
    key = Ed25519PrivateKey.generate()
    path = ROOT / (label + ".key")
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    path.chmod(0o600)
    name = x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "client-supplied subject")])
    return x509.CertificateSigningRequestBuilder().subject_name(name).sign(key, None).public_bytes(serialization.Encoding.PEM).decode("ascii")


def foreign_certificate():
    csr("foreign")
    key = serialization.load_pem_private_key((ROOT / "foreign.key").read_bytes(), password=None)
    subject = x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "untrusted fixture")])
    now = datetime.now(timezone.utc)
    certificate = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
                   .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=1))
                   .not_valid_after(now + timedelta(hours=1)).sign(key, None))
    (ROOT / "foreign.pem").write_bytes(certificate.public_bytes(serialization.Encoding.PEM))


def active(payload):
    public = tls(payload["server_ca"])
    deadline = monotonic() + 10
    while True:
        try:
            if call(public, "/audit", headers={"Authorization": "Bearer " + payload["admin"]})[0] == 200:
                break
        except (OSError, URLError):
            pass
        if monotonic() >= deadline:
            raise AssertionError("TLS center did not become ready")
        sleep(0.05)
    status, data = call(public, "/clients/register", data={"csr": csr("first")},
                        headers={"Authorization": "Enrollment " + payload["enrollment"]})
    assert status == 201
    (ROOT / "first.pem").write_text(data["certificate"], encoding="ascii")
    first = tls(payload["server_ca"], "first")
    assert call(first, "/policies/current")[0] == 200
    assert call(first, "/audit", headers={"Authorization": "Bearer " + payload["admin"]})[0] == 403
    # A client without proof of the private key must remain anonymous at ingress.
    projection = {"X-DSS-TLS-Verified": "SUCCESS", "X-DSS-Client-Certificate": quote(data["certificate"], safe="")}
    assert call(public, "/policies/current", headers=projection)[0] == 403
    foreign_certificate()
    try:
        refused, _ = call(tls(payload["server_ca"], "foreign"), "/policies/current")
        assert refused in (400, 401, 403)
    except URLError as error:
        assert isinstance(error.reason, ssl.SSLError)
    renewal = {"kind": "renew", "binding_generation": 1, "csr": csr("second")}
    status, renewed = call(first, "/clients/heartbeat", data=renewal)
    assert status == 200 and call(first, "/policies/current")[0] == 401
    (ROOT / "second.pem").write_text(renewed["certificate"], encoding="ascii")
    assert call(tls(payload["server_ca"], "second"), "/policies/current")[0] == 200
    print("HTTPS administrator and real mTLS enrollment, role isolation and certificate rotation passed")


def revoked_after_recovery(payload):
    client = tls(payload["server_ca"], "second")
    deadline = monotonic() + 10
    while monotonic() < deadline:
        status, _ = call(client, "/policies/current")
        if status != 502:
            assert status == 401
            print("Revoked certificate remains rejected after the center process was killed and restarted")
            return
        sleep(0.05)
    raise AssertionError("center did not restart on its existing runtime socket")


if __name__ == "__main__":
    payload = json.load(sys.stdin)
    if sys.argv[1] == "active":
        active(payload)
    else:
        revoked_after_recovery(payload)
