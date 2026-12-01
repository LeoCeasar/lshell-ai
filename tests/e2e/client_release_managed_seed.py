"""Publish a real signed binding for the offline release compatibility fixture."""

from datetime import datetime, timedelta, timezone
import sys
from time import time

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID

from dss_client.admin.binding import BindingAdministrator
from dss_client.admin.policy import PolicyAdministrator
from dss_client.authorization.center import CenterTrust

sys.path.insert(0, "/fixture/server")
from dss_server.authentication.certificates import CertificateAuthority
from dss_server.clients.registry import Machine
from dss_server.policy.signed import Policies


MACHINE = "release-preview-fixture"
DENY = {"version": 2, "default_action": "deny", "permissions": {}}
stamp = int(time())
now = datetime.fromtimestamp(stamp, timezone.utc)
issuer = Ed25519PrivateKey.generate()
signer = Ed25519PrivateKey.generate()
name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Release preview test authority")])
certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(issuer.public_key())
               .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1))
               .not_valid_after(now + timedelta(days=1)).add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
               .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, None, None), True)
               .sign(issuer, None))
ca = certificate.public_bytes(serialization.Encoding.PEM).decode("ascii")
public = signer.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
policies = Policies(signer, clock=lambda: stamp, lease_seconds=600)
document, _, signature = policies._sign(Machine(MACHINE, 1), 1, DENY, stamp)
envelope = {"document": document, "signature": signature}


class Issuer:
    def register(self, token, csr):
        assert token == "A" * 43
        request = x509.load_pem_x509_csr(csr.encode("ascii"))
        leaf, expires = CertificateAuthority(certificate, issuer).issue(MACHINE, request, stamp)
        return {"machine_id": MACHINE, "binding_generation": 1, "certificate": leaf,
                "certificate_expires_at": expires, "retirement_token": "R" * 43, "policy": envelope}

    def current_policy(self):
        return envelope

    def heartbeat(self, generation, _payload):
        return {"binding_generation": generation, "policy_version": document["policy_version"],
                "policy_digest": document["policy_digest"], "lease_expires_at": document["expires_at"], "approvals": []}


admin = PolicyAdministrator()
admin.apply(admin.preview()["confirmation"])
manager = BindingAdministrator(admin, client_factory=lambda *_args, **_options: Issuer())
manager.register(CenterTrust("https://dss.fixture", ca, ca, public.decode("ascii")), MACHINE, "A" * 43, actor=0)
