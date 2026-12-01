"""Issue and identify dedicated client certificates from authenticated CSRs."""

from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from dss_server.errors import ServiceError


def fingerprint(pem):
    return x509.load_pem_x509_certificate(pem.encode("ascii")).fingerprint(hashes.SHA256()).hex()


def client_csr(value):
    if not isinstance(value, str) or len(value) > 4096:
        raise ServiceError("INVALID_CSR")
    try:
        csr = x509.load_pem_x509_csr(value.encode("ascii"))
        if not isinstance(csr.public_key(), Ed25519PublicKey) or not csr.is_signature_valid:
            raise ValueError("invalid certificate key or proof")
    except (ValueError, TypeError) as error:
        raise ServiceError("INVALID_CSR") from error
    return csr


class CertificateAuthority:
    def __init__(self, certificate, key, *, lifetime=86400):
        if (not isinstance(key, Ed25519PrivateKey) or certificate.public_key() != key.public_key()
                or not certificate.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
                or not certificate.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign
                or type(lifetime) is not int or not 60 <= lifetime <= 604800):
            raise ValueError("invalid DSS client certificate authority")
        self.certificate = certificate
        self.key = key
        self.lifetime = lifetime

    def issue(self, machine_id, csr, now):
        start = int(self.certificate.not_valid_before_utc.timestamp())
        ca_end = int(self.certificate.not_valid_after_utc.timestamp())
        end = min(ca_end, now + self.lifetime)
        if not start <= now < end or end - now < 60:
            raise ServiceError("CERTIFICATE_AUTHORITY_UNAVAILABLE", 503)
        timestamp = lambda seconds: datetime.fromtimestamp(seconds, timezone.utc)
        certificate = (x509.CertificateBuilder()
                       .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, machine_id)]))
                       .issuer_name(self.certificate.subject).public_key(csr.public_key())
                       .serial_number(x509.random_serial_number()).not_valid_before(timestamp(max(start, now - 5)))
                       .not_valid_after(timestamp(end)).add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
                       .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, None, None), True)
                       .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), True).sign(self.key, None))
        return certificate.public_bytes(serialization.Encoding.PEM).decode("ascii"), end
