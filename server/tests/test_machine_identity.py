"""Machine registration, rotation and retirement with real X.509 credentials."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from threading import Barrier

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
import pytest


def authority_material(key=None, algorithm=None):
    key = key or Ed25519PrivateKey.generate()
    now = datetime.now(timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "DSS Test Client CA")])
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=30)).add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
            .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, None, None), True).sign(key, algorithm))
    return cert, key


def make_csr(name="client-supplied name", *, key=None):
    key = key or Ed25519PrivateKey.generate()
    return (x509.CertificateSigningRequestBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
            .sign(key, None).public_bytes(serialization.Encoding.PEM).decode("ascii"))


@pytest.fixture
def machines(tmp_path):
    from dss_server.clients.registry import Registry
    from dss_server.database.storage import Database
    from dss_server.authentication.certificates import CertificateAuthority

    db = Database(tmp_path.resolve() / "center" / "server.sqlite3")
    cert, key = authority_material()
    return db, Registry(CertificateAuthority(cert, key), secret=b"t" * 32), cert


def test_concurrent_registration_binds_only_one_certificate(machines):
    from dss_server.errors import ServiceError
    from dss_server.authentication.certificates import fingerprint

    database, registry, ca = machines
    with database.write() as db:
        token = registry.enroll(db, "fixture-host", 120)
    ready = Barrier(2)

    def register(csr):
        ready.wait(3)
        try:
            with database.write() as db:
                return registry.register(db, token, csr)
        except ServiceError as error:
            return error.code

    with ThreadPoolExecutor(2) as executor:
        pair = list(executor.map(register, [make_csr(), make_csr()]))
    assert pair.count("ENROLLMENT_DENIED") == 1
    identity = next(entry for entry in pair if isinstance(entry, dict))
    cert = x509.load_pem_x509_certificate(identity["certificate"].encode("ascii"))
    cert.verify_directly_issued_by(ca)
    assert cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == "fixture-host"
    assert list(cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value) == [ExtendedKeyUsageOID.CLIENT_AUTH]
    with database.write() as db:
        binding = registry.authenticate(db, fingerprint(identity["certificate"]))
        assert (binding.machine_id, binding.generation) == ("fixture-host", 1)


def test_rotation_and_idempotent_unbind_cannot_change_new_binding(machines):
    from dss_server.authentication.certificates import fingerprint
    from dss_server.errors import ServiceError

    database, registry, _ca = machines
    with database.write() as db:
        identity = registry.register(db, registry.enroll(db, "fixture-host", 100), make_csr())
    first = fingerprint(identity["certificate"])
    replacement_csr = make_csr()
    with database.write() as db:
        rotated = registry.rotate(db, first, replacement_csr)
        assert registry.rotate(db, first, replacement_csr) == rotated
        with pytest.raises(ServiceError, match="MACHINE_IDENTITY_DENIED"):
            registry.authenticate(db, first)
    second = fingerprint(rotated["certificate"])
    with database.write() as db:
        ack = registry.unbind(db, second, "unlink-event", 1)
        again = registry.register(db, registry.enroll(db, "fixture-host", 100), make_csr())
        assert again["binding_generation"] == 2
        assert registry.unbind(db, second, "unlink-event", 1) == ack
        with pytest.raises(ServiceError):
            registry.unbind(db, second, "unlink-event", 2)
        assert registry.authenticate(db, fingerprint(again["certificate"])).generation == 2


def test_expired_certificate_only_has_scoped_retirement_fallback(machines):
    from dss_server.authentication.certificates import fingerprint
    from dss_server.errors import ServiceError

    database, registry, _ = machines
    current = int(registry.clock())
    registry.clock = lambda: current
    with database.write() as db:
        unused = registry.enroll(db, "fixture-host", 300)
        first = registry.register(db, registry.enroll(db, "fixture-host", 300), make_csr())
        registry.unbind(db, fingerprint(first["certificate"]), "unbind-initial", 1)
        with pytest.raises(ServiceError, match="ENROLLMENT_DENIED"):
            registry.register(db, unused, make_csr())
        latest = registry.register(db, registry.enroll(db, "fixture-host", 300), make_csr())
        current = latest["certificate_expires_at"]
        with pytest.raises(ServiceError, match="MACHINE_IDENTITY_DENIED"):
            registry.authenticate(db, fingerprint(latest["certificate"]))
        with pytest.raises(ServiceError, match="RETIREMENT_PROOF_DENIED"):
            registry.unbind(db, None, "late-unbind", 2, machine_id="fixture-host", retirement_token=first["retirement_token"])
        ack = registry.unbind(db, None, "late-unbind", 2, machine_id="fixture-host", retirement_token=latest["retirement_token"])
        assert ack == registry.unbind(db, None, "late-unbind", 2, machine_id="fixture-host", retirement_token=latest["retirement_token"])


def test_rotation_receipt_survives_long_disconnect_without_reauthorizing_old_cert(machines):
    from dss_server.authentication.certificates import fingerprint
    from dss_server.errors import ServiceError

    database, registry, _ = machines
    now = int(registry.clock())
    registry.clock = lambda: now
    with database.write() as db:
        first = registry.register(db, registry.enroll(db, "fixture-host", 300), make_csr())
        replaced = fingerprint(first["certificate"])
        csr = make_csr()
        now += 60
        result = registry.rotate(db, replaced, csr)
        now += 3600
        assert registry.rotate(db, replaced, csr) == result
        with pytest.raises(ServiceError, match="MACHINE_IDENTITY_DENIED"):
            registry.authenticate(db, replaced)
        with pytest.raises(ServiceError, match="MACHINE_IDENTITY_DENIED"):
            registry.rotate(db, replaced, make_csr())
        now = first["certificate_expires_at"]
        with pytest.raises(ServiceError, match="MACHINE_IDENTITY_DENIED"):
            registry.rotate(db, replaced, csr)
        assert registry.authenticate(db, fingerprint(result["certificate"])).generation == 1


def test_expiring_lease_is_renewed_without_changing_policy_identity(machines):
    from dss_server.clients.registry import Machine
    from dss_server.errors import ServiceError
    from dss_server.policy.signed import Policies

    database, registry, _ = machines
    clock = [int(registry.clock())]
    policy = Policies(Ed25519PrivateKey.generate(), lease_seconds=30, clock=lambda: clock[0])
    with database.write() as db:
        registry.register(db, registry.enroll(db, "fixture-host", 300), make_csr())
        machine = Machine("fixture-host", 1)
        original = policy.initial(db, machine)["document"]
        clock[0] += 30
        with pytest.raises(ServiceError, match="POLICY_LEASE_UNAVAILABLE"):
            policy.current(db, machine)
        renewed = policy.current(db, machine, renew=True)["document"]
        assert renewed["policy_digest"] == original["policy_digest"]
        assert renewed["policy_version"] == original["policy_version"]
        assert renewed["expires_at"] == original["expires_at"] + 30
