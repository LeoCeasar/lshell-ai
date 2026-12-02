"""Pinned transport and enrollment for the DSS center's v1 machine API."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from http.client import HTTPException, HTTPSConnection
from pathlib import Path
from queue import Empty, SimpleQueue
import re
import socket
import ssl
import stat
from tempfile import TemporaryDirectory
from threading import BoundedSemaphore, Thread, Timer
from time import monotonic, time
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from dss_shared.authorization import identifier
from dss_shared.canonical import MAX_EXACT_INTEGER, canonical_bytes, decode_canonical
from dss_shared.policy import PolicyError, require_fields
from dss_shared.protocol import (
    CENTER_API_OFFER_HEADER, CENTER_API_VERSIONS, CENTER_API_VERSION_HEADER, CENTER_COMPATIBILITY_PATH, MAX_FRAME_BYTES,
)

from dss_client.handlers.http_transport import remaining_time
from dss_client.policy.lease import PolicyLease


_TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
_ERROR_CODE = re.compile(r"[A-Z][A-Z0-9_]{0,63}")
_CERTIFICATE_BYTES = 16384
_MAX_RESPONSE_BYTES = 2 * 1024 * 1024
_DNS_SLOTS = BoundedSemaphore(4)


def _token(value):
    if not isinstance(value, str) or not _TOKEN.fullmatch(value):
        raise PolicyError("invalid center credential")
    return value


def _pem(value):
    if not isinstance(value, str) or not 1 <= len(value) <= _CERTIFICATE_BYTES or not value.isascii():
        raise PolicyError("invalid center key or certificate encoding")
    return value.encode("ascii")


def _endpoint(url):
    if not isinstance(url, str) or not url.isascii() or len(url) > 300 or any(ord(c) <= 32 or c in "\\%,#?" for c in url):
        raise PolicyError("center URL must be a fixed HTTPS origin")
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError as error:
        raise PolicyError("center URL must be a fixed HTTPS origin") from error
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None or parsed.path
            or parsed.netloc.endswith(":") or port == 0 or url != "https://" + parsed.netloc):
        raise PolicyError("center URL must be a fixed HTTPS origin")
    return parsed.hostname, port or 443


@dataclass(frozen=True)
class CenterTrust:
    url: str
    tls_ca: str = field(repr=False)
    machine_ca: str = field(repr=False)
    policy_signer: str = field(repr=False)

    def __post_init__(self):
        _endpoint(self.url)
        self.signing_public_key()
        try:
            for authority in (self.tls_ca, self.machine_ca):
                certificates = x509.load_pem_x509_certificates(_pem(authority))
                if len(certificates) != 1 or not certificates[0].extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
                    raise PolicyError("a single pinned CA certificate is required")
        except (ValueError, x509.ExtensionNotFound) as error:
            raise PolicyError("invalid center trust anchor") from error

    def signing_public_key(self):
        try:
            key = serialization.load_pem_public_key(_pem(self.policy_signer))
        except (ValueError, UnsupportedAlgorithm) as error:
            raise PolicyError("invalid pinned policy signing key") from error
        if not isinstance(key, Ed25519PublicKey):
            raise PolicyError("policy signing key must be Ed25519")
        return key

    def as_data(self):
        return {"url": self.url, "tls_ca": self.tls_ca, "machine_ca": self.machine_ca, "policy_signer": self.policy_signer}


@dataclass(frozen=True)
class MachineCredential:
    certificate: str = field(repr=False)
    private_key: str = field(repr=False)
    expires_at: int

    def renewal_due(self, now, *, authority):
        if now >= self.expires_at:
            return False
        issuer = x509.load_pem_x509_certificate(_pem(authority))
        if self.expires_at >= issuer.not_valid_after_utc.timestamp():
            return False
        leaf = x509.load_pem_x509_certificate(_pem(self.certificate))
        lifetime = self.expires_at - int(leaf.not_valid_before_utc.timestamp())
        return self.expires_at - now <= min(3600, lifetime // 4)

    @classmethod
    def checked(cls, certificate, private_key, expires_at, *, authority, machine_id, now):
        if type(expires_at) is not int or not 1 <= expires_at <= MAX_EXACT_INTEGER:
            raise PolicyError("invalid machine certificate expiry")
        try:
            key = serialization.load_pem_private_key(_pem(private_key), password=None)
            leaf = x509.load_pem_x509_certificate(_pem(certificate))
            issuer = x509.load_pem_x509_certificate(_pem(authority))
            leaf.verify_directly_issued_by(issuer)
            usage = leaf.extensions.get_extension_for_class(x509.KeyUsage).value
            purposes = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
            constraints = leaf.extensions.get_extension_for_class(x509.BasicConstraints).value
        except (ValueError, TypeError, InvalidSignature, UnsupportedAlgorithm, x509.ExtensionNotFound) as error:
            raise PolicyError("machine certificate was not issued by the pinned authority") from error
        names = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, machine_id)])
        if (not isinstance(key, Ed25519PrivateKey) or leaf.public_key() != key.public_key()
                or leaf.subject != names or purposes != x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH])
                or constraints.ca or not usage.digital_signature or usage.key_cert_sign
                or int(leaf.not_valid_after_utc.timestamp()) != expires_at
                or leaf.not_valid_before_utc < issuer.not_valid_before_utc or leaf.not_valid_after_utc > issuer.not_valid_after_utc):
            raise PolicyError("machine certificate does not match the registered key and identity")
        if now is not None and not leaf.not_valid_before_utc.timestamp() <= now < expires_at:
            raise PolicyError("machine certificate is outside its validity period")
        return cls(certificate, private_key, expires_at)

    def as_data(self):
        return {"certificate": self.certificate, "private_key": self.private_key, "expires_at": self.expires_at}


@dataclass(frozen=True)
class Enrollment:
    trust: CenterTrust
    machine_id: str
    generation: int
    credential: MachineCredential
    retirement_token: str = field(repr=False)
    lease: PolicyLease


def new_csr(machine_id):
    if not identifier(machine_id):
        raise PolicyError("invalid center machine ID")
    key = Ed25519PrivateKey.generate()
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, machine_id)])
    csr = x509.CertificateSigningRequestBuilder().subject_name(subject).sign(key, None)
    private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return csr.public_bytes(serialization.Encoding.PEM).decode("ascii"), private.decode("ascii")


def enroll(trust, machine_id, token, *, client=None, now=None):
    """Validate enrollment before exposing a binding to the policy publisher."""
    csr, key = new_csr(machine_id)
    client = CenterClient(trust) if client is None else client
    response = client.register(_token(token), csr)
    instant = int(time()) if now is None else now
    require_fields(response, {"machine_id", "binding_generation", "certificate", "certificate_expires_at",
                              "retirement_token", "policy"})
    generation = response["binding_generation"]
    if response["machine_id"] != machine_id or type(generation) is not int or not 1 <= generation <= MAX_EXACT_INTEGER:
        raise PolicyError("center enrollment returned a different identity")
    credential = MachineCredential.checked(response["certificate"], key, response["certificate_expires_at"],
                                           authority=trust.machine_ca, machine_id=machine_id, now=instant)
    lease = PolicyLease.verify(response["policy"], trust.signing_public_key(), machine_id=machine_id,
                              generation=generation, now=instant)
    if lease.version != 1 or lease.policy.baseline is not None or any(
            rule.decision.value != "deny" for rule in lease.policy.rules.values()):
        raise PolicyError("initial center policy must deny operations")
    return Enrollment(trust, machine_id, generation, credential, _token(response["retirement_token"]), lease)


class CenterError(OSError):
    def __init__(self, code, *, status=None):
        self.code = code
        self.status = status
        super().__init__(code)


class CenterProtocolError(CenterError):
    """Compatibility was rejected before any business request was sent."""

    def __init__(self, *, status=None):
        super().__init__("CENTER_PROTOCOL_INCOMPATIBLE", status=status)


def _read_json(response, deadline, *, maximum=_MAX_RESPONSE_BYTES):
    if response.getheader("Content-Type", "").split(";", 1)[0].strip().lower() != "application/json":
        raise CenterError("INVALID_CENTER_RESPONSE", status=response.status)
    if response.length is not None and response.length > maximum:
        raise CenterError("INVALID_CENTER_RESPONSE", status=response.status)
    data = bytearray()
    while len(data) <= maximum:
        remaining_time(deadline)
        part = response.read1(min(65536, maximum + 1 - len(data)))
        if not part:
            # The deadline timer can wake a stalled TLS read with EOF.
            remaining_time(deadline)
            if response.length not in (None, 0):
                raise CenterError("INCOMPLETE_CENTER_RESPONSE", status=response.status)
            return decode_canonical(bytes(data))
        data.extend(part)
    raise CenterError("INVALID_CENTER_RESPONSE", status=response.status)


def _addresses(host, port, deadline):
    # System DNS may ignore the socket timeout. Limit outstanding lookups even
    # when an operating system resolver never returns.
    if not _DNS_SLOTS.acquire(timeout=remaining_time(deadline)):
        raise TimeoutError("center resolution deadline expired")
    queue = SimpleQueue()

    def lookup():
        try:
            queue.put(socket.getaddrinfo(host, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP))
        except (OSError, ValueError) as error:
            queue.put(error)
        finally:
            _DNS_SLOTS.release()

    try:
        Thread(target=lookup, daemon=True).start()
    except RuntimeError:
        _DNS_SLOTS.release()
        raise TimeoutError("center resolver worker unavailable") from None
    try:
        addresses = queue.get(timeout=remaining_time(deadline))
    except Empty:
        raise TimeoutError("center resolution deadline expired") from None
    if isinstance(addresses, Exception):
        raise addresses
    return addresses


class _CenterConnection(HTTPSConnection):
    def __init__(self, host, port, *, context, deadline):
        super().__init__(host, port, context=context, timeout=remaining_time(deadline))
        self.tls_context = context
        self.deadline = deadline

    def connect(self):
        last_error = OSError("no center network address")
        for family, kind, protocol, _, address in _addresses(self.host, self.port, self.deadline):
            stream = socket.socket(family, kind, protocol)
            try:
                stream.settimeout(remaining_time(self.deadline))
                stream.connect(address)
            except OSError as error:
                stream.close()
                last_error = error
                continue
            try:
                stream.settimeout(remaining_time(self.deadline))
                self.sock = self.tls_context.wrap_socket(stream, server_hostname=self.host)
            except BaseException:
                stream.close()
                raise
            return
        raise last_error


class CenterClient:
    """Use a fixed HTTPS origin with no proxies, redirects or implicit CA roots."""

    def __init__(self, trust, *, credential=None, timeout=2):
        if type(timeout) not in (int, float) or not 0 < timeout <= 10:
            raise ValueError("invalid center timeout")
        self.host, self.port = _endpoint(trust.url)
        self.credential = credential
        self.timeout = timeout
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.context.load_verify_locations(cadata=trust.tls_ca)
        if credential is not None:
            # Python's SSLContext accepts filenames for client authentication.
            # The temporary directory is mode 0700 and deleted after loading.
            parent = Path("/tmp").resolve(strict=True)
            for path in (parent, *parent.parents):
                info = path.lstat()
                sticky = path == parent and info.st_mode & stat.S_ISVTX
                if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or (info.st_mode & 0o022 and not sticky):
                    raise PolicyError("unsafe temporary path for machine TLS context")
            with TemporaryDirectory(prefix="dss-center-key-", dir=parent) as directory:
                certificate = Path(directory) / "client.pem"
                private = Path(directory) / "client.key"
                certificate.write_bytes(_pem(credential.certificate))
                private.touch(mode=0o600)
                private.write_bytes(_pem(credential.private_key))
                self.context.load_cert_chain(certificate, private)

    def _exchange(self, method, path, expected, payload=None, authorization=None):
        body = canonical_bytes(payload) if payload is not None else None
        if body is not None and len(body) > MAX_FRAME_BYTES:
            raise PolicyError("center request exceeds byte limit")
        headers = {"Accept": "application/json", "Accept-Encoding": "identity", "Connection": "close"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        if authorization is not None:
            headers["Authorization"] = authorization
        deadline = monotonic() + self.timeout
        connection = _CenterConnection(self.host, self.port, deadline=deadline, context=self.context)
        timer = None
        try:
            connection.connect()
            stream = connection.sock

            def abort():
                try:
                    stream.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

            timer = Timer(remaining_time(deadline), abort)
            timer.daemon = True
            timer.start()
            # Use the already authenticated socket and the same total deadline for
            # negotiation and execution. A closed socket must not silently reconnect.
            connection.auto_open = False
            offer = ",".join(map(str, CENTER_API_VERSIONS))
            connection.request("GET", CENTER_COMPATIBILITY_PATH,
                               headers={CENTER_API_OFFER_HEADER: offer, "Accept": "application/json"})
            with connection.getresponse() as response:
                if response.status in (404, 405, 426):
                    raise CenterProtocolError(status=response.status)
                if response.status != 200:
                    raise CenterError("CENTER_UNAVAILABLE", status=response.status)
                try:
                    negotiated = _read_json(response, deadline, maximum=256)
                except (CenterError, ValueError) as error:
                    raise CenterProtocolError(status=response.status) from error
            version = negotiated["version"] if isinstance(negotiated, Mapping) and set(negotiated) == {"version"} else None
            if type(version) is not int or version not in CENTER_API_VERSIONS or connection.sock is not stream:
                raise CenterProtocolError()
            headers[CENTER_API_VERSION_HEADER] = str(version)
            stream.settimeout(remaining_time(deadline))
            connection.request(method, f"/api/v{version}" + path, body=body, headers=headers)
            with connection.getresponse() as response:
                data = _read_json(response, deadline)
                if response.status != expected:
                    code = data.get("code") if isinstance(data, Mapping) else None
                    if not isinstance(code, str) or not _ERROR_CODE.fullmatch(code):
                        code = "CENTER_REQUEST_DENIED"
                    raise CenterError(code, status=response.status)
                return data
        except CenterError:
            raise
        except ssl.SSLCertVerificationError as error:
            raise CenterError("CENTER_IDENTITY_DENIED") from error
        except (OSError, HTTPException, ValueError) as error:
            raise CenterError("CENTER_UNAVAILABLE") from error
        finally:
            if timer is not None:
                timer.cancel()
                timer.join()
            connection.close()

    def _machine(self, method, path, payload=None, *, expected=200):
        if self.credential is None:
            raise PolicyError("a bound machine certificate is required")
        return self._exchange(method, path, expected, payload)

    def register(self, token, csr):
        if self.credential is not None:
            raise PolicyError("registration requires an unbound transport")
        return self._exchange("POST", "/clients/register", 201, {"csr": csr}, "Enrollment " + _token(token))

    def current_policy(self):
        return self._machine("GET", "/policies/current")

    @staticmethod
    def _request_path(request_id):
        if not identifier(request_id):
            raise PolicyError("invalid center request ID")
        return "/requests/" + request_id

    @staticmethod
    def _request_fields(binding):
        return {"requester_uid": binding.requester_uid, "operation": binding.operation,
                "parameters": binding.parameters, "resource_id": binding.resource_id,
                "policy_version": binding.policy_generation}

    def submit_request(self, binding):
        fields = {**self._request_fields(binding), "request_id": binding.request_id}
        return self._machine("POST", "/requests", fields, expected=201)

    def view(self, request_id):
        return self._machine("GET", self._request_path(request_id))

    def redeem_request(self, request_id, code, uid):
        return self._machine("POST", self._request_path(request_id) + "/redeem", {"code": code, "redeemer_uid": uid})

    def consume_request(self, binding):
        return self._machine("POST", self._request_path(binding.request_id) + "/consume", self._request_fields(binding))

    def report_summary(self, summary):
        return self._machine("POST", self._request_path(summary.request_id) + "/result", summary.as_data())

    def report_batch(self, summaries):
        if not 1 <= len(summaries) <= 32:
            raise PolicyError("invalid center status batch size")
        return self._machine("POST", "/audit/batch", {"events": [summary.as_data() for summary in summaries]})

    def heartbeat(self, generation, acknowledgement=None):
        body = {**(acknowledgement or {}), "kind": "heartbeat", "binding_generation": generation}
        return self._machine("POST", "/clients/heartbeat", body)

    def renew(self, generation, csr):
        return self._machine("POST", "/clients/heartbeat", {"kind": "renew", "binding_generation": generation, "csr": csr})

    def retire(self, token, event_id, machine_id, generation):
        if self.credential is not None:
            raise PolicyError("binding retirement uses a scoped credential")
        if not identifier(event_id) or not identifier(machine_id) or type(generation) is not int or generation < 1:
            raise PolicyError("invalid binding retirement identity")
        receipt = self._exchange("POST", "/clients/heartbeat", 200, {
            "kind": "unbind", "binding_generation": generation, "event_id": event_id, "machine_id": machine_id,
        }, "Retirement " + _token(token))
        try:
            require_fields(receipt, {"event_id", "machine_id", "binding_generation", "acknowledged_at"})
        except PolicyError as error:
            raise CenterError("INVALID_RETIREMENT_RECEIPT", status=200) from error
        stamp, bound = receipt["acknowledged_at"], receipt["binding_generation"]
        if (type(stamp) is not int or not 1 <= stamp <= MAX_EXACT_INTEGER or type(bound) is not int
                or (receipt["event_id"], receipt["machine_id"], bound) != (event_id, machine_id, generation)):
            raise CenterError("INVALID_RETIREMENT_RECEIPT", status=200)
        return receipt
