"""Verify a signed center lease without any trust in the received endpoint data."""

import base64
from collections.abc import Mapping
from dataclasses import dataclass
import hashlib
import hmac

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from dss_shared.authorization import identifier
from dss_shared.canonical import MAX_EXACT_INTEGER, canonical_bytes, freeze_json
from dss_shared.policy import PolicyError, PolicyTable, require_fields
from dss_shared.policy_lease import (
    MAX_POLICY_LEASE_SECONDS, POLICY_CONTENT_FIELDS, POLICY_LEASE_DOMAIN, POLICY_LEASE_SCHEMA,
)


_DOCUMENT_FIELDS = POLICY_CONTENT_FIELDS | {"schema_version", "issued_at", "expires_at", "key_id", "policy_digest"}


@dataclass(frozen=True)
class PolicyLease:
    machine_id: str
    binding_generation: int
    version: int
    issued_at: int
    expires_at: int
    digest: str
    policy: PolicyTable
    envelope: Mapping

    @classmethod
    def verify(cls, envelope, signing_key, *, machine_id, generation, now):
        require_fields(envelope, {"document", "signature"})
        document = envelope["document"]
        require_fields(document, _DOCUMENT_FIELDS)
        schema, bound, version, issued, expires = (document[field] for field in (
            "schema_version", "binding_generation", "policy_version", "issued_at", "expires_at",
        ))
        if (type(schema) is not int or schema != POLICY_LEASE_SCHEMA or not identifier(machine_id)
                or document["machine_id"] != machine_id or type(generation) is not int or bound != generation
                or any(type(value) is not int or not 1 <= value <= MAX_EXACT_INTEGER
                       for value in (bound, version, issued, expires))
                or not 1 <= expires - issued <= MAX_POLICY_LEASE_SECONDS):
            raise PolicyError("signed policy has an invalid schema, binding or lifetime")
        if now is not None and not issued <= now < expires:
            raise PolicyError("signed policy is outside its validity period")
        if (not isinstance(signing_key, Ed25519PublicKey)
                or document["key_id"] != hashlib.sha256(signing_key.public_bytes_raw()).hexdigest()):
            raise PolicyError("policy signing identity is not trusted")
        signature = envelope["signature"]
        if not isinstance(signature, str) or len(signature) != 88 or not signature.isascii():
            raise PolicyError("signed policy has an invalid signature encoding")
        try:
            signing_key.verify(base64.b64decode(signature, validate=True), POLICY_LEASE_DOMAIN + canonical_bytes(document))
        except (InvalidSignature, ValueError) as error:
            raise PolicyError("policy signature verification failed") from error
        digest = hashlib.sha256(canonical_bytes({field: document[field] for field in POLICY_CONTENT_FIELDS})).hexdigest()
        if not isinstance(document["policy_digest"], str) or len(document["policy_digest"]) != 64:
            raise PolicyError("signed policy has an invalid content digest")
        if not document["policy_digest"].isascii() or not hmac.compare_digest(document["policy_digest"], digest):
            raise PolicyError("signed policy content digest does not match")
        table = PolicyTable.from_data(document["policy"])
        return cls(machine_id, bound, version, issued, expires, digest, table, freeze_json(envelope))

    def valid_at(self, now):
        return self.issued_at <= now < self.expires_at

    def check_successor(self, previous):
        if ((self.machine_id, self.binding_generation) != (previous.machine_id, previous.binding_generation)
                or self.version < previous.version or self.issued_at < previous.issued_at
                or (self.version == previous.version
                    and (self.digest != previous.digest or self.expires_at < previous.expires_at))):
            raise PolicyError("signed policy would replay or replace an existing version")
