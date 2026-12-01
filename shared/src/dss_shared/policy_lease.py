"""Wire constants shared by the policy issuer and verifier."""

POLICY_LEASE_DOMAIN = b"dss-policy-lease-v1\0"
POLICY_LEASE_SCHEMA = 1
MAX_POLICY_LEASE_SECONDS = 3600
POLICY_CONTENT_FIELDS = frozenset({"machine_id", "binding_generation", "policy_version", "policy"})
