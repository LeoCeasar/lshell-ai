"""Ownership record for the DSS SSH PAM environment substack."""

from .owned_rule_file import OwnedRuleFile


PAM_ENVIRONMENT = OwnedRuleFile("pam-environment-policy.json", ".dss-pam-environment", "pam-env-switch", 0o644, 8192)
