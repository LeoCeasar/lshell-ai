"""Ownership record for the dedicated account's system-bus rule file."""

from .owned_rule_file import OwnedRuleFile


LOGIN_BUS = OwnedRuleFile("login-bus-policy.json", ".dss-login-bus", "login-bus-switch", 0o644, 8192)
