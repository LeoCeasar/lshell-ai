"""Ownership and reversible selection of the installed AppArmor profile."""

from .owned_rule_file import OwnedRuleFile


RECEIPT = "apparmor-profile.json"
_FILES = OwnedRuleFile(RECEIPT, ".dss-profile-assets", "apparmor", mode=0o644, limit=16384)

install = _FILES.install
verify_owned = _FILES.verify_owned


def select(profile, state, transaction, previous, offered, *, forward, cache_mtime_ns=0):
    _FILES.select(profile, state, transaction, previous, offered, forward=forward, cache_mtime_ns=cache_mtime_ns)
