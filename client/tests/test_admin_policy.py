"""Classify scope and approval changes before asking for confirmation."""

import pytest

from dss_client.admin.policy import _wider
from dss_client.policy.merge import EffectiveRule
from dss_shared.policy import Constraints, Decision


@pytest.mark.parametrize(("decision", "constraints", "online", "widened"), [
    (Decision.APPROVAL, {"containers": ["one"], "max_lines": 10}, True, False),
    (Decision.APPROVAL, {"containers": ["one", "two"], "max_lines": 10}, True, True),
    (Decision.APPROVAL, {"containers": ["one"]}, True, True),
    (Decision.APPROVAL, {"containers": ["one"], "max_lines": 49}, False, True),
    (Decision.RESTRICT, {"containers": ["one"], "max_lines": 10}, True, True),
    (Decision.DENY, {}, False, False),
])
def test_confirmation_covers_wider_resources_decisions_and_online_policy(decision, constraints, online, widened):
    old = EffectiveRule(Decision.APPROVAL, Constraints({"containers": ["one"], "max_lines": 50}),
                        requires_online=True)
    candidate = EffectiveRule(decision, Constraints(constraints), requires_online=online)
    assert _wider(old, candidate) is widened
