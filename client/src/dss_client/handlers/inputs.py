"""Common numeric limits applied by trusted read handlers."""

from dss_shared.policy import PolicyError
from dss_shared.protocol import MAX_LOCAL_OUTPUT_BYTES


def limit(constraints, key, maximum):
    return min(maximum, constraints.values.get(key, maximum))


def output_limit(constraints):
    return limit(constraints, "max_output_bytes", MAX_LOCAL_OUTPUT_BYTES)


def require_scope(constraints, key, item):
    if item not in constraints.values.get(key, ()):
        raise PolicyError("requested resource is outside the configured scope")
