"""Read the bounded, JSON-compatible subset of DSS YAML configuration."""

from collections.abc import Mapping
import re

import yaml
from yaml.events import AliasEvent

from dss_shared.canonical import MAX_JSON_DEPTH, MAX_JSON_NODES, freeze_json
from dss_shared.policy import PolicyError


MAX_CONFIG_BYTES = 256 * 1024


class _PolicyLoader(yaml.SafeLoader):
    yaml_implicit_resolvers = {
        first: [(tag, pattern) for tag, pattern in entries
                if tag not in ("tag:yaml.org,2002:bool", "tag:yaml.org,2002:int")]
        for first, entries in yaml.SafeLoader.yaml_implicit_resolvers.items()
    }

    def __init__(self, stream):
        super().__init__(stream)
        self._depth = 0
        self._nodes = 0

    def compose_node(self, parent, index):
        event = self.peek_event()
        if isinstance(event, AliasEvent) or getattr(event, "anchor", None) is not None:
            raise PolicyError("YAML aliases and anchors are unsupported")
        if getattr(event, "tag", None) is not None:
            raise PolicyError("explicit YAML tags are unsupported")
        self._nodes += 1
        if self._depth > MAX_JSON_DEPTH or self._nodes > 2 * MAX_JSON_NODES:
            raise PolicyError("YAML depth or size exceeds limit")
        self._depth += 1
        try:
            return super().compose_node(parent, index)
        finally:
            self._depth -= 1

    def construct_mapping(self, node, deep=False):
        result = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str) or key in result:
                raise PolicyError("non-string or duplicate YAML key")
            result[key] = self.construct_object(value_node, deep=deep)
        return result


_PolicyLoader.add_implicit_resolver(
    "tag:yaml.org,2002:bool", re.compile(r"^(?:true|false)$"), ["t", "f"],
)
_PolicyLoader.add_implicit_resolver(
    "tag:yaml.org,2002:int", re.compile(r"^-?(?:0|[1-9][0-9]*)$"), list("-0123456789"),
)


def load_yaml(text: str):
    if not isinstance(text, str):
        raise PolicyError("YAML configuration must be text")
    try:
        if len(text) > MAX_CONFIG_BYTES or len(text.encode("utf-8")) > MAX_CONFIG_BYTES:
            raise PolicyError("YAML configuration exceeds byte limit")
        data = freeze_json(yaml.load(text, Loader=_PolicyLoader))
    except PolicyError:
        raise
    except (yaml.YAMLError, ValueError, RecursionError, OverflowError) as exc:
        raise PolicyError("invalid YAML configuration") from exc
    if not isinstance(data, Mapping):
        raise PolicyError("YAML configuration must be a mapping")
    return data
