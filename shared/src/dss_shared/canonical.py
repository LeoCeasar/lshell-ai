"""Deterministic UTF-8 JSON for DSS protocol v1 and operation bindings."""

from collections.abc import Mapping
import json
from types import MappingProxyType


MAX_JSON_DEPTH = 16
MAX_JSON_NODES = 4096
MAX_EXACT_INTEGER = (1 << 53) - 1


class CanonicalError(ValueError):
    """Input is outside the versioned canonical JSON value set."""


def _text(value: str) -> str:
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise CanonicalError("string is not valid UTF-8") from exc
    return value


def _normalize(value, *, freeze):
    nodes = 0

    def visit(item, depth):
        nonlocal nodes
        nodes += 1
        if depth > MAX_JSON_DEPTH or nodes > MAX_JSON_NODES:
            raise CanonicalError("JSON nesting or element count exceeds limit")
        if item is None or type(item) is bool:
            return item
        if type(item) is int:
            if abs(item) > MAX_EXACT_INTEGER:
                raise CanonicalError("integer exceeds exact wire range")
            return item
        if isinstance(item, str):
            return _text(item)
        if isinstance(item, Mapping):
            result = {}
            for key, element in item.items():
                if not isinstance(key, str):
                    raise CanonicalError("JSON object key must be a string")
                result[_text(key)] = visit(element, depth + 1)
            return MappingProxyType(result) if freeze else result
        if isinstance(item, (list, tuple)):
            result = [visit(element, depth + 1) for element in item]
            return tuple(result) if freeze else result
        raise CanonicalError("unsupported JSON value")

    return visit(value, 0)


def freeze_json(value):
    """Validate and detach a JSON value from mutable input."""
    return _normalize(value, freeze=True)


def canonical_bytes(value) -> bytes:
    """Encode sorted object keys and an exact, compact UTF-8 representation."""
    return json.dumps(
        _normalize(value, freeze=False),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def _unique_object(entries):
    result = {}
    for key, value in entries:
        if key in result:
            raise CanonicalError("duplicate JSON key")
        result[key] = value
    return result


def decode_canonical(payload: bytes):
    """Decode strict JSON. The transport bounds the byte count before calling."""
    try:
        return freeze_json(json.loads(payload.decode("utf-8"), object_pairs_hook=_unique_object))
    except CanonicalError:
        raise
    except (ValueError, RecursionError) as exc:
        raise CanonicalError("invalid JSON") from exc
