"""Per-capability parameter contracts used after transport validation."""

from collections.abc import Mapping
from dataclasses import dataclass
import re
from types import MappingProxyType

from .canonical import MAX_EXACT_INTEGER
from .policy import PolicyError, require_fields, unique_sequence


_FIELD_NAME = re.compile(r"[a-z][a-z0-9_]{0,63}")
_KINDS = {"boolean", "integer", "text", "string_list"}


@dataclass(frozen=True)
class Field:
    kind: str
    required: bool
    lower: int
    upper: int
    max_length: int
    choices: tuple[str, ...]

    @classmethod
    def from_data(cls, data):
        require_fields(data, {"type"}, {"required", "min", "max", "max_length", "choices"})
        kind = data["type"]
        required = data.get("required", True)
        if not isinstance(kind, str) or kind not in _KINDS or type(required) is not bool:
            raise PolicyError("invalid parameter declaration")
        if kind != "integer" and ("min" in data or "max" in data):
            raise PolicyError("integer bounds require an integer field")
        if kind not in ("text", "string_list") and ("max_length" in data or "choices" in data):
            raise PolicyError("text bounds require a text field")
        lower = data.get("min", -MAX_EXACT_INTEGER)
        upper = data.get("max", MAX_EXACT_INTEGER)
        max_length = data.get("max_length", 256)
        choices = unique_sequence(data.get("choices", ()), "parameter choices")
        if "choices" in data and not choices:
            raise PolicyError("parameter choices cannot be empty")
        if (
            type(lower) is not int or type(upper) is not int
            or not -MAX_EXACT_INTEGER <= lower <= upper <= MAX_EXACT_INTEGER
            or type(max_length) is not int or not 1 <= max_length <= 2048
        ):
            raise PolicyError("invalid parameter field bounds")
        field = cls(kind, required, lower, upper, max_length, choices)
        for item in choices:
            field._text(item)
        return field

    def _text(self, value):
        if not isinstance(value, str) or not 1 <= len(value) <= self.max_length:
            raise PolicyError("parameter text is invalid or too long")
        if any(ord(c) < 32 or ord(c) == 127 or 0xD800 <= ord(c) <= 0xDFFF for c in value):
            raise PolicyError("parameter text contains invalid characters")
        if self.choices and value not in self.choices:
            raise PolicyError("parameter choice is not allowed")
        return value

    def validate(self, value):
        if self.kind == "text":
            return self._text(value)
        if self.kind == "string_list":
            if not isinstance(value, (list, tuple)) or not 1 <= len(value) <= 128:
                raise PolicyError("parameter list has invalid size")
            return tuple(self._text(item) for item in unique_sequence(value, "parameter list"))
        if self.kind == "integer" and type(value) is int and self.lower <= value <= self.upper:
            return value
        if self.kind == "boolean" and type(value) is bool:
            return value
        raise PolicyError("parameter value does not meet its contract")

    def as_data(self):
        fields = {"type": self.kind, "required": self.required}
        if self.kind == "integer":
            fields.update(min=self.lower, max=self.upper)
        if self.kind in ("text", "string_list"):
            fields["max_length"] = self.max_length
            if self.choices:
                fields["choices"] = list(self.choices)
        return fields


@dataclass(frozen=True)
class Parameters:
    fields: Mapping[str, Field]

    @classmethod
    def from_data(cls, data):
        if not isinstance(data, Mapping) or len(data) > 64:
            raise PolicyError("invalid parameter schema")
        if any(not isinstance(key, str) or not _FIELD_NAME.fullmatch(key) for key in data):
            raise PolicyError("invalid parameter field name")
        return cls(MappingProxyType({key: Field.from_data(spec) for key, spec in data.items()}))

    def validate(self, data):
        if not isinstance(data, Mapping) or data.keys() - self.fields.keys():
            raise PolicyError("unknown or invalid operation parameters")
        if any(field.required and key not in data for key, field in self.fields.items()):
            raise PolicyError("missing required operation parameter")
        return MappingProxyType({key: self.fields[key].validate(value) for key, value in data.items()})

    def as_data(self):
        return {key: spec.as_data() for key, spec in self.fields.items()}


NO_PARAMETERS = Parameters.from_data({})
