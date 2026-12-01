"""Remove known credentials before an execution result is stored or displayed."""

from collections.abc import Mapping
import re

from dss_shared.protocol import MAX_LOCAL_OUTPUT_BYTES


REDACTED = "[REDACTED]"
_SECRET = (
    r"(?:[a-z0-9_.-]{0,64}?(?:password|passwd|passphrase|secret|credential|api[-_.]?key|"
    r"private[-_.]?key|access[-_.]?key|authorization|cookie|token|otp|short[-_.]?code)"
    r"[a-z0-9_.-]{0,64}?)"
)
_SENSITIVE_KEY = re.compile(
    rf"^(?:{_SECRET}|prompt|messages|request[-_.]?body)$", re.IGNORECASE,
)
_LABELED_VALUE = re.compile(
    rf"""(?im)(\b{_SECRET}["']?\s*[:=]\s*)[^\r\n]*""",
)
_TOKEN = re.compile(r"(?i)\b(?:bearer|basic)[ \t]+[A-Za-z0-9._~+/=-]+")
_PRIVATE_KEY = re.compile(
    r"-----BEGIN [^-\r\n]{0,64}PRIVATE KEY-----.*?"
    r"(?:-----END [^-\r\n]{0,64}PRIVATE KEY-----|\Z)", re.DOTALL,
)


def truncate_utf8(value: str, budget: int) -> tuple[str, bool]:
    raw = value.encode("utf-8", errors="replace")
    return raw[:budget].decode("utf-8", errors="ignore"), len(raw) > budget


def omit_incomplete_line(value: str) -> str:
    """An input capture cut in mid-line is not safe to disclose."""
    return value[:value.rfind("\n") + 1]


class Redactor:
    def __init__(self, literals=(), *, max_output_bytes: int = MAX_LOCAL_OUTPUT_BYTES):
        if type(max_output_bytes) is not int or not 1 <= max_output_bytes <= MAX_LOCAL_OUTPUT_BYTES:
            raise ValueError("invalid output byte budget")
        if any(not isinstance(value, str) or not value for value in literals):
            raise ValueError("invalid redaction literal")
        self.literals = tuple(sorted(set(literals), key=len, reverse=True))
        self.max_output_bytes = max_output_bytes

    def text(self, value: str) -> str:
        value = _PRIVATE_KEY.sub(REDACTED, value)
        for marker in self.literals:
            value = value.replace(marker, REDACTED)
        value = _LABELED_VALUE.sub(lambda match: match.group(1) + REDACTED, value)
        return _TOKEN.sub(REDACTED, value)

    def value(self, item):
        if isinstance(item, Mapping):
            return {
                key: REDACTED if _SENSITIVE_KEY.fullmatch(key) else self.value(value)
                for key, value in item.items()
            }
        if isinstance(item, (list, tuple)):
            return [self.value(value) for value in item]
        if isinstance(item, str):
            return self.text(item)
        return item

    def argv(self, argv):
        safe = []
        secret_next = False
        for arg in argv:
            if secret_next:
                safe.append(REDACTED)
                secret_next = False
            elif arg.startswith("-") and _SENSITIVE_KEY.fullmatch(arg.lstrip("-")):
                safe.append(arg)
                secret_next = True
            else:
                safe.append(self.text(arg))
        return safe

    def streams(self, stdout, stderr, *, limit=None):
        budget = self.max_output_bytes if limit is None else min(limit, self.max_output_bytes)
        output, clipped_out = truncate_utf8(self.text(stdout), budget)
        remaining = budget - len(output.encode("utf-8"))
        error, clipped_err = truncate_utf8(self.text(stderr), remaining)
        return output, error, clipped_out or clipped_err
