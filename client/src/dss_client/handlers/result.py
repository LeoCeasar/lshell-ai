"""A completed read operation before redaction and local audit."""

from collections.abc import Mapping
from dataclasses import dataclass, field


@dataclass(frozen=True)
class ReadResult:
    argv: tuple[str, ...]
    fields: Mapping = field(default_factory=dict)
    exit_code: int | None = 0
    stdout: str = ""
    stderr: str = ""
    truncated: bool = False
    timed_out: bool = False
    error_code: str | None = None
    executor_uid: int | None = None
