"""Sanitizer core: strip control chars, truncate, run injection detector.

Spec §8 sanitizer step in plain terms:
1. Strip ASCII control characters except the usual whitespace.
2. Detect injection patterns (see ``injection_detector``).
3. Parse only an allowlisted set of fields per tool (see ``parsers``).
4. Truncate any single field at 10000 chars (spec §12 test_sanitizer).
5. Label the result as untrusted tool-derived data.

The output of ``sanitize`` is a pure data structure ready to be
posted to the API's internal endpoint. The DB write happens there.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from .injection_detector import scan

# Allowed whitespace: tab, LF, CR. Everything else <0x20 is stripped.
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")

FIELD_TRUNCATE_AT = 10_000


@dataclass(slots=True)
class SanitizeResult:
    parsed_json: dict[str, Any]
    injection_flags: list[dict[str, str]] = field(default_factory=list)
    is_safe: bool = True
    truncated_fields: list[str] = field(default_factory=list)


def strip_control_chars(text: str) -> str:
    return _CONTROL_CHAR_RE.sub("", text)


def truncate_field(value: Any, *, max_chars: int = FIELD_TRUNCATE_AT) -> tuple[Any, bool]:
    """Truncate a string field. Returns (new_value, was_truncated)."""
    if isinstance(value, str) and len(value) > max_chars:
        return value[:max_chars] + "...[truncated]", True
    return value, False


def _walk_and_truncate(obj: Any, path: str, truncated: list[str]) -> Any:
    """Recurse through a JSON-like structure and truncate long strings."""
    if isinstance(obj, str):
        new, was = truncate_field(obj)
        if was:
            truncated.append(path)
        return new
    if isinstance(obj, list):
        return [_walk_and_truncate(v, f"{path}[{i}]", truncated) for i, v in enumerate(obj)]
    if isinstance(obj, dict):
        return {k: _walk_and_truncate(v, f"{path}.{k}" if path else k, truncated) for k, v in obj.items()}
    return obj


def sanitize(*, raw: str, parsed: dict[str, Any]) -> SanitizeResult:
    """Run injection detection on the raw string, truncate parsed fields,
    and return a single SanitizeResult."""
    # Injection detection runs on the cleaned (control-char-stripped) raw
    # text so escape sequences that hid the payload do not also hide it
    # from the regex.
    cleaned = strip_control_chars(raw)
    flags = scan(cleaned)

    truncated: list[str] = []
    parsed_truncated = _walk_and_truncate(parsed, "", truncated)

    return SanitizeResult(
        parsed_json=parsed_truncated,
        injection_flags=[f.to_dict() for f in flags],
        is_safe=not flags,
        truncated_fields=truncated,
    )
