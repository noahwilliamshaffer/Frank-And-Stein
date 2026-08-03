"""Nuclei JSONL parser — allowlisted fields only.

Nuclei emits one JSON object per line. We parse each line and keep
a tightly bounded subset of fields per finding. Everything else
(matcher metadata, response bodies, base64 artifacts) is dropped.

Allowlisted fields per row:
- template_id        (the rule that fired)
- info.name          (human-readable name)
- info.severity      (info | low | medium | high | critical)
- info.tags          (list of tags)
- matched_at         (the URL or host that matched)
- type               (http / dns / tcp / ...)
- host               (the host that was tested)
- info.reference     (list of URLs)
- info.cve           (list of CVE ids when present)

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

from typing import Any

import orjson


_ALLOWED_TOP = {"template-id", "template_id", "matched-at", "matched_at", "host", "type"}
_ALLOWED_INFO = {"name", "severity", "tags", "reference", "classification"}
_ALLOWED_CLASSIFICATION = {"cve-id", "cve_id", "cwe-id", "cwe_id"}


def _normalize_field_name(name: str) -> str:
    return name.replace("-", "_")


def _extract_classification(info_classification: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(info_classification, dict):
        return {}
    out: dict[str, Any] = {}
    for k, v in info_classification.items():
        norm = _normalize_field_name(k)
        if k in _ALLOWED_CLASSIFICATION or norm in {"cve_id", "cwe_id"}:
            out[norm] = v
    return out


def _extract_info(info: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(info, dict):
        return {}
    out: dict[str, Any] = {}
    for k, v in info.items():
        if k in _ALLOWED_INFO:
            if k == "classification":
                out[k] = _extract_classification(v)
            else:
                out[k] = v
    return out


def _extract_row(row: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in row.items():
        if k in _ALLOWED_TOP:
            out[_normalize_field_name(k)] = v
        elif k == "info":
            out["info"] = _extract_info(v)
    return out


def parse_nuclei_jsonl(raw: str) -> dict[str, Any]:
    """Return ``{"findings": [...]}`` with allowlisted fields only."""
    findings: list[dict[str, Any]] = []
    parse_errors: list[str] = []
    for line_no, line in enumerate(raw.splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        try:
            row = orjson.loads(line)
        except orjson.JSONDecodeError as exc:
            parse_errors.append(f"line {line_no}: {exc}")
            continue
        if not isinstance(row, dict):
            continue
        findings.append(_extract_row(row))
    out: dict[str, Any] = {"findings": findings}
    if parse_errors:
        out["parse_errors"] = parse_errors
    return out
