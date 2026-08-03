"""Tool-specific parsers.

Each parser takes raw tool output and returns a structured dict
containing **only** the allowlisted fields. Anything not in the
allowlist is dropped, not just hidden, so the AI cannot see fields
the operators have not vetted.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from .nmap_xml import parse_nmap_xml
from .nuclei_jsonl import parse_nuclei_jsonl

__all__ = ["parse_nmap_xml", "parse_nuclei_jsonl"]
