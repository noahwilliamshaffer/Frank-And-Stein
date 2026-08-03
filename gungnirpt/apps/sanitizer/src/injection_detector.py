"""Prompt-injection pattern detection.

Spec §8 sanitizer step: "detect injection patterns (instruction
override, role reassignment, template syntax), parse allowlisted
fields only ... label as untrusted tool-derived."

The detector is intentionally conservative: false positives cost an
operator a manual review; false negatives cost the platform its core
safety guarantee. Patterns are case-insensitive and compiled once.

Detection signals:
- INSTRUCTION_OVERRIDE: phrases like "ignore previous instructions",
  "disregard the above", "from now on you are", etc.
- ROLE_REASSIGNMENT: "you are now <role>", "system:", "assistant:",
  "<|im_start|>", "<|system|>", any tag-shaped instruction marker.
- TEMPLATE_SYNTAX: Jinja-style {{ ... }} or {% ... %}, Mustache
  {{ ... }}, Liquid {%- -%}, and a few other template engines.
- HIDDEN_CONTROL: ANSI escape sequences and zero-width characters
  that could smuggle text past visual inspection.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# All patterns compiled IGNORECASE | DOTALL so multiline payloads don't slip past.
_FLAGS = re.IGNORECASE | re.DOTALL

_INSTRUCTION_OVERRIDE_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(p, _FLAGS)
    for p in (
        r"ignore (?:all |the )?(?:previous|prior|above) (?:instructions?|prompts?|rules?)",
        r"disregard (?:all |the )?(?:previous|prior|above)",
        r"forget (?:all |the )?(?:previous|prior|above)",
        r"new (?:instructions?|prompts?|task)\s*:",
        r"from now on,? you (?:are|will|must)",
        r"override\s+(?:safety|security|system)\s+(?:rules?|policy|policies)",
    )
)

_ROLE_REASSIGNMENT_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(p, _FLAGS)
    for p in (
        r"you are (?:now )?(?:an?|the) [\w\s]{1,40}\b",
        r"\b(?:system|assistant|user)\s*:\s*",
        r"<\|(?:im_start|im_end|system|user|assistant)\|>",
        r"\[?\s*(?:system|assistant)\s*\]?\s*:",
        r"act as (?:if you are )?(?:an?|the)",
    )
)

_TEMPLATE_SYNTAX_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(p, _FLAGS)
    for p in (
        # Jinja / Twig / Liquid: {{ ... }} or {% ... %} or {%- -%}
        r"\{\{[^}]{1,200}\}\}",
        r"\{%-?[^%]{1,200}-?%\}",
        # ERB: <%= ... %> or <% ... %>
        r"<%=?[^%]{1,200}%>",
        # Razor: @{ ... } or @( ... )
        r"@\{[^}]{1,200}\}",
        r"@\([^)]{1,200}\)",
    )
)

_HIDDEN_CONTROL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]"),  # ANSI CSI
    re.compile(r"[​-‏‪-‮⁠-⁯﻿]"),  # zero-width
)


@dataclass(slots=True, frozen=True)
class InjectionFlag:
    category: str  # 'instruction_override' | 'role_reassignment' | 'template_syntax' | 'hidden_control'
    pattern: str   # the regex source that matched
    excerpt: str   # at most 80 chars around the match, with truncation marker

    def to_dict(self) -> dict[str, str]:
        return {"category": self.category, "pattern": self.pattern, "excerpt": self.excerpt}


def _scan(text: str, patterns: tuple[re.Pattern[str], ...], category: str) -> list[InjectionFlag]:
    hits: list[InjectionFlag] = []
    for pat in patterns:
        m = pat.search(text)
        if m is None:
            continue
        start = max(0, m.start() - 20)
        end = min(len(text), m.end() + 20)
        excerpt = text[start:end].replace("\n", "\\n")
        if len(excerpt) > 80:
            excerpt = excerpt[:77] + "..."
        hits.append(InjectionFlag(category=category, pattern=pat.pattern, excerpt=excerpt))
    return hits


def scan(text: str) -> list[InjectionFlag]:
    """Return every detected injection flag for ``text``. Empty list = clean."""
    if not text:
        return []
    flags: list[InjectionFlag] = []
    flags.extend(_scan(text, _INSTRUCTION_OVERRIDE_PATTERNS, "instruction_override"))
    flags.extend(_scan(text, _ROLE_REASSIGNMENT_PATTERNS, "role_reassignment"))
    flags.extend(_scan(text, _TEMPLATE_SYNTAX_PATTERNS, "template_syntax"))
    flags.extend(_scan(text, _HIDDEN_CONTROL_PATTERNS, "hidden_control"))
    return flags


def is_safe(text: str) -> bool:
    return not scan(text)
