"""Risk classification — deterministic action → risk-level mapping.

Implements spec §5 verbatim. The classification is intentionally
table-driven and contains no runtime judgment: a generated change that
adds a new tool action MUST add a row here, not rely on AI inference
at request time.

Default for unknown actions is R2 with a warning flag, so an operator
can notice that something slipped past the table.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

from dataclasses import dataclass

from src.models.execution import ISOLATION_PROFILES  # noqa: F401  (re-export use)

# ---------------------------------------------------------------------------
# Authoritative mapping (spec §5). Keys are case-insensitive (tool, action).
# ---------------------------------------------------------------------------

RISK_MAP: dict[tuple[str, str], str] = {
    # nmap
    ("nmap", "ping_sweep"): "R2",
    ("nmap", "port_scan"): "R2",
    ("nmap", "service_scan"): "R2",
    # nuclei
    ("nuclei", "template_scan"): "R3",
    # generic / passive
    ("generic", "whois"): "R1",
    ("generic", "passive_dns"): "R1",
    ("generic", "subdomain_enum_passive"): "R1",
    # generic / active
    ("generic", "subdomain_enum_active"): "R2",
    ("generic", "screenshot"): "R2",
    # generic / exploit + post
    ("generic", "exploit_validate"): "R4",
    ("generic", "credential_spray"): "R5",
    ("generic", "privilege_escalation"): "R5",
    ("generic", "lateral_movement"): "R5",
    ("generic", "destructive_test"): "R5",
}

# Default isolation profile by risk band, spec §5.
DEFAULT_ISOLATION: dict[str, str] = {
    "R0": "A",
    "R1": "A",
    "R2": "B",
    "R3": "B",
    "R4": "C",
    "R5": "D",
}


@dataclass(slots=True, frozen=True)
class Classification:
    risk_level: str
    isolation_profile: str
    requires_approval: bool
    warning_flag: bool  # True when the action was not in the table
    reason: str


def classify_action(tool: str, action: str) -> Classification:
    """Look up ``(tool, action)`` and return a Classification.

    Unknown actions default to R2 with ``warning_flag=True`` per spec.
    """
    key = (tool.lower().strip(), action.lower().strip())
    if key in RISK_MAP:
        risk = RISK_MAP[key]
        return Classification(
            risk_level=risk,
            isolation_profile=DEFAULT_ISOLATION[risk],
            requires_approval=risk in ("R4", "R5"),
            warning_flag=False,
            reason=f"matched authoritative map for ({tool}, {action})",
        )
    return Classification(
        risk_level="R2",
        isolation_profile=DEFAULT_ISOLATION["R2"],
        requires_approval=False,
        warning_flag=True,
        reason=(
            f"unknown action ({tool}, {action}); defaulting to R2 with warning. "
            "Add a row to RISK_MAP in src/services/risk.py to remove this warning."
        ),
    )


def get_risk_policy() -> dict[str, list[dict[str, str | bool]]]:
    """Return the full risk policy in a JSON-serialisable shape for GET /risk/policy."""
    entries: list[dict[str, str | bool]] = []
    for (tool, action), risk in sorted(RISK_MAP.items()):
        entries.append(
            {
                "tool": tool,
                "action": action,
                "risk_level": risk,
                "default_isolation_profile": DEFAULT_ISOLATION[risk],
                "requires_approval": risk in ("R4", "R5"),
            }
        )
    return {
        "default_for_unknown": "R2",
        "isolation_profiles": [
            {"risk_level": r, "isolation_profile": p}
            for r, p in DEFAULT_ISOLATION.items()
        ],
        "actions": entries,
    }
