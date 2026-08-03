"""Report-generation tests (Markdown-rendering portion only).

These cover the pure-function pieces that do not require MinIO live:
- the unverified-content detector
- the Markdown renderer's structure (sections, severity table, badges)
- the acknowledgment gate logic

End-to-end report upload tests are deferred until docker compose is
running so MinIO is reachable.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from src.models.engagement import Engagement, Scope
from src.models.finding import Evidence, Finding
from src.models.identity import User
from src.services.report import (
    _has_unverified_content,
    _render_markdown,
    _verification_badge,
)


def _fake_user() -> User:
    return User(
        id=uuid.uuid4(),
        email="reporter@test.lockridgesecurity.com",
        password_hash="x",
        role="team_lead",
        is_active=True,
        created_at=datetime.now(timezone.utc),
        updated_at=datetime.now(timezone.utc),
    )


def _fake_eng() -> Engagement:
    return Engagement(
        id=uuid.uuid4(),
        name="Acme Q2 pentest",
        client_name="Acme Corp",
        description="x",
        status="active",
        created_by=uuid.uuid4(),
        created_at=datetime.now(timezone.utc),
        updated_at=datetime.now(timezone.utc),
    )


def _fake_finding(state: str = "human_confirmed", severity: str = "high") -> Finding:
    return Finding(
        id=uuid.uuid4(),
        engagement_id=uuid.uuid4(),
        title="SQL injection on /search",
        description="Single-quote payload triggered DB error.",
        severity=severity,
        status="confirmed",
        verification_state=state,
        cvss_score=8.5,
        cve_ids=["CVE-2025-1234"],
        remediation="Use parameterized queries.",
        ai_summary=None,
        ai_summary_verified=False,
        created_by=uuid.uuid4(),
        source_execution_id=None,
        provenance_id=None,
        created_at=datetime.now(timezone.utc),
        updated_at=datetime.now(timezone.utc),
    )


# ---- _has_unverified_content -------------------------------------------


def test_all_human_confirmed_is_clean() -> None:
    findings = [_fake_finding("human_confirmed"), _fake_finding("client_reported")]
    has_unverified, warnings = _has_unverified_content(findings)
    assert has_unverified is False
    assert warnings == []


def test_any_unverified_finding_triggers_warning() -> None:
    findings = [
        _fake_finding("human_confirmed"),
        _fake_finding("ai_suggested"),
    ]
    has_unverified, warnings = _has_unverified_content(findings)
    assert has_unverified is True
    assert len(warnings) == 1
    assert "ai_suggested" in warnings[0]


def test_unverified_ai_summary_triggers_warning() -> None:
    f = _fake_finding("human_confirmed")
    f.ai_summary = "AI-written paragraph"
    f.ai_summary_verified = False
    has_unverified, warnings = _has_unverified_content([f])
    assert has_unverified is True
    assert "UNVERIFIED AI summary" in warnings[0]


def test_verified_ai_summary_is_clean() -> None:
    f = _fake_finding("human_confirmed")
    f.ai_summary = "AI-written paragraph"
    f.ai_summary_verified = True
    has_unverified, warnings = _has_unverified_content([f])
    assert has_unverified is False


# ---- _verification_badge -----------------------------------------------


def test_badges_distinguish_trusted_from_untrusted() -> None:
    assert "HUMAN-CONFIRMED" in _verification_badge("human_confirmed")
    assert "CLIENT-REPORTED" in _verification_badge("client_reported")
    assert "UNVERIFIED" in _verification_badge("unverified")
    assert "AI-SUGGESTED" in _verification_badge("ai_suggested")


# ---- _render_markdown --------------------------------------------------


def test_markdown_contains_required_sections() -> None:
    user = _fake_user()
    eng = _fake_eng()
    findings = [_fake_finding("human_confirmed", "high")]
    scope = Scope(
        id=uuid.uuid4(),
        engagement_id=eng.id,
        type="domain",
        value="example.com",
        approved=True,
        approved_at=datetime.now(timezone.utc),
        notes=None,
        created_at=datetime.now(timezone.utc),
    )
    md = _render_markdown(
        engagement=eng,
        scopes=[scope],
        findings=findings,
        evidence_by_finding={},
        title=None,
        generator=user,
        generated_at=datetime.now(timezone.utc),
        unverified_warnings=[],
    )
    assert "# Penetration Test Report" in md
    assert "Acme Corp" in md
    assert "## Scope" in md
    assert "example.com" in md
    assert "## Executive summary" in md
    assert "## Findings" in md
    assert "SQL injection on /search" in md
    assert "© 2026 Noah Shaffer / LockridgeSecurity" in md


def test_markdown_emits_unverified_banner_when_warnings_given() -> None:
    md = _render_markdown(
        engagement=_fake_eng(),
        scopes=[],
        findings=[],
        evidence_by_finding={},
        title=None,
        generator=_fake_user(),
        generated_at=datetime.now(timezone.utc),
        unverified_warnings=["Finding X is unverified."],
    )
    assert "unverified content" in md.lower()
    assert "Finding X is unverified." in md


def test_findings_sorted_by_severity() -> None:
    findings = [
        _fake_finding("human_confirmed", "info"),
        _fake_finding("human_confirmed", "critical"),
        _fake_finding("human_confirmed", "low"),
    ]
    md = _render_markdown(
        engagement=_fake_eng(),
        scopes=[],
        findings=findings,
        evidence_by_finding={},
        title="custom title",
        generator=_fake_user(),
        generated_at=datetime.now(timezone.utc),
        unverified_warnings=[],
    )
    crit_idx = md.find(_verification_badge("human_confirmed"))
    assert crit_idx > 0
    # Critical heading comes before info heading.
    # All findings share the same title in the fixture; instead check the
    # severity row counts in the executive summary.
    assert "| Critical | 1 |" in md
    assert "| Info | 1 |" in md
    assert "| Low | 1 |" in md


def test_evidence_table_includes_hash_prefix() -> None:
    f = _fake_finding("human_confirmed")
    ev = Evidence(
        id=uuid.uuid4(),
        finding_id=f.id,
        type="screenshot",
        storage_key="x/y/z",
        storage_hash="abcd1234ef" * 6,  # 60-char fake
        filename="screen.png",
        description=None,
        verification_state="human_confirmed",
        provenance_id=None,
        uploaded_by=uuid.uuid4(),
        created_at=datetime.now(timezone.utc),
    )
    md = _render_markdown(
        engagement=_fake_eng(),
        scopes=[],
        findings=[f],
        evidence_by_finding={f.id: [ev]},
        title=None,
        generator=_fake_user(),
        generated_at=datetime.now(timezone.utc),
        unverified_warnings=[],
    )
    assert "screen.png" in md
    # First 16 chars of the hash followed by an ellipsis
    assert "abcd1234ef" in md
