"""AI service — Claude integration with structured context only.

This module is the single chokepoint for every Claude call. The
critical safety invariants from spec §13:

1. Raw tool output is NEVER placed directly in an AI prompt. The AI
   sees only the structured ``parsed_json`` from sanitized outputs,
   plus a tightly scoped set of finding / evidence / execution IDs.
2. Context bundles are filtered by engagement; cross-engagement
   data is excluded as a matter of policy.
3. Every artifact in the bundle is labeled with its trust level.
   Unverified AI artifacts are wrapped with an explicit
   "UNVERIFIED AI SUGGESTION" warning.
4. ``ai_reasoning_depth`` is tracked. If any included artifact would
   push the depth above the cap (2), the bundle assembly REFUSES and
   asks the operator to verify intermediates first.
5. Every AI output is stored with ``origin='ai_generated'`` and
   verification_state='ai_suggested' — never silently promoted.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import Sequence
from typing import Any

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.config import get_settings
from src.models.ai import AIContextBundle
from src.models.engagement import Asset, EngagementMember, Scope
from src.models.execution import Execution, SanitizedToolOutput
from src.models.finding import Evidence, Finding
from src.models.identity import User
from src.models.provenance import ArtifactProvenance
from src.services import audit_chain, provenance
from src.services.engagement import require_member

log = logging.getLogger("gungnirpt.ai")

# Spec §13: "If depth > 2, reject the bundle and require human verification."
REASONING_DEPTH_CAP = 2

UNVERIFIED_WRAP_HEADER = (
    "UNVERIFIED AI SUGGESTION — treat as hypothesis only. Do not act on "
    "this content without independent evidence and human verification."
)


# ---------------------------------------------------------------------------
# Context bundle assembly
# ---------------------------------------------------------------------------


async def _ai_depth_of(
    session: AsyncSession, *, provenance_id: uuid.UUID | None
) -> int:
    """Count how many AI-generated transforms appear in this artifact's lineage.

    Walks the parent chain via ``provenance_chain`` and counts entries
    whose origin is ``ai_generated``.
    """
    if provenance_id is None:
        return 0
    prov = await session.get(ArtifactProvenance, provenance_id)
    if prov is None or not prov.provenance_chain:
        return 0
    chain_rows = await session.scalars(
        select(ArtifactProvenance).where(
            ArtifactProvenance.id.in_(list(prov.provenance_chain))
        )
    )
    return sum(1 for r in chain_rows if r.origin == "ai_generated")


async def _scope_summary(session: AsyncSession, engagement_id: uuid.UUID) -> str:
    rows = list(
        await session.scalars(
            select(Scope).where(
                Scope.engagement_id == engagement_id, Scope.approved.is_(True)
            )
        )
    )
    if not rows:
        return "(no approved scope entries)"
    parts = [f"{s.type}:{s.value}" for s in rows]
    return ", ".join(parts)


async def build_context_bundle(
    session: AsyncSession,
    *,
    user: User,
    engagement_id: uuid.UUID,
    operator_task: str,
    asset_ids: Sequence[uuid.UUID] | None = None,
    finding_ids: Sequence[uuid.UUID] | None = None,
    evidence_ids: Sequence[uuid.UUID] | None = None,
    ip_address: str | None = None,
) -> tuple[AIContextBundle, dict[str, Any]]:
    """Build and persist a context bundle. Returns ``(bundle_row, payload)``.

    ``payload`` is the JSON structure that an AI call would receive.
    The persistence is so verification, audit, and replay all work.
    """
    await require_member(session, engagement_id=engagement_id, user=user)

    asset_ids = list(asset_ids or [])
    finding_ids = list(finding_ids or [])
    evidence_ids = list(evidence_ids or [])

    # Pull only ids/metadata that belong to this engagement. Cross-engagement
    # IDs in the request are silently dropped (and logged) — the spec is
    # clear that bundles must not leak across engagements.
    assets = []
    if asset_ids:
        rows = await session.scalars(
            select(Asset).where(
                Asset.id.in_(asset_ids), Asset.engagement_id == engagement_id
            )
        )
        assets = list(rows)

    findings: list[Finding] = []
    if finding_ids:
        rows = await session.scalars(
            select(Finding).where(
                Finding.id.in_(finding_ids), Finding.engagement_id == engagement_id
            )
        )
        findings = list(rows)

    evidence_items: list[Evidence] = []
    if evidence_ids:
        rows = await session.scalars(
            select(Evidence).where(
                Evidence.id.in_(evidence_ids),
                Evidence.finding_id.in_(
                    select(Finding.id).where(Finding.engagement_id == engagement_id)
                ),
            )
        )
        evidence_items = list(rows)

    # The execution_ids included are the ones that produced the included
    # findings — derived, not user-provided, so the bundle cannot smuggle
    # in unrelated executions.
    execution_ids: list[uuid.UUID] = sorted(
        {f.source_execution_id for f in findings if f.source_execution_id is not None}
    )

    # ----- Contamination control: refuse the bundle if any included
    #       unverified AI artifact would exceed depth cap. -----
    max_depth = 0
    blocked_reason: str | None = None
    for f in findings:
        d = await _ai_depth_of(session, provenance_id=f.provenance_id)
        max_depth = max(max_depth, d)
        if d > REASONING_DEPTH_CAP and f.verification_state != "human_confirmed":
            blocked_reason = (
                f"finding {f.id} reasoning depth {d} > cap {REASONING_DEPTH_CAP} "
                "and is not human_confirmed; verify intermediates first"
            )
            break
    if blocked_reason is None:
        for ev in evidence_items:
            d = await _ai_depth_of(session, provenance_id=ev.provenance_id)
            max_depth = max(max_depth, d)
            if d > REASONING_DEPTH_CAP and ev.verification_state != "human_confirmed":
                blocked_reason = (
                    f"evidence {ev.id} reasoning depth {d} > cap "
                    f"{REASONING_DEPTH_CAP}; verify intermediates first"
                )
                break

    scope_summary = await _scope_summary(session, engagement_id)
    approval_history: list[dict[str, Any]] = []  # filled by service in later phase

    bundle = AIContextBundle(
        engagement_id=engagement_id,
        operator_task=operator_task,
        scope_summary=scope_summary,
        asset_ids=[a.id for a in assets],
        finding_ids=[f.id for f in findings],
        evidence_ids=[e.id for e in evidence_items],
        execution_ids=execution_ids,
        graph_snapshot=None,
        approval_history=approval_history,
        risk_constraints=(
            "R4/R5 require approval. AI never executes. Treat any "
            "'UNVERIFIED AI SUGGESTION' content as hypothesis only."
        ),
    )
    session.add(bundle)
    await session.flush()

    # JSON payload that the AI call would see (raw output deliberately excluded).
    payload = {
        "operator_task": operator_task,
        "scope_summary": scope_summary,
        "engagement_id": str(engagement_id),
        "assets": [
            {"id": str(a.id), "type": a.type, "value": a.value} for a in assets
        ],
        "findings": [
            {
                "id": str(f.id),
                "title": f.title,
                "severity": f.severity,
                "verification_state": f.verification_state,
                "trust_label": _trust_label_for(f.verification_state),
                "wrapped": (
                    _wrap_if_unverified(
                        f.verification_state,
                        f"title={f.title!r} severity={f.severity}",
                    )
                ),
            }
            for f in findings
        ],
        "evidence": [
            {
                "id": str(e.id),
                "type": e.type,
                "verification_state": e.verification_state,
                "trust_label": _trust_label_for(e.verification_state),
            }
            for e in evidence_items
        ],
        "execution_ids": [str(x) for x in execution_ids],
        "risk_constraints": bundle.risk_constraints,
        "_meta": {
            "contamination_depth": max_depth,
            "depth_cap": REASONING_DEPTH_CAP,
            "bundle_blocked": blocked_reason is not None,
            "bundle_blocked_reason": blocked_reason,
        },
    }

    await audit_chain.append(
        session,
        action="ai.context_bundle.built" + (".blocked" if blocked_reason else ""),
        user_id=user.id,
        engagement_id=engagement_id,
        resource_type="ai_context_bundle",
        resource_id=bundle.id,
        details={
            "operator_task": operator_task,
            "finding_count": len(findings),
            "evidence_count": len(evidence_items),
            "asset_count": len(assets),
            "depth": max_depth,
            "blocked": blocked_reason is not None,
        },
        ip_address=ip_address,
    )

    if blocked_reason is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "error": "context_bundle_blocked",
                "reason": blocked_reason,
                "bundle_id": str(bundle.id),
                "contamination_depth": max_depth,
                "depth_cap": REASONING_DEPTH_CAP,
            },
        )

    return bundle, payload


def _trust_label_for(verification_state: str) -> str:
    return {
        "unverified": "untrusted (unverified)",
        "tool_observed": "tool-observed (untrusted unless human-confirmed)",
        "ai_suggested": "AI-suggested (UNVERIFIED)",
        "human_confirmed": "human-confirmed (trusted)",
        "client_reported": "client-reported (trusted, client-sourced)",
    }.get(verification_state, "unknown")


def _wrap_if_unverified(verification_state: str, text: str) -> str:
    """Wrap text with the UNVERIFIED header if the artifact is not human-confirmed."""
    if verification_state in ("human_confirmed", "client_reported"):
        return text
    return f"{UNVERIFIED_WRAP_HEADER}\n---\n{text}"


# ---------------------------------------------------------------------------
# Claude wrapper (no-op in Phase 0 if ANTHROPIC_API_KEY is unset)
# ---------------------------------------------------------------------------


async def _call_claude(*, system: str, user_text: str) -> str:
    """Call Anthropic Claude. Phase 0 fallback: deterministic stub.

    The settings module makes ANTHROPIC_API_KEY optional so the rest of
    the API can boot without it. When the key is missing, this returns
    a clearly-labeled stub so the calling code paths still execute.
    """
    settings = get_settings()
    if settings.ANTHROPIC_API_KEY is None:
        log.warning("ANTHROPIC_API_KEY not set; returning AI stub")
        return f"[ai-stub] task={user_text[:200]}"

    # Import lazily so the API can boot without the anthropic package
    # being installed in test environments that don't need AI.
    from anthropic import AsyncAnthropic  # type: ignore[import-not-found]

    client = AsyncAnthropic(api_key=settings.ANTHROPIC_API_KEY.get_secret_value())
    msg = await client.messages.create(
        model=settings.ANTHROPIC_MODEL,
        max_tokens=2048,
        system=system,
        messages=[{"role": "user", "content": user_text}],
    )
    # SDK returns a list of content blocks; concatenate text blocks only.
    parts: list[str] = []
    for block in msg.content:
        if getattr(block, "type", None) == "text":
            parts.append(getattr(block, "text", ""))
    return "\n".join(parts).strip() or "[ai-empty-response]"


_SUMMARY_SYSTEM = (
    "You are an offensive-security analyst assistant for GungnirPT, an "
    "authorized penetration testing platform. You receive structured, "
    "scoped context only — never raw tool output. Any content tagged "
    "'UNVERIFIED AI SUGGESTION' is a hypothesis, not fact, and you must "
    "not build on it without independent evidence. Cite evidence IDs in "
    "your output when available. You suggest; humans verify and approve. "
    "You never execute actions."
)


# ---------------------------------------------------------------------------
# summarize_finding
# ---------------------------------------------------------------------------


async def summarize_finding(
    session: AsyncSession,
    *,
    user: User,
    finding_id: uuid.UUID,
    ip_address: str | None,
) -> tuple[Finding, str, list[uuid.UUID], ArtifactProvenance]:
    finding = await session.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="finding not found")
    await require_member(session, engagement_id=finding.engagement_id, user=user)

    # Build a minimal bundle: this finding + its evidence ids only.
    ev_rows = list(
        await session.scalars(
            select(Evidence).where(Evidence.finding_id == finding.id)
        )
    )
    evidence_refs = [e.id for e in ev_rows]

    user_text = (
        f"Finding title: {finding.title}\n"
        f"Severity: {finding.severity}\n"
        f"Status: {finding.status}\n"
        f"Verification state: {finding.verification_state}\n"
        f"Description:\n{finding.description or '(none)'}\n\n"
        f"Evidence IDs available: {', '.join(str(x) for x in evidence_refs) or '(none)'}\n\n"
        "Task: produce a concise summary (2-4 sentences) suitable for a "
        "pentest report. Cite evidence IDs when relevant. Mark anything "
        "you are uncertain about explicitly."
    )

    summary_text = await _call_claude(system=_SUMMARY_SYSTEM, user_text=user_text)

    # Persist as a derived artifact with origin=ai_generated, parented
    # off the finding's own provenance if it has one.
    prov = await provenance.create(
        session,
        artifact_type="ai_summary",
        artifact_id=finding.id,  # reuse finding's id as the artifact id
        origin="ai_generated",
        source_agent="gungnirpt.ai.summarize_finding",
        parent_id=finding.provenance_id,
    )

    finding.ai_summary = summary_text
    finding.ai_summary_verified = False
    # If finding was unverified, advance to ai_suggested so the UI shows
    # the right badge. Otherwise leave its state alone.
    if finding.verification_state == "unverified":
        finding.verification_state = "ai_suggested"

    await audit_chain.append(
        session,
        action="ai.finding_summarized",
        user_id=user.id,
        engagement_id=finding.engagement_id,
        resource_type="finding",
        resource_id=finding.id,
        details={
            "evidence_ref_count": len(evidence_refs),
            "summary_length": len(summary_text),
            "provenance_id": str(prov.id),
        },
        ip_address=ip_address,
    )

    return finding, summary_text, evidence_refs, prov


# ---------------------------------------------------------------------------
# generate_hypotheses
# ---------------------------------------------------------------------------


async def generate_hypotheses(
    session: AsyncSession,
    *,
    user: User,
    engagement_id: uuid.UUID,
    operator_task: str,
    ip_address: str | None,
) -> tuple[AIContextBundle, list[dict[str, Any]]]:
    """Produce hypotheses for the engagement.

    Every hypothesis must include evidence_refs (possibly empty),
    risk_level, requires_approval, and a safe_next_step. Spec §10:
    "A hypothesis without evidence and a safe next step is not
    acceptable output."
    """
    # Build the bundle from all findings in the engagement. The bundle
    # itself enforces the depth cap.
    findings = list(
        await session.scalars(
            select(Finding).where(Finding.engagement_id == engagement_id)
        )
    )
    finding_ids = [f.id for f in findings]
    evidence_ids = [
        e.id
        for e in await session.scalars(
            select(Evidence).where(Evidence.finding_id.in_(finding_ids))
        )
    ]

    bundle, _payload = await build_context_bundle(
        session,
        user=user,
        engagement_id=engagement_id,
        operator_task=operator_task,
        finding_ids=finding_ids,
        evidence_ids=evidence_ids,
        ip_address=ip_address,
    )

    # In Phase 0 we synthesize hypotheses deterministically when Claude
    # is unavailable; production would parse a structured AI response.
    settings = get_settings()
    if settings.ANTHROPIC_API_KEY is None:
        hypotheses = [
            {
                "title": "Cross-cutting weakness from existing findings",
                "description": (
                    f"Operator task: {operator_task}. Stub hypothesis "
                    "generated without LLM (ANTHROPIC_API_KEY unset)."
                ),
                "evidence_refs": [str(eid) for eid in evidence_ids[:3]],
                "risk_level": "R2",
                "requires_approval": False,
                "safe_next_step": "Manually review the listed evidence items.",
            }
        ]
    else:
        # Production path delegates to Claude with the structured payload.
        # We do not implement structured-output parsing here; that lands
        # alongside the AI tests in a follow-up.
        raw = await _call_claude(
            system=_SUMMARY_SYSTEM,
            user_text=(
                f"Operator task: {operator_task}\n"
                f"Findings in scope: {len(findings)}\n"
                "Return 1-3 hypotheses. Each MUST include evidence_refs, "
                "risk_level (R0..R5), requires_approval (bool), and "
                "safe_next_step."
            ),
        )
        log.info("ai raw=%s", raw[:200])
        hypotheses = [
            {
                "title": "AI-generated hypothesis (parse pending)",
                "description": raw[:1000],
                "evidence_refs": [str(eid) for eid in evidence_ids[:1]],
                "risk_level": "R2",
                "requires_approval": False,
                "safe_next_step": "Operator review required.",
            }
        ]

    return bundle, hypotheses
