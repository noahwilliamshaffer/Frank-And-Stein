"""Idempotent seed script.

Creates (or no-ops if present):
- one admin user (email + password from CLI args or env vars)
- a team_lead user and a pentester user with random passwords
- a demo engagement with both extra users as members
- one approved demo scope entry
- the default capability_rules table contents per spec §6
- the default global_policy entries

Usage:

    docker compose exec api python -m scripts.seed \\
        --admin-email you@lockridgesecurity.com \\
        --admin-password 'change-me-after-first-login'

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import argparse
import asyncio
import os
import secrets
import sys

from sqlalchemy import select

from src.db.session import async_session_maker
from src.models.engagement import (
    ENG_ROLE_LEAD,
    ENG_ROLE_MEMBER,
    Engagement,
    EngagementMember,
    Scope,
)
from src.models.identity import (
    ROLE_ADMIN,
    ROLE_PENTESTER,
    ROLE_TEAM_LEAD,
    User,
)
from src.models.policy import CapabilityRule, GlobalPolicy
from src.services.auth import hash_password


# Spec §6 capability table. (capability, risk_min, requires_approval,
# globally_denied, description)
_DEFAULT_CAPABILITIES: list[tuple[str, str | None, bool, bool, str]] = [
    ("net:outbound:internet", "R2", False, False, "Outbound to approved targets via iptables"),
    ("net:outbound:internal", "R4", False, False, "Outbound to internal networks; needs engagement override"),
    ("net:outbound:none", "R0", False, False, "No network egress"),
    ("fs:read:output", "R0", False, False, "Write to output volume only"),
    ("fs:read:host", None, False, True, "FORBIDDEN globally — read host filesystem"),
    ("shell:exec", "R5", True, False, "Shell execution; dual approval required"),
    ("browser:headless", "R2", False, False, "Headless browsing scoped to approved domains"),
    ("cred:ephemeral", "R4", False, False, "Vault-issued short-lived credentials, auto-revoked"),
    ("cred:persist", None, False, True, "FORBIDDEN globally — persistent credentials"),
    ("agent:spawn", "R4", False, False, "Spawn sub-agent; count-limited per approval"),
    ("agent:loop", "R4", False, False, "Agent loop; step-limited per approval"),
    ("code:execute", "R4", True, False, "Sandboxed code execution; dual approval"),
    ("code:execute:unsafe", None, False, True, "FORBIDDEN globally — unsafe code execution"),
]

_DEFAULT_GLOBAL_POLICY: list[tuple[str, dict, str]] = [
    ("rate_limit.default_per_minute", {"value": 60}, "Default request budget per minute per user/IP"),
    ("rate_limit.auth_per_minute", {"value": 10}, "Auth-endpoint budget per minute"),
    ("ai.reasoning_depth_cap", {"value": 2}, "Max ai_generated transforms in a context bundle"),
    ("evidence.max_bytes", {"value": 52_428_800}, "Maximum evidence file size (50 MB)"),
    ("audit.genesis_prefix", {"value": "GUNGNIRPT_GENESIS"}, "Audit-chain genesis seed (do not change)"),
]


async def _upsert_user(session, *, email: str, password: str, role: str) -> User:
    existing = await session.scalar(select(User).where(User.email == email))
    if existing is not None:
        return existing
    u = User(
        email=email,
        password_hash=hash_password(password),
        role=role,
        is_active=True,
    )
    session.add(u)
    await session.flush()
    return u


async def _upsert_capability(session, cap: str, risk_min: str | None, requires_approval: bool, denied: bool, desc: str) -> None:
    existing = await session.scalar(select(CapabilityRule).where(CapabilityRule.capability == cap))
    if existing is not None:
        return
    session.add(
        CapabilityRule(
            capability=cap,
            risk_level_minimum=risk_min,
            requires_approval=requires_approval,
            is_globally_denied=denied,
            description=desc,
        )
    )


async def _upsert_global_policy(session, key: str, value: dict, description: str) -> None:
    existing = await session.scalar(select(GlobalPolicy).where(GlobalPolicy.key == key))
    if existing is not None:
        return
    session.add(GlobalPolicy(key=key, value=value, description=description))


async def _ensure_demo_engagement(
    session, *, admin: User, lead: User, pentester: User
) -> Engagement:
    existing = await session.scalar(
        select(Engagement).where(Engagement.name == "Demo Engagement")
    )
    if existing is not None:
        return existing
    eng = Engagement(
        name="Demo Engagement",
        client_name="Demo Client Inc.",
        description="Seeded demo engagement for local development.",
        status="active",
        created_by=admin.id,
    )
    session.add(eng)
    await session.flush()
    session.add_all(
        [
            EngagementMember(engagement_id=eng.id, user_id=admin.id, role=ENG_ROLE_LEAD),
            EngagementMember(engagement_id=eng.id, user_id=lead.id, role=ENG_ROLE_LEAD),
            EngagementMember(engagement_id=eng.id, user_id=pentester.id, role=ENG_ROLE_MEMBER),
            Scope(
                engagement_id=eng.id,
                type="domain",
                value="example.com",
                approved=True,
                approved_by=admin.id,
                notes="Seeded approved scope.",
            ),
        ]
    )
    await session.flush()
    return eng


async def run(*, admin_email: str, admin_password: str) -> int:
    async with async_session_maker() as session:
        admin = await _upsert_user(
            session, email=admin_email, password=admin_password, role=ROLE_ADMIN
        )
        lead = await _upsert_user(
            session,
            email="demo-lead@lockridgesecurity.com",
            password=secrets.token_urlsafe(32),
            role=ROLE_TEAM_LEAD,
        )
        pen = await _upsert_user(
            session,
            email="demo-pen@lockridgesecurity.com",
            password=secrets.token_urlsafe(32),
            role=ROLE_PENTESTER,
        )

        for cap, risk_min, requires_approval, denied, desc in _DEFAULT_CAPABILITIES:
            await _upsert_capability(session, cap, risk_min, requires_approval, denied, desc)

        for key, value, desc in _DEFAULT_GLOBAL_POLICY:
            await _upsert_global_policy(session, key, value, desc)

        await _ensure_demo_engagement(session, admin=admin, lead=lead, pentester=pen)

        await session.commit()

    print(f"seed: admin user ready -> {admin_email}", flush=True)
    print("seed: demo lead -> demo-lead@lockridgesecurity.com (password unrecoverable; ask admin to reset)")
    print("seed: demo pen  -> demo-pen@lockridgesecurity.com  (password unrecoverable; ask admin to reset)")
    print("seed: demo engagement, capabilities, and global policy in place")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Seed GungnirPT for local dev.")
    parser.add_argument(
        "--admin-email",
        default=os.environ.get("SEED_ADMIN_EMAIL"),
        help="Admin email (or SEED_ADMIN_EMAIL env var).",
    )
    parser.add_argument(
        "--admin-password",
        default=os.environ.get("SEED_ADMIN_PASSWORD"),
        help="Admin password (or SEED_ADMIN_PASSWORD env var).",
    )
    args = parser.parse_args()
    if not args.admin_email or not args.admin_password:
        parser.error("--admin-email and --admin-password are required (or set env vars).")
    return asyncio.run(
        run(admin_email=args.admin_email, admin_password=args.admin_password)
    )


if __name__ == "__main__":
    sys.exit(main())
