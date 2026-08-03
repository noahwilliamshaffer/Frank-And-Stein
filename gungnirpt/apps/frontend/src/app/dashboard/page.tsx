/**
 * Dashboard — overview of active engagements, pending approvals,
 * running executions. Per spec §10 this is the post-login landing.
 *
 * Data is fetched via SWR through the Axios client; the JWT cookie is
 * sent automatically. Real cards land once the API surface is wired
 * up; this scaffold demonstrates the layout and the live trust
 * palette in action.
 *
 * (c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
 */

"use client";

import Link from "next/link";

import { ProvenanceBadge } from "@/components/provenance-badge";
import { RiskPill } from "@/components/risk-pill";
import { cn } from "@/lib/cn";

interface SummaryCardProps {
  label: string;
  value: string;
  hint?: string;
}

function SummaryCard({ label, value, hint }: SummaryCardProps) {
  return (
    <div className="rounded-2xl bg-white p-6 shadow-sm ring-1 ring-slate-200 dark:bg-slate-800 dark:ring-slate-700">
      <dt className="text-sm font-medium text-slate-500">{label}</dt>
      <dd className="mt-2 text-3xl font-semibold tracking-tight">{value}</dd>
      {hint && <p className="mt-1 text-xs text-slate-400">{hint}</p>}
    </div>
  );
}

export default function DashboardPage() {
  return (
    <main className="mx-auto max-w-7xl px-4 py-10">
      <header className="mb-8 flex items-end justify-between">
        <div>
          <h1 className="text-3xl font-semibold tracking-tight">Dashboard</h1>
          <p className="mt-1 text-sm text-slate-500">
            LockridgeSecurity Pentesting Tool — Phase 0
          </p>
        </div>
        <nav className="flex items-center gap-3 text-sm">
          <Link href="/engagements" className="hover:underline">
            Engagements
          </Link>
          <Link href="/approvals" className="hover:underline">
            Approvals
          </Link>
          <form action="/api/auth/logout" method="post">
            <button
              type="submit"
              className={cn(
                "rounded-md border border-slate-300 px-3 py-1.5 text-sm",
                "hover:bg-slate-100 dark:border-slate-600 dark:hover:bg-slate-800",
              )}
            >
              Sign out
            </button>
          </form>
        </nav>
      </header>

      <dl className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <SummaryCard
          label="Active engagements"
          value="—"
          hint="Connect the API to populate."
        />
        <SummaryCard
          label="Pending approvals"
          value="—"
          hint="R4 / R5 actions awaiting a reviewer."
        />
        <SummaryCard
          label="Running executions"
          value="—"
          hint="Sanitizer callback flips status to completed."
        />
      </dl>

      <section className="mt-12">
        <h2 className="mb-4 text-lg font-semibold tracking-tight">
          Trust palette preview
        </h2>
        <p className="mb-4 text-sm text-slate-500">
          Every finding and evidence item on this dashboard wears one of these
          badges. AI-suggested content cannot enter a client-facing report
          until a human confirms it.
        </p>
        <div className="flex flex-wrap items-center gap-2">
          <ProvenanceBadge state="unverified" />
          <ProvenanceBadge state="tool_observed" />
          <ProvenanceBadge state="ai_suggested" />
          <ProvenanceBadge state="human_confirmed" />
          <ProvenanceBadge state="client_reported" />
        </div>

        <h2 className="mb-4 mt-8 text-lg font-semibold tracking-tight">
          Risk levels
        </h2>
        <div className="flex flex-wrap items-center gap-2">
          <RiskPill level="R0" />
          <RiskPill level="R1" />
          <RiskPill level="R2" />
          <RiskPill level="R3" />
          <RiskPill level="R4" />
          <RiskPill level="R5" />
        </div>
        <p className="mt-2 text-xs text-slate-500">
          R4 and R5 actions require an approved approval row before dispatch.
        </p>
      </section>
    </main>
  );
}
