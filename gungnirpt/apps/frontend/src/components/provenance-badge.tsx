/**
 * Provenance badge — the colored chip that appears on every finding
 * and evidence item per spec §9.
 *
 * Trust palette (matches the Markdown report renderer):
 *   green  -> human_confirmed
 *   cyan   -> client_reported (set by team_lead+ only)
 *   yellow -> tool_observed
 *   orange -> ai_suggested (UNVERIFIED)
 *   red    -> unverified
 *
 * (c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
 */

import { cn } from "@/lib/cn";

export type VerificationState =
  | "unverified"
  | "tool_observed"
  | "ai_suggested"
  | "human_confirmed"
  | "client_reported";

interface Props {
  state: VerificationState;
  className?: string;
}

const META: Record<
  VerificationState,
  { label: string; color: string; ring: string }
> = {
  unverified: {
    label: "Unverified",
    color: "bg-verification-unverified/10 text-verification-unverified",
    ring: "ring-verification-unverified/30",
  },
  tool_observed: {
    label: "Tool-observed",
    color: "bg-verification-tool/10 text-verification-tool",
    ring: "ring-verification-tool/30",
  },
  ai_suggested: {
    label: "AI-suggested (unverified)",
    color: "bg-verification-ai/10 text-verification-ai",
    ring: "ring-verification-ai/30",
  },
  human_confirmed: {
    label: "Human-confirmed",
    color: "bg-verification-human/10 text-verification-human",
    ring: "ring-verification-human/30",
  },
  client_reported: {
    label: "Client-reported",
    color: "bg-verification-client/10 text-verification-client",
    ring: "ring-verification-client/30",
  },
};

export function ProvenanceBadge({ state, className }: Props) {
  const m = META[state];
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-xs font-medium ring-1",
        m.color,
        m.ring,
        className,
      )}
      aria-label={`Verification state: ${m.label}`}
    >
      {m.label}
    </span>
  );
}
