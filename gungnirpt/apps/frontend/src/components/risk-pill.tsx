/**
 * Risk-level pill — color-coded R0..R5 chip.
 *
 * (c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
 */

import { cn } from "@/lib/cn";

export type RiskLevel = "R0" | "R1" | "R2" | "R3" | "R4" | "R5";

const COLOR: Record<RiskLevel, string> = {
  R0: "bg-risk-R0/10 text-risk-R0 ring-risk-R0/30",
  R1: "bg-risk-R1/10 text-risk-R1 ring-risk-R1/30",
  R2: "bg-risk-R2/10 text-risk-R2 ring-risk-R2/30",
  R3: "bg-risk-R3/10 text-risk-R3 ring-risk-R3/30",
  R4: "bg-risk-R4/10 text-risk-R4 ring-risk-R4/30",
  R5: "bg-risk-R5/10 text-risk-R5 ring-risk-R5/30",
};

export function RiskPill({
  level,
  className,
}: {
  level: RiskLevel;
  className?: string;
}) {
  return (
    <span
      className={cn(
        "inline-flex items-center rounded-md px-2 py-0.5 font-mono text-xs ring-1",
        COLOR[level],
        className,
      )}
    >
      {level}
    </span>
  );
}
