/**
 * className composer — clsx + tailwind-merge.
 * Used by every component that conditionally applies Tailwind classes.
 *
 * (c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
 */

import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]): string {
  return twMerge(clsx(inputs));
}
