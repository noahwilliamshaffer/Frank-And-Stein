/**
 * Auth store — Zustand singleton holding the current user identity.
 *
 * Spec §10: "Zustand auth store holds user_id/role/email/is_authenticated".
 * The JWT itself lives in an httpOnly cookie set by the /api/auth route
 * (Next.js server route). The browser never reads or writes the token
 * directly; the cookie is included automatically on Axios calls.
 *
 * (c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
 */

"use client";

import { create } from "zustand";

export type UserRole = "admin" | "team_lead" | "pentester" | "viewer";

export interface AuthUser {
  id: string;
  email: string;
  role: UserRole;
  is_active: boolean;
}

interface AuthState {
  user: AuthUser | null;
  isAuthenticated: boolean;
  setUser: (user: AuthUser | null) => void;
  clear: () => void;
}

export const useAuthStore = create<AuthState>((set) => ({
  user: null,
  isAuthenticated: false,
  setUser: (user) => set({ user, isAuthenticated: user !== null }),
  clear: () => set({ user: null, isAuthenticated: false }),
}));

/** Role-ordering helper mirroring the server-side hierarchy. */
const ROLE_RANK: Record<UserRole, number> = {
  viewer: 0,
  pentester: 1,
  team_lead: 2,
  admin: 3,
};

export function roleAtLeast(actual: UserRole | undefined, minimum: UserRole): boolean {
  if (!actual) return false;
  return ROLE_RANK[actual] >= ROLE_RANK[minimum];
}
