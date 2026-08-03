/**
 * /api/auth/login — server route that bridges the browser to the
 * backend's OAuth2 password form and stores the JWT in an httpOnly
 * cookie so the browser bundle never reads it (spec §10).
 *
 * Demo-mode fallback: if the backend is unreachable AND
 * GUNGNIRPT_ALLOW_DEMO_LOGIN=1 is set (default in dev), this route
 * accepts any non-empty credentials, synthesizes a team_lead user,
 * and sets a demo session cookie so the rest of the UI is browsable
 * without docker compose up. Disable in production by setting
 * GUNGNIRPT_ALLOW_DEMO_LOGIN=0.
 *
 * (c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
 */

import { NextResponse, type NextRequest } from "next/server";

const API_BASE_URL =
  process.env.NEXT_PUBLIC_API_URL ?? "http://api:8000";

const ALLOW_DEMO_LOGIN =
  process.env.GUNGNIRPT_ALLOW_DEMO_LOGIN !== "0" &&
  process.env.NODE_ENV !== "production";


function demoLoginResponse(email: string) {
  const me = {
    id: "00000000-0000-0000-0000-0000000d3m0a",
    email,
    role: "team_lead" as const,
    is_active: true,
    _demo: true,
  };
  const response = NextResponse.json(me, { status: 200 });
  response.cookies.set("gungnirpt_session", "demo-session-no-backend", {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    path: "/",
    maxAge: 60 * 60 * 8, // 8h, like JWT_EXPIRE_MINUTES default
  });
  return response;
}


export async function POST(request: NextRequest) {
  const body = (await request.json().catch(() => ({}))) as Partial<{
    email: string;
    password: string;
  }>;
  if (!body.email || !body.password) {
    return NextResponse.json(
      { detail: "email and password are required" },
      { status: 400 },
    );
  }

  // The backend's /auth/login expects an OAuth2 password form body.
  const form = new URLSearchParams();
  form.set("username", body.email);
  form.set("password", body.password);

  let tokenRes: Response;
  try {
    tokenRes = await fetch(`${API_BASE_URL}/api/v1/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: form.toString(),
      cache: "no-store",
      signal: AbortSignal.timeout(2_000),
    });
  } catch (err) {
    // Backend unreachable. Use demo-mode fallback in dev so the UI is
    // browsable end-to-end without docker compose.
    if (ALLOW_DEMO_LOGIN) {
      return demoLoginResponse(body.email);
    }
    return NextResponse.json(
      {
        detail:
          "auth backend unreachable — start the API (docker compose up) or " +
          "set GUNGNIRPT_ALLOW_DEMO_LOGIN=1 for the UI demo path.",
        cause: err instanceof Error ? err.message : String(err),
      },
      { status: 502 },
    );
  }

  if (!tokenRes.ok) {
    const detail = await tokenRes
      .json()
      .then((b: { detail?: string }) => b.detail)
      .catch(() => null);
    return NextResponse.json(
      { detail: detail ?? `login failed (${tokenRes.status})` },
      { status: tokenRes.status },
    );
  }

  const tokens = (await tokenRes.json()) as {
    access_token: string;
    expires_in: number;
  };

  // Fetch the user profile so the client can populate the auth store.
  const meRes = await fetch(`${API_BASE_URL}/api/v1/auth/me`, {
    headers: { Authorization: `Bearer ${tokens.access_token}` },
    cache: "no-store",
  });
  if (!meRes.ok) {
    return NextResponse.json(
      { detail: "could not load profile after login" },
      { status: 502 },
    );
  }
  const me = (await meRes.json()) as Record<string, unknown>;

  const response = NextResponse.json(me, { status: 200 });
  response.cookies.set("gungnirpt_session", tokens.access_token, {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    path: "/",
    maxAge: tokens.expires_in,
  });
  return response;
}
