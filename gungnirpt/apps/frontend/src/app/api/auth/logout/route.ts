/**
 * /api/auth/logout — clears the session cookie and returns 204.
 *
 * (c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
 */

import { NextResponse } from "next/server";

export async function POST() {
  const response = NextResponse.json(null, { status: 204 });
  response.cookies.set("gungnirpt_session", "", {
    httpOnly: true,
    path: "/",
    maxAge: 0,
  });
  return response;
}
