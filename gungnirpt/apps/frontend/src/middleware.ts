/**
 * Edge middleware — redirect unauthenticated users to /login.
 *
 * The session cookie is set by /api/auth/login (httpOnly, see route).
 * This middleware does NOT validate the JWT; the backend does that on
 * every API call. The middleware exists so unauth users see /login
 * immediately rather than a half-rendered shell.
 *
 * (c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
 */

import { NextResponse, type NextRequest } from "next/server";

const PUBLIC_PATHS = ["/login", "/api/auth/login", "/api/auth/logout"];

export function middleware(request: NextRequest) {
  const { pathname } = request.nextUrl;

  // Allow public paths and Next.js internals.
  if (
    PUBLIC_PATHS.some((p) => pathname.startsWith(p)) ||
    pathname.startsWith("/_next") ||
    pathname.startsWith("/favicon")
  ) {
    return NextResponse.next();
  }

  const token = request.cookies.get("gungnirpt_session")?.value;
  if (!token) {
    const url = request.nextUrl.clone();
    url.pathname = "/login";
    url.searchParams.set("next", pathname);
    return NextResponse.redirect(url);
  }

  return NextResponse.next();
}

export const config = {
  matcher: ["/((?!_next/static|_next/image|favicon.ico).*)"],
};
