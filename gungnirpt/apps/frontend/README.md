# GungnirPT Frontend

Next.js 14 (App Router) operator command center for GungnirPT.

## Stack (per spec §10)

- Next.js 14 App Router + React 18
- TypeScript strict
- Tailwind CSS + custom verification + risk palette
- Zustand for the auth store
- SWR for data fetching
- React Hook Form + Zod for forms
- Axios with cookie-based auth + 401/429 interceptor

## Auth model

The JWT issued by the API never touches the browser bundle. The login
flow is:

1. The user submits credentials to `/api/auth/login` (a Next.js
   server route).
2. That route forwards the OAuth2 password form to the API at
   `POST /api/v1/auth/login`.
3. The API responds with `{ access_token, expires_in }`.
4. The server route sets `gungnirpt_session` as an **httpOnly,
   SameSite=Lax** cookie and returns the user profile to the client.
5. Subsequent Axios calls include the cookie via
   `withCredentials: true`.
6. On any 401 the client interceptor clears the Zustand store and
   redirects to `/login?next=<current>`.
7. Edge middleware (`src/middleware.ts`) redirects any
   non-authenticated route to `/login` BEFORE rendering.

## Screens (Phase 0 bedrock)

- `/login` — OAuth2 password form (`react-hook-form` + Zod)
- `/dashboard` — summary cards + trust palette + risk pills preview
- `/api/auth/login` — server route bridging to the API
- `/api/auth/logout` — clears the session cookie

Phase 1 fills out:

- `/engagements`, `/engagements/new`, `/engagements/[id]`
- `/engagements/[id]/scope`
- `/engagements/[id]/executions`
- `/engagements/[id]/findings`
- `/engagements/[id]/reports`
- `/findings/[id]`
- `/approvals`
- `/admin/users`, `/admin/manifests`, `/admin/policy`

## Local development

```bash
cd apps/frontend
npm install
NEXT_PUBLIC_API_URL=http://localhost:8000 npm run dev
```

Or via the compose stack:

```bash
cd gungnirpt
docker compose up frontend
# -> http://localhost:3000
```
