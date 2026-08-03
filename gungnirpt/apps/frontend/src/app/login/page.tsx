/**
 * Login screen.
 *
 * Posts the credentials to a small Next.js server route at
 * /api/auth/login which forwards to the backend's
 * POST /api/v1/auth/login with the OAuth2 password form, then sets
 * the JWT as an httpOnly cookie so the browser bundle never sees the
 * raw token (spec §10 invariant).
 *
 * (c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
 */

"use client";

import { zodResolver } from "@hookform/resolvers/zod";
import { useRouter, useSearchParams } from "next/navigation";
import { useState } from "react";
import { useForm } from "react-hook-form";

import { useAuthStore } from "@/lib/auth-store";
import { cn } from "@/lib/cn";
import { LoginSchema, type LoginForm } from "@/lib/schemas";

export default function LoginPage() {
  const router = useRouter();
  const params = useSearchParams();
  const next = params.get("next") ?? "/dashboard";
  const [serverError, setServerError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const {
    register,
    handleSubmit,
    formState: { errors },
  } = useForm<LoginForm>({
    resolver: zodResolver(LoginSchema),
  });

  async function onSubmit(values: LoginForm) {
    setSubmitting(true);
    setServerError(null);
    try {
      const res = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(values),
      });
      if (!res.ok) {
        const body = (await res.json().catch(() => ({}))) as {
          detail?: string;
        };
        setServerError(body.detail ?? `Login failed (${res.status}).`);
        return;
      }
      const me = (await res.json()) as {
        id: string;
        email: string;
        role: "admin" | "team_lead" | "pentester" | "viewer";
        is_active: boolean;
      };
      useAuthStore.getState().setUser(me);
      router.push(next);
    } catch (err) {
      setServerError(err instanceof Error ? err.message : "Login failed.");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <main className="grid min-h-dvh place-items-center px-4">
      <div className="w-full max-w-md rounded-2xl bg-white p-8 shadow-lg ring-1 ring-slate-200 dark:bg-slate-800 dark:ring-slate-700">
        <header className="mb-6">
          <h1 className="text-2xl font-semibold tracking-tight">GungnirPT</h1>
          <p className="mt-1 text-sm text-slate-500">
            LockridgeSecurity Pentesting Tool — sign in
          </p>
        </header>

        <form
          onSubmit={handleSubmit(onSubmit)}
          className="space-y-4"
          noValidate
        >
          <div>
            <label
              htmlFor="email"
              className="block text-sm font-medium text-slate-700 dark:text-slate-200"
            >
              Email
            </label>
            <input
              id="email"
              type="email"
              autoComplete="username"
              {...register("email")}
              className={cn(
                "mt-1 block w-full rounded-md border border-slate-300 px-3 py-2",
                "focus:border-slate-500 focus:outline-none focus:ring-1 focus:ring-slate-500",
                "dark:border-slate-600 dark:bg-slate-900",
                errors.email && "border-red-500",
              )}
            />
            {errors.email && (
              <p className="mt-1 text-xs text-red-600">{errors.email.message}</p>
            )}
          </div>

          <div>
            <label
              htmlFor="password"
              className="block text-sm font-medium text-slate-700 dark:text-slate-200"
            >
              Password
            </label>
            <input
              id="password"
              type="password"
              autoComplete="current-password"
              {...register("password")}
              className={cn(
                "mt-1 block w-full rounded-md border border-slate-300 px-3 py-2",
                "focus:border-slate-500 focus:outline-none focus:ring-1 focus:ring-slate-500",
                "dark:border-slate-600 dark:bg-slate-900",
                errors.password && "border-red-500",
              )}
            />
            {errors.password && (
              <p className="mt-1 text-xs text-red-600">
                {errors.password.message}
              </p>
            )}
          </div>

          {serverError && (
            <p className="rounded-md bg-red-50 px-3 py-2 text-sm text-red-700 ring-1 ring-red-200 dark:bg-red-950 dark:text-red-200 dark:ring-red-900">
              {serverError}
            </p>
          )}

          <button
            type="submit"
            disabled={submitting}
            className={cn(
              "w-full rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white",
              "hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-50",
              "dark:bg-slate-100 dark:text-slate-900 dark:hover:bg-slate-200",
            )}
          >
            {submitting ? "Signing in…" : "Sign in"}
          </button>

          <p className="text-center text-xs text-slate-500">
            By signing in you agree to the LockridgeSecurity acceptable-use
            policy. Authorized engagements only.
          </p>
        </form>
      </div>
    </main>
  );
}
