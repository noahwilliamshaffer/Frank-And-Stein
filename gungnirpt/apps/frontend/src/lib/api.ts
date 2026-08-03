/**
 * Axios client for the GungnirPT API.
 *
 * Spec §10:
 *   - JWT lives in an httpOnly cookie set by a Next.js API route, so we
 *     just include the cookie via `withCredentials: true`. The browser
 *     bundle never reads or writes the token.
 *   - 401 -> clear auth store + redirect to /login.
 *   - 429 -> surface a retry-after toast (caller decides the UI).
 *
 * The base URL is the runtime-injected NEXT_PUBLIC_API_URL.
 *
 * (c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
 */

"use client";

import axios, { AxiosError, type AxiosInstance } from "axios";

import { useAuthStore } from "./auth-store";

export const API_BASE_URL =
  process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000";

export interface ApiError {
  status: number;
  message: string;
  detail?: unknown;
  retryAfterSeconds?: number;
}

export const api: AxiosInstance = axios.create({
  baseURL: API_BASE_URL,
  withCredentials: true, // include the httpOnly auth cookie
  timeout: 30_000,
  headers: { Accept: "application/json" },
});

// Response interceptor: normalize error shape + handle 401/429.
api.interceptors.response.use(
  (response) => response,
  (error: AxiosError<{ detail?: unknown }>) => {
    const status = error.response?.status ?? 0;

    if (status === 401) {
      // Clear local state; the cookie is gone server-side too on logout
      // but this handles the case where the token simply expired.
      useAuthStore.getState().clear();
      // Redirect only in the browser, not during SSR.
      if (typeof window !== "undefined" && !window.location.pathname.startsWith("/login")) {
        const next = encodeURIComponent(window.location.pathname);
        window.location.href = `/login?next=${next}`;
      }
    }

    const detail = error.response?.data?.detail;
    const apiError: ApiError = {
      status,
      message: typeof detail === "string" ? detail : error.message,
      detail,
      retryAfterSeconds:
        status === 429
          ? Number(error.response?.headers["retry-after"]) || 60
          : undefined,
    };
    return Promise.reject(apiError);
  },
);
