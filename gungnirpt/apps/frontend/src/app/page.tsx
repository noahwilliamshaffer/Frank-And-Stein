import { redirect } from "next/navigation";

/**
 * Root route — hand off to the dashboard. The middleware bounces the
 * caller to /login if they don't have a session cookie.
 */
export default function Home() {
  redirect("/dashboard");
}
