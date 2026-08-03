import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "GungnirPT — LockridgeSecurity",
  description:
    "AI-native offensive security orchestration platform for authorized penetration testing.",
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
