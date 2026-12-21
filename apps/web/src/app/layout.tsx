import type { Metadata, Viewport } from "next";
import type { ReactNode } from "react";

import "./globals.css";

export const metadata: Metadata = {
  title: {
    default: "DHARMA TRACE · Cybercrime intelligence infrastructure",
    template: "%s · DHARMA TRACE",
  },
  description:
    "DHARMA TRACE is an independent cybercrime intelligence initiative. Phase 1 delivers identity, tenant isolation, per-tenant key wrapping and tamper-evident audit.",
};

export const viewport: Viewport = {
  themeColor: "#0b1524",
  width: "device-width",
  initialScale: 1,
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
