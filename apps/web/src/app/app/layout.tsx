import type { ReactNode } from "react";

import { AppShell } from "@/components/AppShell";
import { SessionProvider } from "@/components/SessionProvider";

export default function WorkspaceLayout({ children }: { children: ReactNode }) {
  return (
    <SessionProvider>
      <AppShell>{children}</AppShell>
    </SessionProvider>
  );
}
