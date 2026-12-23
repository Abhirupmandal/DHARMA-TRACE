"use client";

import { useEffect, useState, type ReactNode } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";

import { BrandMark } from "@/components/Brand";
import { useSession } from "@/components/SessionProvider";
import { ErrorState, LoadingBlock } from "@/components/ui";
import { ROLE_LABELS } from "@/lib/format";

type IconName = "overview" | "evidence" | "cases" | "members" | "audit" | "security";

function NavIcon({ name }: { name: IconName }) {
  const paths: Record<IconName, ReactNode> = {
    overview: (
      <>
        <rect x="3" y="3" width="7" height="7" rx="1.5" />
        <rect x="14" y="3" width="7" height="7" rx="1.5" />
        <rect x="3" y="14" width="7" height="7" rx="1.5" />
        <path d="M14 17.5h7M17.5 14v7" />
      </>
    ),
    evidence: (
      <>
        <path d="M11.5 3 4.5 6.5v9L11.5 19l7-3.5v-9z" />
        <path d="m4.5 6.5 7 3.5 7-3.5M11.5 10v9" />
      </>
    ),
    cases: (
      <>
        <path d="M3.5 7.5h16v11h-16z" />
        <path d="M8.5 7.5V5.8a1.3 1.3 0 0 1 1.3-1.3h3.4a1.3 1.3 0 0 1 1.3 1.3v1.7M3.5 12.5h16" />
      </>
    ),
    members: (
      <>
        <circle cx="9" cy="8" r="3.2" />
        <path d="M2.8 20c.4-3.6 2.9-5.6 6.2-5.6s5.8 2 6.2 5.6" />
        <path d="M16 5.4a3.1 3.1 0 0 1 0 6M18.3 14.9c1.8.7 2.9 2.4 3.2 5.1" />
      </>
    ),
    audit: (
      <>
        <path d="M6 3.5h9.5L19 7v13.5H6z" />
        <path d="M15 3.5V7h4M9 11h7M9 14.5h7M9 18h4" />
      </>
    ),
    security: (
      <>
        <path d="M11.5 2.8 19 5.6v5.6c0 4.5-2.9 8-7.5 10-4.6-2-7.5-5.5-7.5-10V5.6z" />
        <path d="m8.3 11.6 2.2 2.2 4.3-4.5" />
      </>
    ),
  };
  return (
    <svg viewBox="0 0 23 23" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" className="h-[18px] w-[18px] shrink-0">
      {paths[name]}
    </svg>
  );
}

const WORKSPACE_NAV: { href: string; label: string; icon: IconName; permission?: string; hint: string }[] = [
  { href: "/app", label: "Overview", icon: "overview", hint: "Workspace posture" },
  { href: "/app/evidence", label: "Evidence", icon: "evidence", permission: "evidence.read", hint: "Upload and verify originals" },
  { href: "/app/cases", label: "Cases", icon: "cases", permission: "case.read", hint: "Link evidence and timelines" },
  { href: "/app/members", label: "Members", icon: "members", permission: "member.read", hint: "People and access" },
  { href: "/app/audit", label: "Audit trail", icon: "audit", permission: "audit.read", hint: "Accountability log" },
  { href: "/app/security", label: "Security", icon: "security", hint: "MFA, sessions, keys" },
];

const FUTURE_MODULES = [
  { label: "Intelligence", phase: "Phase 3" },
  { label: "Financial", phase: "Phase 4" },
  { label: "Campaigns", phase: "Phase 5" },
  { label: "AI research", phase: "Phase 6" },
  { label: "Exchange", phase: "Phase 7" },
];

function initials(name: string): string {
  return name
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((part) => part[0]?.toUpperCase() ?? "")
    .join("");
}

export function AppShell({ children }: { children: ReactNode }) {
  const { me, loading, error, reload, logout } = useSession();
  const pathname = usePathname();
  const [menuOpen, setMenuOpen] = useState(false);
  const [signingOut, setSigningOut] = useState(false);

  useEffect(() => {
    setMenuOpen(false);
  }, [pathname]);

  if (loading && !me) {
    return (
      <div className="mx-auto max-w-3xl p-8">
        <LoadingBlock label="Checking your session and workspace access" />
      </div>
    );
  }

  if (!me) {
    if (error?.status === 401) {
      return (
        <div className="mx-auto max-w-3xl p-8">
          <LoadingBlock label="Redirecting to sign in" />
        </div>
      );
    }
    return (
      <div className="mx-auto max-w-xl p-8">
        <ErrorState error={error ?? new Error("Session unavailable.")} onRetry={() => void reload()} />
      </div>
    );
  }

  const allowedNav = WORKSPACE_NAV.filter((item) => !item.permission || me.permissions.includes(item.permission));

  async function handleSignOut() {
    setSigningOut(true);
    await logout();
  }

  return (
    <div className="min-h-screen bg-paper text-ink">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-[60] focus:rounded-md focus:bg-white focus:px-4 focus:py-2 focus:text-sm focus:font-semibold focus:text-ink focus:shadow-lg"
      >
        Skip to main content
      </a>

      {menuOpen ? (
        <button
          type="button"
          aria-label="Close navigation"
          onClick={() => setMenuOpen(false)}
          className="fixed inset-0 z-30 bg-ink-900/50 lg:hidden"
        />
      ) : null}

      <div className="lg:grid lg:min-h-screen lg:grid-cols-[272px_minmax(0,1fr)]">
        <aside
          id="mobile-navigation"
          className={`fixed inset-y-0 left-0 z-40 flex w-[276px] flex-col overflow-y-auto bg-ink-900 text-paper-100 transition-transform duration-200 lg:static lg:z-auto lg:w-auto lg:translate-x-0 ${
            menuOpen ? "translate-x-0" : "-translate-x-full"
          }`}
          aria-label="Workspace navigation"
        >
          <div className="flex items-center justify-between border-b border-white/10 px-5 py-5">
            <Link href="/app" className="flex items-center gap-2.5 text-paper-50">
              <BrandMark className="h-8 w-8 text-teal-100" />
              <span className="leading-none">
                <span className="block font-serif text-[18px] font-semibold tracking-tight">DHARMA TRACE</span>
                <span className="mt-1 block font-mono text-[9px] font-semibold uppercase tracking-[0.22em] text-paper-300/60">
                  Intelligence workspace
                </span>
              </span>
            </Link>
            <button
              type="button"
              onClick={() => setMenuOpen(false)}
              className="rounded-md p-1.5 text-paper-300 hover:bg-white/10 lg:hidden"
              aria-label="Close menu"
            >
              <svg viewBox="0 0 20 20" className="h-5 w-5" fill="none" stroke="currentColor" strokeWidth="1.6" aria-hidden="true">
                <path d="m5 5 10 10M15 5 5 15" />
              </svg>
            </button>
          </div>

          <div className="border-b border-white/10 px-5 py-4">
            <p className="font-mono text-[10px] font-semibold uppercase tracking-[0.16em] text-teal-100/70">Institution</p>
            <p className="mt-1.5 truncate font-serif text-lg font-semibold text-paper-50">{me.tenant.name}</p>
            <p className="mt-1 flex items-center gap-2 font-mono text-[11px] text-paper-300/70">
              <span className="truncate">{me.tenant.slug}</span>
              <span aria-hidden="true">·</span>
              <span>{me.tenant.jurisdiction}</span>
            </p>
          </div>

          <nav className="flex-1 px-3 py-4" aria-label="Workspace modules">
            <p className="px-2 pb-2 font-mono text-[10px] font-semibold uppercase tracking-[0.16em] text-paper-300/50">
              Phase 1–2 · Workspace
            </p>
            <ul className="space-y-1">
              {allowedNav.map((item) => {
                const active = pathname === item.href;
                return (
                  <li key={item.href}>
                    <Link
                      href={item.href}
                      aria-current={active ? "page" : undefined}
                      className={`group flex items-start gap-3 rounded-md px-3 py-2.5 transition-colors ${
                        active ? "bg-teal-700/70 text-white" : "text-paper-200/80 hover:bg-white/[0.06] hover:text-white"
                      }`}
                    >
                      <span className={active ? "mt-0.5 text-teal-100" : "mt-0.5 text-paper-300/60 group-hover:text-teal-100"}>
                        <NavIcon name={item.icon} />
                      </span>
                      <span className="min-w-0">
                        <span className="block text-sm font-semibold">{item.label}</span>
                        <span className={`mt-0.5 block text-[11px] ${active ? "text-teal-50/80" : "text-paper-300/50"}`}>
                          {item.hint}
                        </span>
                      </span>
                    </Link>
                  </li>
                );
              })}
            </ul>

            <p className="mt-8 px-2 pb-2 font-mono text-[10px] font-semibold uppercase tracking-[0.16em] text-paper-300/50">
              Next phases · Planned
            </p>
            <ul className="space-y-0.5">
              {FUTURE_MODULES.map((module) => (
                <li key={module.label} className="flex items-center justify-between rounded-md px-3 py-2 text-paper-300/45">
                  <span className="text-sm">{module.label}</span>
                  <span className="rounded border border-white/10 px-1.5 py-0.5 font-mono text-[9px] uppercase tracking-wider">
                    {module.phase}
                  </span>
                </li>
              ))}
            </ul>
          </nav>

          <div className="border-t border-white/10 p-4">
            <div className="flex items-start gap-3">
              <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-md bg-teal-700/60 font-mono text-xs font-semibold text-teal-50" aria-hidden="true">
                {initials(me.user.full_name)}
              </span>
              <div className="min-w-0 flex-1">
                <p className="truncate text-sm font-semibold text-paper-50">{me.user.full_name}</p>
                <p className="truncate text-[11px] text-paper-300/60">{me.user.email}</p>
                <p className="mt-1.5 inline-flex rounded border border-teal-100/20 bg-teal-100/10 px-1.5 py-0.5 font-mono text-[9px] font-semibold uppercase tracking-wider text-teal-100">
                  {ROLE_LABELS[me.role]}
                </p>
              </div>
            </div>
            <button
              type="button"
              onClick={() => void handleSignOut()}
              disabled={signingOut}
              className="mt-4 flex w-full items-center justify-center gap-2 rounded-md border border-white/15 px-3 py-2 text-xs font-semibold text-paper-200 transition-colors hover:border-white/30 hover:bg-white/[0.06] disabled:opacity-50"
            >
              {signingOut ? "Signing out…" : "Sign out"}
            </button>
          </div>
        </aside>

        <div className="min-w-0">
          <header className="flex items-center justify-between gap-3 border-b border-paper-300 bg-paper-50 px-4 py-3 lg:hidden">
            <button
              type="button"
              onClick={() => setMenuOpen(true)}
              className="inline-flex items-center gap-2 rounded-md border border-paper-300 bg-white px-3 py-2 text-xs font-semibold text-ink"
              aria-expanded={menuOpen}
              aria-controls="mobile-navigation"
            >
              <svg viewBox="0 0 20 20" className="h-4 w-4" fill="none" stroke="currentColor" strokeWidth="1.6" aria-hidden="true">
                <path d="M3 5.5h14M3 10h14M3 14.5h14" />
              </svg>
              Menu
            </button>
            <span className="truncate font-serif text-sm font-semibold">{me.tenant.name}</span>
          </header>

          <main id="main-content" tabIndex={-1} className="mx-auto max-w-[1240px] px-4 py-6 focus:outline-none sm:px-6 sm:py-8 lg:px-10 lg:py-10">
            {children}
          </main>
        </div>
      </div>
    </div>
  );
}
