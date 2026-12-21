import Link from "next/link";
import type { ReactNode } from "react";

import { BrandLockup } from "@/components/Brand";

export function AuthShell({
  children,
  asideLabel,
  asideTitle,
  asideBody,
  points,
}: {
  children: ReactNode;
  asideLabel: string;
  asideTitle: string;
  asideBody: string;
  points: string[];
}) {
  return (
    <div className="min-h-screen bg-paper lg:grid lg:grid-cols-[minmax(0,0.92fr)_minmax(0,1.08fr)]">
      <aside className="relative hidden overflow-hidden bg-ink-900 text-paper-100 lg:flex lg:flex-col lg:justify-between lg:p-10 xl:p-14">
        <div
          className="pointer-events-none absolute inset-0 bg-[linear-gradient(to_right,rgba(255,255,255,0.045)_1px,transparent_1px),linear-gradient(to_bottom,rgba(255,255,255,0.045)_1px,transparent_1px)] bg-[size:48px_48px] [mask-image:linear-gradient(to_bottom,black,transparent_95%)]"
          aria-hidden="true"
        />
        <div className="relative">
          <BrandLockup dark />
        </div>

        <div className="relative max-w-lg">
          <p className="font-mono text-[11px] font-semibold uppercase tracking-[0.18em] text-teal-100">{asideLabel}</p>
          <h2 className="mt-4 font-serif text-4xl font-semibold leading-[1.12] tracking-tight text-paper-50 xl:text-[42px]">
            {asideTitle}
          </h2>
          <p className="mt-5 text-sm leading-7 text-paper-300/75">{asideBody}</p>
          <ul className="mt-8 space-y-3 border-t border-white/10 pt-6">
            {points.map((point) => (
              <li key={point} className="flex gap-3 text-sm leading-6 text-paper-200/85">
                <span className="mt-2 h-1.5 w-1.5 shrink-0 rounded-full bg-teal-100" aria-hidden="true" />
                <span>{point}</span>
              </li>
            ))}
          </ul>
        </div>

        <p className="relative font-mono text-[10px] uppercase tracking-[0.16em] text-paper-300/45">
          Independent investigation-support technology · Not a law-enforcement authority
        </p>
      </aside>

      <main className="flex min-h-screen flex-col px-5 py-6 sm:px-10 lg:px-14">
        <div className="flex items-center justify-between lg:hidden">
          <BrandLockup />
          <Link href="/login" className="text-xs font-semibold text-teal-700 underline underline-offset-4">
            Sign in
          </Link>
        </div>

        <div className="flex flex-1 items-center justify-center py-10">
          <div className="w-full max-w-[440px]">{children}</div>
        </div>

        <footer className="flex flex-col gap-1 border-t border-paper-300 pt-4 text-[11px] text-ink-500 sm:flex-row sm:items-center sm:justify-between">
          <span>Phase 1 · Identity, security and tenant isolation</span>
          <span className="font-mono uppercase tracking-[0.12em]">Apache-2.0</span>
        </footer>
      </main>
    </div>
  );
}
