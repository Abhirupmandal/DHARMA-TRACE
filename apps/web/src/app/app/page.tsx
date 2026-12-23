"use client";

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";

import { useSession } from "@/components/SessionProvider";
import { Badge, ErrorState, LoadingBlock, Metric, PageHeader } from "@/components/ui";
import { apiFetch } from "@/lib/api";
import { ROLE_LABELS, formatDateTime } from "@/lib/format";
import type { Overview } from "@/lib/types";

export default function OverviewPage() {
  const { me } = useSession();
  const [overview, setOverview] = useState<Overview | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setOverview(await apiFetch<Overview>("/tenants/current/overview"));
    } catch (caught) {
      setError(caught);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  if (!me) return null;

  return (
    <div className="space-y-7">
      <PageHeader
        eyebrow="Workspace overview"
        title={overview?.tenant.name ?? "Workspace overview"}
        description="Live posture for the Phase 1 control plane. Every number comes from the current workspace and your role's permitted scope."
        actions={
          <>
            <Badge tone="green">Workspace active</Badge>
            <Badge tone="teal">{ROLE_LABELS[me.role]}</Badge>
          </>
        }
      />

      {loading && !overview ? <LoadingBlock label="Loading workspace posture" /> : null}
      {error && !overview ? <ErrorState error={error} onRetry={() => void load()} /> : null}

      {overview ? (
        <>
          {error ? <ErrorState error={error} onRetry={() => void load()} /> : null}

          <section aria-label="Workspace metrics" className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <Metric
              label="Active members"
              value={`${overview.member_counts.active} / ${overview.member_counts.total}`}
              hint={`${overview.member_counts.suspended} suspended membership${overview.member_counts.suspended === 1 ? "" : "s"}`}
            />
            <Metric
              label="MFA adoption"
              value={`${overview.mfa_adopted_members} / ${overview.member_counts.active}`}
              hint="Active members with TOTP enabled"
            />
            <Metric
              label="Audit events"
              value={overview.audit_events.toLocaleString("en-GB")}
              hint="Append-only, hash-chained records"
            />
            <Metric
              label="Active sessions"
              value={overview.active_sessions}
              hint="Non-revoked, non-expired sessions"
            />
          </section>

          <div className="grid gap-5 lg:grid-cols-[1.05fr_0.95fr]">
            <section className="card p-6" aria-labelledby="control-status-heading">
              <div className="flex items-start justify-between gap-4">
                <div>
                  <p className="eyebrow">Control status</p>
                  <h2 id="control-status-heading" className="mt-2 font-serif text-2xl font-semibold text-ink">
                    Isolation and accountability
                  </h2>
                </div>
                <Badge tone="teal">Phase 1</Badge>
              </div>

              <dl className="mt-5 divide-y divide-paper-200 text-sm">
                <div className="flex items-start justify-between gap-6 py-3">
                  <dt className="text-ink-500">Workspace address</dt>
                  <dd className="text-right font-mono text-xs text-ink">{overview.tenant.slug}</dd>
                </div>
                <div className="flex items-start justify-between gap-6 py-3">
                  <dt className="text-ink-500">Primary jurisdiction</dt>
                  <dd className="text-right font-semibold text-ink">{overview.tenant.jurisdiction}</dd>
                </div>
                <div className="flex items-start justify-between gap-6 py-3">
                  <dt className="text-ink-500">Current data-encryption key</dt>
                  <dd className="text-right">
                    <span className="font-semibold text-ink">v{overview.current_key.version}</span>
                    <span className="ml-2 font-mono text-[11px] text-ink-500">{overview.current_key.algorithm}</span>
                  </dd>
                </div>
                <div className="flex items-start justify-between gap-6 py-3">
                  <dt className="text-ink-500">Pending invitations</dt>
                  <dd className="text-right font-semibold text-ink">{overview.pending_invitations}</dd>
                </div>
                <div className="flex items-start justify-between gap-6 py-3">
                  <dt className="text-ink-500">Your multi-factor authentication</dt>
                  <dd className="text-right">
                    {me.user.mfa_enabled ? <Badge tone="green">Enabled</Badge> : <Badge tone="amber">Not enabled</Badge>}
                  </dd>
                </div>
                <div className="flex items-start justify-between gap-6 py-3">
                  <dt className="text-ink-500">Last sign-in</dt>
                  <dd className="text-right text-xs text-ink-600">{formatDateTime(me.user.last_login_at)}</dd>
                </div>
              </dl>

              <div className="mt-5 flex flex-wrap gap-2 border-t border-paper-200 pt-5">
                <Link href="/app/security" className="btn btn-secondary btn-sm">
                  Review security
                </Link>
                {me.permissions.includes("evidence.read") ? (
                  <Link href="/app/evidence" className="btn btn-secondary btn-sm">
                    Open evidence
                  </Link>
                ) : null}
                <Link href="/app/cases" className="btn btn-secondary btn-sm">
                  Open cases
                </Link>
                {me.permissions.includes("audit.read") ? (
                  <Link href="/app/audit" className="btn btn-secondary btn-sm">
                    Open audit trail
                  </Link>
                ) : null}
                <Link href="/app/members" className="btn btn-secondary btn-sm">
                  View members
                </Link>
              </div>
            </section>

            <section className="card p-6" aria-labelledby="scope-heading">
              <p className="eyebrow">Build scope</p>
              <h2 id="scope-heading" className="mt-2 font-serif text-2xl font-semibold text-ink">
                What exists in this build
              </h2>
              <p className="mt-2 text-sm leading-6 text-ink-600">{overview.platform_phase}</p>

              <ul className="mt-5 space-y-2.5 text-sm leading-6 text-ink-700">
                {[
                  "Workspace provisioning with a per-tenant wrapped key",
                  "Local sign-in, TOTP MFA, recovery codes and session management",
                  "Server-side RBAC with audit of denied actions",
                  "Invitations and membership controls with owner protection",
                  "Per-tenant audit hash chain that can be verified on demand",
                  "Encrypted evidence originals with server-side SHA-256 and on-demand verification",
                  "Cases that group evidence links and reconstruct a timeline from case and custody events",
                ].map((item) => (
                  <li key={item} className="flex gap-2.5">
                    <span className="mt-2 h-1.5 w-1.5 shrink-0 rounded-full bg-teal-600" aria-hidden="true" />
                    <span>{item}</span>
                  </li>
                ))}
              </ul>

              <div className="mt-5 rounded-md border border-amber-100 bg-amber-50 px-4 py-3.5 text-sm leading-6 text-amber-700">
                <p className="font-semibold">Not in this build</p>
                <p className="mt-1">
                  Infrastructure enrichment, authorised transaction analysis, campaign graphs, AI models and intelligence exchange are planned for later phases. Cases group evidence metadata and never copy evidence originals.
                </p>
              </div>
            </section>
          </div>
        </>
      ) : null}
    </div>
  );
}
