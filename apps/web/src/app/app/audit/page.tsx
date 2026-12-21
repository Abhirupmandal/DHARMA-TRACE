"use client";

import { useCallback, useEffect, useState } from "react";

import { useSession } from "@/components/SessionProvider";
import { Badge, EmptyState, ErrorState, LoadingBlock, Notice, PageHeader, Spinner, errorMessage } from "@/components/ui";
import { apiFetch } from "@/lib/api";
import { ROLE_LABELS, formatDateTime, humanAction, shortId } from "@/lib/format";
import type { AuditEvent, AuditList, AuditVerify } from "@/lib/types";

const ACTION_OPTIONS = [
  { value: "", label: "All actions" },
  { value: "tenant.provisioned", label: "Workspace provisioned" },
  { value: "tenant.key_rotated", label: "Encryption key rotated" },
  { value: "auth.login_succeeded", label: "Sign-in succeeded" },
  { value: "auth.login_failed", label: "Sign-in failed" },
  { value: "auth.mfa_challenge_issued", label: "MFA challenge issued" },
  { value: "auth.mfa_failed", label: "MFA verification failed" },
  { value: "auth.mfa_enabled", label: "MFA enabled" },
  { value: "auth.mfa_disabled", label: "MFA disabled" },
  { value: "auth.refresh_reuse_detected", label: "Refresh-token reuse detected" },
  { value: "auth.session_revoked", label: "Session revoked" },
  { value: "authz.denied", label: "Authorisation denied" },
  { value: "member.invited", label: "Invitation created" },
  { value: "member.joined", label: "Invitation accepted" },
  { value: "member.updated", label: "Member updated" },
];

function outcomeTone(outcome: AuditEvent["outcome"]): "green" | "red" | "amber" {
  if (outcome === "success") return "green";
  if (outcome === "denied") return "amber";
  return "red";
}

function actorLabel(event: AuditEvent): string {
  if (event.actor_type === "user") return event.actor_user_id ? shortId(event.actor_user_id) : "User";
  if (event.actor_type === "system") return "System";
  return "Unauthenticated";
}

export default function AuditPage() {
  const { me } = useSession();
  const canRead = me?.permissions.includes("audit.read") ?? false;
  const canVerify = me?.permissions.includes("audit.verify") ?? false;

  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [hasMore, setHasMore] = useState(false);
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [actionFilter, setActionFilter] = useState("");
  const [outcomeFilter, setOutcomeFilter] = useState("");
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const [verifying, setVerifying] = useState(false);
  const [verifyResult, setVerifyResult] = useState<AuditVerify | null>(null);
  const [verifyError, setVerifyError] = useState<unknown>(null);

  const load = useCallback(
    async (reset: boolean, beforeSequence?: number) => {
      if (!canRead) return;
      if (reset) {
        setLoading(true);
      } else {
        setLoadingMore(true);
      }
      setError(null);
      try {
        const params = new URLSearchParams();
        params.set("limit", "25");
        if (actionFilter) params.set("action", actionFilter);
        if (outcomeFilter) params.set("outcome", outcomeFilter);
        if (!reset && beforeSequence) params.set("before_sequence", String(beforeSequence));
        const data = await apiFetch<AuditList>(`/audit-events?${params.toString()}`);
        setEvents((current) => (reset ? data.items : [...current, ...data.items]));
        setHasMore(data.has_more);
      } catch (caught) {
        setError(caught);
      } finally {
        setLoading(false);
        setLoadingMore(false);
      }
    },
    [canRead, actionFilter, outcomeFilter],
  );

  useEffect(() => {
    if (!canRead) return;
    setExpandedId(null);
    void load(true);
  }, [canRead, load]);

  async function verifyChain() {
    setVerifying(true);
    setVerifyError(null);
    try {
      setVerifyResult(await apiFetch<AuditVerify>("/audit-events/verify"));
    } catch (caught) {
      setVerifyError(caught);
      setVerifyResult(null);
    } finally {
      setVerifying(false);
    }
  }

  if (!me) return null;

  if (!canRead) {
    return (
      <div className="space-y-7">
        <PageHeader
          eyebrow="Accountability"
          title="Audit trail"
          description="A per-workspace record of security-relevant actions, linked by SHA-256 hashes."
        />
        <div className="card p-8">
          <p className="eyebrow">Access limited</p>
          <h2 className="mt-2 font-serif text-2xl font-semibold text-ink">Your role does not include audit access</h2>
          <p className="mt-2 max-w-xl text-sm leading-6 text-ink-600">
            You are signed in as {ROLE_LABELS[me.role]}. Reading the audit trail requires the <span className="font-mono text-xs">audit.read</span> permission, which belongs to owners, administrators and auditors. The API enforces the same rule.
          </p>
        </div>
      </div>
    );
  }

  const lastSequence = events.length > 0 ? events[events.length - 1].sequence : undefined;

  return (
    <div className="space-y-7">
      <PageHeader
        eyebrow="Accountability"
        title="Audit trail"
        description="Newest events first. Each workspace has its own hash chain: every event commits to the previous event's hash, so a change to history breaks verification."
        actions={
          <>
            {canVerify ? (
              <button type="button" onClick={() => void verifyChain()} className="btn btn-primary btn-sm" disabled={verifying}>
                {verifying ? <Spinner /> : null}
                {verifying ? "Verifying…" : "Verify chain"}
              </button>
            ) : null}
            <button type="button" onClick={() => void load(true)} className="btn btn-secondary btn-sm" disabled={loading}>
              {loading ? <Spinner /> : null}
              Refresh
            </button>
          </>
        }
      />

      {verifyError ? <ErrorState error={verifyError} onRetry={() => void verifyChain()} /> : null}
      {verifyResult ? (
        <div
          className={`rounded-md border p-4 text-sm leading-6 ${
            verifyResult.valid
              ? "border-signal-green/25 bg-signal-green/10 text-signal-green"
              : "border-signal-red/30 bg-signal-red/10 text-signal-red"
          }`}
          role="status"
        >
          <p className="font-semibold">
            {verifyResult.valid ? "Audit chain verified" : `Audit chain check failed at event #${verifyResult.first_invalid_sequence ?? "?"}`}
          </p>
          {verifyResult.valid ? (
            <p className="mt-1">
              Recomputed {verifyResult.checked_events} event{verifyResult.checked_events === 1 ? "" : "s"} and matched the stored head at sequence #{verifyResult.head_sequence}. No tampering was detected in this workspace.
            </p>
          ) : (
            <p className="mt-1">
              A stored event, link or chain head does not match its recomputed hash. Treat this workspace log as untrusted and investigate before relying on it. This check covers the selected workspace only.
            </p>
          )}
        </div>
      ) : null}

      <section className="card overflow-hidden" aria-labelledby="audit-table-heading">
        <div className="flex flex-col gap-4 border-b border-paper-300 bg-paper-100/50 px-4 py-4 sm:flex-row sm:items-end sm:justify-between sm:px-5">
          <div>
            <p className="eyebrow">Hash-chained events</p>
            <h2 id="audit-table-heading" className="mt-1 font-serif text-xl font-semibold text-ink">
              {me.tenant.name}
            </h2>
          </div>
          <div className="flex flex-wrap gap-3">
            <div>
              <label htmlFor="audit-action-filter" className="label">
                Action
              </label>
              <select
                id="audit-action-filter"
                value={actionFilter}
                onChange={(event) => setActionFilter(event.target.value)}
                className="input min-w-[210px] py-1.5 text-xs"
              >
                {ACTION_OPTIONS.map((option) => (
                  <option key={option.value} value={option.value}>
                    {option.label}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor="audit-outcome-filter" className="label">
                Outcome
              </label>
              <select
                id="audit-outcome-filter"
                value={outcomeFilter}
                onChange={(event) => setOutcomeFilter(event.target.value)}
                className="input min-w-[130px] py-1.5 text-xs"
              >
                <option value="">All outcomes</option>
                <option value="success">Success</option>
                <option value="failure">Failure</option>
                <option value="denied">Denied</option>
              </select>
            </div>
          </div>
        </div>

        {error && events.length === 0 ? (
          <div className="p-5">
            <ErrorState error={error} onRetry={() => void load(true)} />
          </div>
        ) : null}
        {error && events.length > 0 ? (
          <div className="p-3">
            <Notice tone="red">{errorMessage(error)}</Notice>
          </div>
        ) : null}
        {loading && events.length === 0 ? (
          <div className="p-5">
            <LoadingBlock label="Loading audit events" />
          </div>
        ) : null}
        {!loading && !error && events.length === 0 ? (
          <div className="p-5">
            <EmptyState
              title="No events match this view"
              description="Change the filters or clear them to see the full workspace audit trail."
            />
          </div>
        ) : null}

        {events.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="data-table min-w-[900px]">
              <thead>
                <tr>
                  <th scope="col" className="w-[86px]">Seq</th>
                  <th scope="col">Recorded</th>
                  <th scope="col">Action</th>
                  <th scope="col">Actor</th>
                  <th scope="col">Outcome</th>
                  <th scope="col" className="text-right">Evidence</th>
                </tr>
              </thead>
              <tbody>
                {events.map((event) => {
                  const expanded = expandedId === event.id;
                  return (
                    <FragmentRow
                      key={event.id}
                      event={event}
                      expanded={expanded}
                      onToggle={() => setExpandedId(expanded ? null : event.id)}
                    />
                  );
                })}
              </tbody>
            </table>
          </div>
        ) : null}

        {events.length > 0 ? (
          <div className="flex flex-col gap-3 border-t border-paper-200 bg-paper-100/50 px-4 py-3 sm:flex-row sm:items-center sm:justify-between sm:px-5">
            <p className="text-xs text-ink-500">
              Showing {events.length} event{events.length === 1 ? "" : "s"}. Hash verification recomputes the whole workspace chain on the server.
            </p>
            {hasMore ? (
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                disabled={loadingMore}
                onClick={() => void load(false, lastSequence)}
              >
                {loadingMore ? <Spinner /> : null}
                {loadingMore ? "Loading…" : "Load older events"}
              </button>
            ) : (
              <span className="font-mono text-[10px] uppercase tracking-[0.12em] text-ink-500">End of workspace trail</span>
            )}
          </div>
        ) : null}
      </section>
    </div>
  );
}

function FragmentRow({ event, expanded, onToggle }: { event: AuditEvent; expanded: boolean; onToggle: () => void }) {
  const detailId = `audit-detail-${event.id}`;
  return (
    <>
      <tr>
        <td className="font-mono text-xs font-semibold text-ink">#{event.sequence}</td>
        <td className="whitespace-nowrap text-xs text-ink-600">{formatDateTime(event.occurred_at)}</td>
        <td>
          <p className="font-medium text-ink">{humanAction(event.action)}</p>
          <p className="mt-0.5 font-mono text-[10px] text-ink-500">
            {event.action} · {event.resource_type}
            {event.resource_id ? ` · ${shortId(event.resource_id, 12)}` : ""}
          </p>
        </td>
        <td>
          <p className="font-mono text-xs text-ink-700" title={event.actor_user_id ?? undefined}>
            {actorLabel(event)}
          </p>
          <p className="mt-0.5 text-[11px] text-ink-500">{event.actor_type}</p>
        </td>
        <td>
          <Badge tone={outcomeTone(event.outcome)}>{event.outcome}</Badge>
        </td>
        <td className="text-right">
          <button
            type="button"
            onClick={onToggle}
            aria-expanded={expanded}
            aria-controls={detailId}
            className="btn btn-ghost btn-sm"
          >
            {expanded ? "Hide" : "Inspect"}
          </button>
        </td>
      </tr>
      {expanded ? (
        <tr id={detailId} className="bg-paper-100/70">
          <td colSpan={6} className="!bg-paper-100/70 !px-5 !py-4">
            <div className="grid gap-5 lg:grid-cols-[minmax(0,0.9fr)_minmax(0,1.1fr)]">
              <div>
                <p className="label">Event payload</p>
                <pre className="max-h-64 overflow-auto rounded-md border border-paper-300 bg-ink-900 p-3 font-mono text-[11px] leading-5 text-paper-100">
                  {JSON.stringify(event.details, null, 2)}
                </pre>
              </div>
              <dl className="space-y-2.5 text-xs">
                <div className="grid grid-cols-[110px_minmax(0,1fr)] gap-3">
                  <dt className="text-ink-500">Event hash</dt>
                  <dd className="break-all font-mono text-ink-700">{event.event_hash}</dd>
                </div>
                <div className="grid grid-cols-[110px_minmax(0,1fr)] gap-3">
                  <dt className="text-ink-500">Previous hash</dt>
                  <dd className="break-all font-mono text-ink-700">{event.prev_hash}</dd>
                </div>
                <div className="grid grid-cols-[110px_minmax(0,1fr)] gap-3">
                  <dt className="text-ink-500">Event ID</dt>
                  <dd className="break-all font-mono text-ink-700">{event.id}</dd>
                </div>
                <div className="grid grid-cols-[110px_minmax(0,1fr)] gap-3">
                  <dt className="text-ink-500">Request ID</dt>
                  <dd className="break-all font-mono text-ink-700">{event.request_id ?? "Not recorded"}</dd>
                </div>
                <div className="grid grid-cols-[110px_minmax(0,1fr)] gap-3">
                  <dt className="text-ink-500">Source IP</dt>
                  <dd className="font-mono text-ink-700">{event.ip_address ?? "Not recorded"}</dd>
                </div>
                <div className="grid grid-cols-[110px_minmax(0,1fr)] gap-3">
                  <dt className="text-ink-500">User agent</dt>
                  <dd className="break-words text-ink-700">{event.user_agent ?? "Not recorded"}</dd>
                </div>
              </dl>
            </div>
          </td>
        </tr>
      ) : null}
    </>
  );
}
