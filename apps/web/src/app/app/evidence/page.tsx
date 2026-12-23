"use client";

import { Fragment, useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from "react";

import { useSession } from "@/components/SessionProvider";
import {
  Badge,
  EmptyState,
  ErrorState,
  LoadingBlock,
  Notice,
  PageHeader,
  Spinner,
  errorMessage,
} from "@/components/ui";
import { ApiError, apiFetch } from "@/lib/api";
import { ROLE_LABELS, formatDateTime, shortId } from "@/lib/format";
import type {
  CustodyEvent,
  CustodyList,
  CustodyVerifyResponse,
  EvidenceIngestResponse,
  EvidenceList,
  EvidenceRecord,
  EvidenceVerifyResponse,
} from "@/lib/types";

const FAILURE_REASONS: Record<string, string> = {
  object_missing: "The stored original object is missing.",
  object_tampered: "The stored bytes failed the storage manifest check.",
  decrypt_failed: "The stored object could not be decrypted.",
  digest_mismatch: "The decrypted bytes do not match the recorded SHA-256 digest.",
  original_not_preserved: "The record no longer marks the original as preserved.",
};

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
}

function failureDetail(error: unknown): string {
  if (error instanceof ApiError) {
    return error.status > 0 ? `${error.code} · HTTP ${error.status}` : error.code;
  }
  return "";
}

function failureReasonLabel(reason: string | null): string {
  if (!reason) return "The original failed its integrity check.";
  return FAILURE_REASONS[reason] ?? `The original failed its integrity check (${reason}).`;
}

const CUSTODY_EVENT_LABELS: Record<string, string> = {
  ingested: "Ingested",
  accessed: "Accessed",
  verified: "Verified",
  exported: "Exported",
  transferred: "Transferred",
};

function custodyEventLabel(eventType: string): string {
  return CUSTODY_EVENT_LABELS[eventType] ?? eventType;
}

function formatDetails(details: Record<string, unknown>): string {
  const entries = Object.entries(details);
  if (entries.length === 0) return "—";
  return entries
    .map(([key, value]) => {
      const rendered = typeof value === "string" ? value : JSON.stringify(value);
      return `${key}: ${rendered}`;
    })
    .join(" · ");
}

function withoutKey<T>(record: Record<string, T>, key: string): Record<string, T> {
  if (!(key in record)) return record;
  const next = { ...record };
  delete next[key];
  return next;
}

function EvidenceVerifyBanner({ result }: { result: EvidenceVerifyResponse }) {
  return (
    <div
      className={`rounded-md border p-4 text-sm leading-6 ${
        result.digest_matches
          ? "border-signal-green/25 bg-signal-green/10 text-signal-green"
          : "border-signal-red/30 bg-signal-red/10 text-signal-red"
      }`}
      role="status"
    >
      <p className="font-semibold">
        {result.digest_matches ? "Evidence integrity verified" : "Evidence integrity check failed"}
      </p>
      <p className="mt-1">
        {result.digest_matches
          ? "The stored original was decrypted, its SHA-256 digest matched the recorded digest and the original remains preserved."
          : failureReasonLabel(result.failure_reason)}
      </p>
      <dl className="mt-3 grid gap-2 text-xs lg:grid-cols-2">
        <div>
          <dt className="font-semibold uppercase tracking-wide opacity-80">Stored digest</dt>
          <dd className="break-all font-mono">{result.stored_digest}</dd>
        </div>
        <div>
          <dt className="font-semibold uppercase tracking-wide opacity-80">Computed digest</dt>
          <dd className="break-all font-mono">{result.computed_digest ?? "Not available"}</dd>
        </div>
        <div>
          <dt className="font-semibold uppercase tracking-wide opacity-80">Verified at</dt>
          <dd>{formatDateTime(result.verified_at)}</dd>
        </div>
        <div>
          <dt className="font-semibold uppercase tracking-wide opacity-80">Custody event</dt>
          <dd className="break-all font-mono">{result.custody_event_id}</dd>
        </div>
      </dl>
      {!result.digest_matches ? (
        <p className="mt-3 text-xs font-semibold">
          Treat this original as untrusted. The failed verification is recorded in the custody chain and audit trail.
        </p>
      ) : null}
    </div>
  );
}

interface CustodyChainPanelProps {
  record: EvidenceRecord;
  chain: CustodyEvent[] | undefined;
  loading: boolean;
  error: unknown;
  verifying: boolean;
  verifyResult: CustodyVerifyResponse | undefined;
  verifyError: unknown;
  canVerify: boolean;
  onReload: () => void;
  onVerify: () => void;
}

function CustodyChainPanel({
  record,
  chain,
  loading,
  error,
  verifying,
  verifyResult,
  verifyError,
  canVerify,
  onReload,
  onVerify,
}: CustodyChainPanelProps) {
  const broken = verifyResult !== undefined && !verifyResult.valid;
  const firstInvalid = broken ? verifyResult.first_invalid_sequence : null;
  const missingNode =
    broken && firstInvalid !== null && chain !== undefined && firstInvalid > chain.length;
  const eventCount = chain?.length ?? 0;

  function markerClasses(sequence: number): string {
    if (!verifyResult) return "border-paper-400 bg-paper-100 text-ink-600";
    if (verifyResult.valid) return "border-signal-green bg-signal-green text-white";
    if (firstInvalid !== null && sequence === firstInvalid) {
      return "border-signal-red bg-signal-red text-white";
    }
    if (firstInvalid !== null && sequence > firstInvalid) {
      return "border-amber-500 bg-amber-50 text-amber-700";
    }
    return "border-signal-green bg-signal-green text-white";
  }

  return (
    <tr className="bg-paper-100/40">
      <td colSpan={7} className="px-4 py-4">
        <div className="space-y-4">
          <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
            <div>
              <p className="eyebrow">Custody timeline</p>
              <p className="mt-1 text-sm text-ink-700">
                Ordered custody events for <span className="font-semibold">{record.title}</span>. Each event
                hash covers the previous event hash, starting from a zero hash.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {verifyResult ? (
                <Badge tone={verifyResult.valid ? "green" : "red"}>
                  {verifyResult.valid ? "Chain verified" : "Chain broken"}
                </Badge>
              ) : (
                <Badge tone="neutral">Not verified</Badge>
              )}
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                disabled={loading}
                onClick={onReload}
              >
                {loading ? <Spinner /> : null}
                Reload events
              </button>
              {canVerify ? (
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  disabled={verifying}
                  onClick={onVerify}
                >
                  {verifying ? <Spinner /> : null}
                  {verifying ? "Verifying…" : "Verify chain"}
                </button>
              ) : (
                <span className="self-center text-xs text-ink-500">
                  Chain verification requires evidence.verify
                </span>
              )}
            </div>
          </div>

          {verifyError ? <ErrorState error={verifyError} onRetry={onVerify} /> : null}

          {verifyResult?.valid ? (
            <div
              className="rounded-md border border-signal-green/25 bg-signal-green/10 p-4 text-sm leading-6 text-signal-green"
              role="status"
            >
              <p className="font-semibold">Custody chain verified</p>
              <p className="mt-1">
                Recomputed {verifyResult.checked_events} event
                {verifyResult.checked_events === 1 ? "" : "s"} and matched the stored head at sequence #
                {verifyResult.head_sequence}.
              </p>
              {verifyResult.computed_last_hash ? (
                <p className="mt-2 break-all font-mono text-[11px]">
                  Last computed hash: {verifyResult.computed_last_hash}
                </p>
              ) : null}
            </div>
          ) : null}

          {broken && verifyResult ? (
            <div
              className="rounded-md border border-signal-red/30 bg-signal-red/10 p-4 text-sm leading-6 text-signal-red"
              role="alert"
            >
              <p className="font-semibold">Custody chain broken</p>
              <p className="mt-1">
                The stored custody events do not match their recomputed hashes or the recorded chain head.
                Treat this evidence record as untrusted and investigate before relying on it.
              </p>
              <dl className="mt-3 grid gap-2 text-xs sm:grid-cols-2 lg:grid-cols-4">
                <div>
                  <dt className="font-semibold uppercase tracking-wide opacity-80">First invalid sequence</dt>
                  <dd className="font-mono">#{firstInvalid ?? "?"}</dd>
                </div>
                <div>
                  <dt className="font-semibold uppercase tracking-wide opacity-80">Events passing check</dt>
                  <dd className="font-mono">
                    {verifyResult.checked_events} of {eventCount}
                  </dd>
                </div>
                <div>
                  <dt className="font-semibold uppercase tracking-wide opacity-80">Recorded head sequence</dt>
                  <dd className="font-mono">#{verifyResult.head_sequence}</dd>
                </div>
                <div>
                  <dt className="font-semibold uppercase tracking-wide opacity-80">Events returned</dt>
                  <dd className="font-mono">{eventCount}</dd>
                </div>
              </dl>
              {verifyResult.computed_last_hash ? (
                <p className="mt-3 break-all font-mono text-[11px]">
                  Last valid computed hash: {verifyResult.computed_last_hash}
                </p>
              ) : null}
              <p className="mt-3 text-xs font-semibold">
                Do not use this chain as proof of custody until the break is investigated.
              </p>
            </div>
          ) : null}

          {error ? <ErrorState error={error} onRetry={onReload} /> : null}
          {loading && !chain ? <LoadingBlock label="Loading custody events" /> : null}
          {!loading && !error && chain && chain.length === 0 ? (
            <EmptyState
              title="No custody events"
              description="This evidence record has no custody events recorded yet."
            />
          ) : null}
          {chain && chain.length > 0 ? (
            <ol className="relative ml-2 space-y-3 border-l-2 border-paper-300 pl-5" aria-label="Custody timeline">
              {chain.map((event) => {
                const isBrokenEvent = broken && firstInvalid === event.sequence;
                const isAfterBreak = broken && firstInvalid !== null && event.sequence > firstInvalid;
                return (
                  <li key={event.id} className="relative">
                    <span
                      aria-hidden="true"
                      className={`absolute -left-[31px] top-3 flex h-6 w-6 items-center justify-center rounded-full border-2 text-[10px] font-semibold ${markerClasses(event.sequence)}`}
                    >
                      {event.sequence}
                    </span>
                    <div
                      className={`rounded-md border p-3 ${
                        isBrokenEvent
                          ? "border-signal-red/50 bg-signal-red/5"
                          : "border-paper-300 bg-paper-50"
                      }`}
                    >
                      <div className="flex flex-wrap items-center gap-2">
                        <Badge tone="neutral">#{event.sequence}</Badge>
                        <Badge tone={event.event_type === "verified" ? "green" : "teal"}>
                          {custodyEventLabel(event.event_type)}
                        </Badge>
                        {isBrokenEvent ? <Badge tone="red">Chain breaks here</Badge> : null}
                        {isAfterBreak ? <Badge tone="amber">Not verified</Badge> : null}
                        <span className="text-xs text-ink-600">{formatDateTime(event.occurred_at)}</span>
                        {event.actor_user_id ? (
                          <span className="font-mono text-[10px] text-ink-500">
                            actor {shortId(event.actor_user_id, 12)}
                          </span>
                        ) : null}
                      </div>
                      <p className="mt-2 break-words text-xs text-ink-700">{formatDetails(event.details)}</p>
                      <dl className="mt-2 grid gap-2 text-[11px] lg:grid-cols-2">
                        <div>
                          <dt className="font-semibold uppercase tracking-wide text-ink-500">Previous hash</dt>
                          <dd className="break-all font-mono text-ink-700">{event.prev_hash}</dd>
                        </div>
                        <div>
                          <dt className="font-semibold uppercase tracking-wide text-ink-500">Event hash</dt>
                          <dd className="break-all font-mono text-ink-700">{event.event_hash}</dd>
                        </div>
                      </dl>
                    </div>
                  </li>
                );
              })}
              {missingNode && firstInvalid !== null ? (
                <li className="relative">
                  <span
                    aria-hidden="true"
                    className="absolute -left-[31px] top-3 flex h-6 w-6 items-center justify-center rounded-full border-2 border-signal-red bg-signal-red text-[10px] font-semibold text-white"
                  >
                    !
                  </span>
                  <div className="rounded-md border border-signal-red/40 bg-signal-red/5 p-3">
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge tone="red">Chain breaks here</Badge>
                      <span className="text-xs font-semibold text-signal-red">
                        Expected event #{firstInvalid}
                      </span>
                    </div>
                    <p className="mt-2 text-xs leading-5 text-ink-700">
                      {firstInvalid === verifyResult?.head_sequence
                        ? `The stored chain head is at sequence #${verifyResult?.head_sequence}, but only ${eventCount} event${eventCount === 1 ? "" : "s"} ${eventCount === 1 ? "exists" : "exist"}. A trailing custody event may be missing.`
                        : `The stored chain head does not match the recomputed hash after ${eventCount} event${eventCount === 1 ? "" : "s"}.`}
                    </p>
                  </div>
                </li>
              ) : null}
            </ol>
          ) : null}
        </div>
      </td>
    </tr>
  );
}

export default function EvidencePage() {
  const { me } = useSession();
  const canRead = me?.permissions.includes("evidence.read") ?? false;
  const canIngest = me?.permissions.includes("evidence.ingest") ?? false;
  const canVerify = me?.permissions.includes("evidence.verify") ?? false;

  const [records, setRecords] = useState<EvidenceRecord[]>([]);
  const [hasMore, setHasMore] = useState(false);
  const [loading, setLoading] = useState(true);
  const [listError, setListError] = useState<unknown>(null);

  const fileInputRef = useRef<HTMLInputElement>(null);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [title, setTitle] = useState("");
  const [contentType, setContentType] = useState("application/octet-stream");
  const [caseReference, setCaseReference] = useState("");
  const [handlingClassification, setHandlingClassification] = useState("");
  const [uploading, setUploading] = useState(false);
  const [uploadError, setUploadError] = useState<unknown>(null);
  const [uploadResult, setUploadResult] = useState<EvidenceIngestResponse | null>(null);

  const [verifyingId, setVerifyingId] = useState<string | null>(null);
  const [verifyResults, setVerifyResults] = useState<Record<string, EvidenceVerifyResponse>>({});
  const [verifyErrors, setVerifyErrors] = useState<Record<string, unknown>>({});
  const [lastVerifiedId, setLastVerifiedId] = useState<string | null>(null);
  const [lastVerifyErrorId, setLastVerifyErrorId] = useState<string | null>(null);

  const [custodyOpenId, setCustodyOpenId] = useState<string | null>(null);
  const [custodyEvents, setCustodyEvents] = useState<Record<string, CustodyEvent[]>>({});
  const [custodyLoadingId, setCustodyLoadingId] = useState<string | null>(null);
  const [custodyErrors, setCustodyErrors] = useState<Record<string, unknown>>({});
  const [custodyVerifyingId, setCustodyVerifyingId] = useState<string | null>(null);
  const [custodyVerifyResults, setCustodyVerifyResults] = useState<Record<string, CustodyVerifyResponse>>({});
  const [custodyVerifyErrors, setCustodyVerifyErrors] = useState<Record<string, unknown>>({});

  const loadEvidence = useCallback(async () => {
    if (!canRead) return;
    setLoading(true);
    setListError(null);
    try {
      const data = await apiFetch<EvidenceList>("/evidence?limit=200");
      setRecords(data.items);
      setHasMore(data.has_more);
    } catch (caught) {
      setListError(caught);
    } finally {
      setLoading(false);
    }
  }, [canRead]);

  useEffect(() => {
    void loadEvidence();
  }, [loadEvidence]);

  const lastVerified = lastVerifiedId ? verifyResults[lastVerifiedId] : undefined;
  const lastVerifyError = lastVerifyErrorId ? verifyErrors[lastVerifyErrorId] : undefined;
  const verifiedCount = useMemo(
    () => records.filter((record) => verifyResults[record.id]?.digest_matches).length,
    [records, verifyResults],
  );
  const failedCount = useMemo(
    () => records.filter((record) => verifyResults[record.id] && !verifyResults[record.id].digest_matches).length,
    [records, verifyResults],
  );

  if (!me) return null;

  if (!canRead) {
    return (
      <div className="space-y-7">
        <PageHeader
          eyebrow="Evidence"
          title="Evidence originals"
          description="Upload encrypted evidence originals, list their metadata and verify stored SHA-256 integrity."
        />
        <div className="card p-8">
          <p className="eyebrow">Access limited</p>
          <h2 className="mt-2 font-serif text-2xl font-semibold text-ink">Your role does not include evidence access</h2>
          <p className="mt-2 max-w-xl text-sm leading-6 text-ink-600">
            You are signed in as {ROLE_LABELS[me.role]}. Listing evidence requires the{" "}
            <span className="font-mono text-xs">evidence.read</span> permission. The API enforces the same rule.
          </p>
        </div>
      </div>
    );
  }

  function handleFileChange(file: File | null) {
    setSelectedFile(file);
    setUploadError(null);
    if (!file) return;
    if (!title.trim()) setTitle(file.name);
    if (file.type) setContentType(file.type);
  }

  async function handleUpload(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (uploading) return;
    setUploadError(null);
    setUploadResult(null);
    if (!selectedFile) {
      setUploadError(new Error("Choose an evidence file before uploading."));
      return;
    }
    if (!title.trim()) {
      setUploadError(new Error("Enter a title for this evidence record."));
      return;
    }
    if (!contentType.trim()) {
      setUploadError(new Error("Enter the declared content type."));
      return;
    }

    const formData = new FormData();
    formData.append("file", selectedFile);
    formData.append("title", title.trim());
    formData.append("content_type", contentType.trim());
    if (caseReference.trim()) formData.append("case_reference", caseReference.trim());
    if (handlingClassification.trim()) {
      formData.append("handling_classification", handlingClassification.trim());
    }

    setUploading(true);
    try {
      const result = await apiFetch<EvidenceIngestResponse>("/evidence", {
        method: "POST",
        formData,
      });
      setUploadResult(result);
      setSelectedFile(null);
      setTitle("");
      setContentType("application/octet-stream");
      setCaseReference("");
      setHandlingClassification("");
      if (fileInputRef.current) fileInputRef.current.value = "";
      await loadEvidence();
    } catch (caught) {
      setUploadError(caught);
    } finally {
      setUploading(false);
    }
  }

  async function verifyEvidence(record: EvidenceRecord) {
    if (verifyingId === record.id) return;
    setVerifyingId(record.id);
    setVerifyErrors((current) => withoutKey(current, record.id));
    setLastVerifyErrorId(null);
    try {
      const result = await apiFetch<EvidenceVerifyResponse>(`/evidence/${record.id}/verify`, {
        method: "POST",
      });
      setVerifyResults((current) => ({ ...current, [record.id]: result }));
      setLastVerifiedId(record.id);
      if (custodyOpenId === record.id) void loadCustody(record.id);
    } catch (caught) {
      setVerifyResults((current) => withoutKey(current, record.id));
      setVerifyErrors((current) => ({ ...current, [record.id]: caught }));
      setLastVerifyErrorId(record.id);
    } finally {
      setVerifyingId(null);
    }
  }

  async function loadCustody(evidenceId: string) {
    setCustodyLoadingId(evidenceId);
    setCustodyErrors((current) => withoutKey(current, evidenceId));
    try {
      const data = await apiFetch<CustodyList>(`/evidence/${evidenceId}/custody`);
      setCustodyEvents((current) => ({ ...current, [evidenceId]: data.items }));
    } catch (caught) {
      setCustodyErrors((current) => ({ ...current, [evidenceId]: caught }));
    } finally {
      setCustodyLoadingId((current) => (current === evidenceId ? null : current));
    }
  }

  function toggleCustody(record: EvidenceRecord) {
    if (custodyOpenId === record.id) {
      setCustodyOpenId(null);
      return;
    }
    setCustodyOpenId(record.id);
    void loadCustody(record.id);
  }

  async function verifyCustody(record: EvidenceRecord) {
    if (custodyVerifyingId === record.id) return;
    setCustodyVerifyingId(record.id);
    setCustodyVerifyErrors((current) => withoutKey(current, record.id));
    try {
      const result = await apiFetch<CustodyVerifyResponse>(`/evidence/${record.id}/custody/verify`);
      setCustodyVerifyResults((current) => ({ ...current, [record.id]: result }));
    } catch (caught) {
      setCustodyVerifyResults((current) => withoutKey(current, record.id));
      setCustodyVerifyErrors((current) => ({ ...current, [record.id]: caught }));
    } finally {
      setCustodyVerifyingId((current) => (current === record.id ? null : current));
    }
  }

  return (
    <div className="space-y-7">
      <PageHeader
        eyebrow="Evidence integrity"
        title="Evidence"
        description="Upload evidence originals, keep their metadata in the workspace and re-check the stored SHA-256 digest at any time. File bytes are encrypted at rest and are never returned here."
        actions={
          <>
            {verifiedCount > 0 ? <Badge tone="green">{verifiedCount} verified</Badge> : null}
            {failedCount > 0 ? <Badge tone="red">{failedCount} failed</Badge> : null}
            <Badge tone="neutral">{records.length} recorded</Badge>
            <button
              type="button"
              onClick={() => void loadEvidence()}
              className="btn btn-secondary btn-sm"
              disabled={loading}
            >
              {loading ? <Spinner /> : null}
              Refresh
            </button>
          </>
        }
      />

      {canIngest ? (
        <section className="card p-6" aria-labelledby="evidence-upload-heading">
          <div className="max-w-2xl">
            <p className="eyebrow">Add an original</p>
            <h2 id="evidence-upload-heading" className="mt-2 font-serif text-2xl font-semibold text-ink">
              Upload evidence
            </h2>
            <p className="mt-2 text-sm leading-6 text-ink-600">
              The server computes SHA-256 over the uploaded bytes, encrypts the file with this workspace key and
              records an ingest custody event. The original cannot be overwritten. Duplicate content in this workspace
              is rejected.
            </p>
          </div>

          <form onSubmit={handleUpload} className="mt-5 space-y-4" noValidate>
            <div className="grid gap-4 md:grid-cols-2">
              <div>
                <label htmlFor="evidence-file" className="label">
                  Evidence file
                </label>
                <input
                  ref={fileInputRef}
                  id="evidence-file"
                  type="file"
                  onChange={(event) => handleFileChange(event.target.files?.[0] ?? null)}
                  className="input py-1.5 text-xs file:mr-3 file:rounded file:border-0 file:bg-paper-200 file:px-2.5 file:py-1.5 file:text-xs file:font-semibold file:text-ink"
                  disabled={uploading}
                  required
                />
                <p className="mt-1 text-[11px] text-ink-500">
                  {selectedFile
                    ? `${selectedFile.name} · ${formatBytes(selectedFile.size)}`
                    : "Choose a file. Empty files and files over the workspace size limit are rejected."}
                </p>
              </div>
              <div>
                <label htmlFor="evidence-title" className="label">
                  Title
                </label>
                <input
                  id="evidence-title"
                  type="text"
                  value={title}
                  onChange={(event) => setTitle(event.target.value)}
                  className="input"
                  placeholder="Synthetic evidence document"
                  maxLength={200}
                  disabled={uploading}
                  required
                />
              </div>
              <div>
                <label htmlFor="evidence-content-type" className="label">
                  Declared content type
                </label>
                <input
                  id="evidence-content-type"
                  type="text"
                  value={contentType}
                  onChange={(event) => setContentType(event.target.value)}
                  className="input font-mono text-xs"
                  placeholder="application/pdf"
                  maxLength={120}
                  disabled={uploading}
                  required
                />
              </div>
              <div>
                <label htmlFor="evidence-case-reference" className="label">
                  Case reference <span className="font-normal normal-case tracking-normal text-ink-500">(optional)</span>
                </label>
                <input
                  id="evidence-case-reference"
                  type="text"
                  value={caseReference}
                  onChange={(event) => setCaseReference(event.target.value)}
                  className="input"
                  placeholder="CASE-2026-001"
                  maxLength={120}
                  disabled={uploading}
                />
              </div>
              <div className="md:col-span-2">
                <label htmlFor="evidence-classification" className="label">
                  Handling classification{" "}
                  <span className="font-normal normal-case tracking-normal text-ink-500">(optional)</span>
                </label>
                <input
                  id="evidence-classification"
                  type="text"
                  value={handlingClassification}
                  onChange={(event) => setHandlingClassification(event.target.value)}
                  className="input"
                  placeholder="confidential"
                  maxLength={64}
                  disabled={uploading}
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-3">
              <button type="submit" className="btn btn-primary" disabled={uploading}>
                {uploading ? <Spinner /> : null}
                {uploading ? "Uploading and checking…" : "Upload evidence"}
              </button>
              {uploading ? (
                <p className="text-xs text-ink-500">Storing encrypted bytes and re-reading them before metadata is saved.</p>
              ) : null}
            </div>
          </form>

          <div className="mt-4 space-y-3">
            {uploadError ? (
              <Notice tone="red" title="Upload failed">
                <p>{errorMessage(uploadError)}</p>
                {failureDetail(uploadError) ? (
                  <p className="mt-1 font-mono text-[11px]">{failureDetail(uploadError)}</p>
                ) : null}
              </Notice>
            ) : null}
            {uploadResult ? (
              <Notice tone="green" title="Evidence original stored">
                <p>
                  {uploadResult.evidence.title} was stored with SHA-256{" "}
                  <span className="break-all font-mono text-[11px]">{uploadResult.evidence.sha256_digest}</span>.
                </p>
                <p className="mt-1 text-xs">
                  Custody event {shortId(uploadResult.custody_event_id, 12)} is recorded. The file bytes are not shown.
                </p>
              </Notice>
            ) : null}
          </div>
        </section>
      ) : (
        <Notice tone="neutral" title="Read-only evidence view">
          Your role can list evidence but cannot upload it. An owner, administrator or analyst can ingest evidence.
        </Notice>
      )}

      {lastVerifyError ? (
        <div>
          <ErrorState error={lastVerifyError} onRetry={() => {
            const record = records.find((item) => item.id === lastVerifyErrorId);
            if (record) void verifyEvidence(record);
          }} />
        </div>
      ) : null}

      {lastVerified ? <EvidenceVerifyBanner result={lastVerified} /> : null}

      <section className="card overflow-hidden" aria-labelledby="evidence-list-heading">
        <div className="flex flex-col gap-3 border-b border-paper-300 bg-paper-100/50 px-4 py-4 sm:flex-row sm:items-end sm:justify-between sm:px-5">
          <div>
            <p className="eyebrow">Stored originals</p>
            <h2 id="evidence-list-heading" className="mt-1 font-serif text-xl font-semibold text-ink">
              {me.tenant.name}
            </h2>
          </div>
          <p className="text-xs text-ink-500">
            Metadata only. File contents are never returned by this screen.
          </p>
        </div>

        {listError && records.length === 0 ? (
          <div className="p-5">
            <ErrorState error={listError} onRetry={() => void loadEvidence()} />
          </div>
        ) : null}
        {listError && records.length > 0 ? (
          <div className="p-3">
            <Notice tone="red">{errorMessage(listError)}</Notice>
          </div>
        ) : null}
        {loading && records.length === 0 ? (
          <div className="p-5">
            <LoadingBlock label="Loading evidence records" />
          </div>
        ) : null}
        {!loading && !listError && records.length === 0 ? (
          <div className="p-5">
            <EmptyState
              title="No evidence stored yet"
              description={
                canIngest
                  ? "Upload the first evidence original above. The server will hash, encrypt and store it before recording metadata."
                  : "No evidence originals have been ingested into this workspace yet. An owner, administrator or analyst can upload one."
              }
            />
          </div>
        ) : null}

        {records.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="data-table min-w-[840px]">
              <thead>
                <tr>
                  <th scope="col">Evidence</th>
                  <th scope="col">Size</th>
                  <th scope="col">SHA-256</th>
                  <th scope="col">Original</th>
                  <th scope="col">Stored</th>
                  <th scope="col">Integrity</th>
                  <th scope="col" className="text-right">Action</th>
                </tr>
              </thead>
              <tbody>
                {records.map((record) => {
                  const result = verifyResults[record.id];
                  const rowError = verifyErrors[record.id];
                  const isExpanded = lastVerifiedId === record.id || lastVerifyErrorId === record.id;
                  const verifying = verifyingId === record.id;
                  const custodyOpen = custodyOpenId === record.id;
                  const chain = custodyEvents[record.id];
                  const custodyError = custodyErrors[record.id];
                  const custodyLoading = custodyLoadingId === record.id;
                  const custodyVerifying = custodyVerifyingId === record.id;
                  const chainVerify = custodyVerifyResults[record.id];
                  const chainVerifyError = custodyVerifyErrors[record.id];
                  return (
                    <Fragment key={record.id}>
                    <tr className={isExpanded ? "bg-paper-100/50" : undefined}>
                      <td>
                        <p className="font-semibold text-ink">{record.title}</p>
                        <p className="mt-0.5 break-all font-mono text-[10px] text-ink-500">
                          {record.id} · {record.content_type}
                        </p>
                        <div className="mt-1 flex flex-wrap gap-1.5">
                          {record.case_reference ? <Badge tone="neutral">{record.case_reference}</Badge> : null}
                          {record.handling_classification ? (
                            <Badge tone="teal">{record.handling_classification}</Badge>
                          ) : null}
                        </div>
                      </td>
                      <td className="whitespace-nowrap text-xs text-ink-600">{formatBytes(record.size_bytes)}</td>
                      <td>
                        <span className="font-mono text-xs text-ink-700" title={record.sha256_digest}>
                          {shortId(record.sha256_digest, 16)}
                        </span>
                      </td>
                      <td>
                        {record.original_preserved ? (
                          <Badge tone="green">Preserved</Badge>
                        ) : (
                          <Badge tone="red">Not preserved</Badge>
                        )}
                      </td>
                      <td className="whitespace-nowrap text-xs text-ink-500">
                        <p>{formatDateTime(record.created_at)}</p>
                        <p className="mt-0.5 text-[11px]">Key v{record.storage_key_version} · {record.status}</p>
                      </td>
                      <td>
                        {result ? (
                          <div className="space-y-1">
                            <Badge tone={result.digest_matches ? "green" : "red"}>
                              {result.digest_matches ? "Verified" : "Check failed"}
                            </Badge>
                            {!result.digest_matches && result.failure_reason ? (
                              <p className="max-w-[210px] text-[11px] leading-4 text-signal-red">
                                {failureReasonLabel(result.failure_reason)}
                              </p>
                            ) : null}
                          </div>
                        ) : rowError ? (
                          <Badge tone="red">Request failed</Badge>
                        ) : (
                          <span className="text-xs text-ink-500">Not checked</span>
                        )}
                      </td>
                      <td className="text-right">
                        <div className="flex flex-wrap justify-end gap-2">
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            onClick={() => toggleCustody(record)}
                            aria-expanded={custodyOpen}
                          >
                            {custodyOpen ? "Hide timeline" : "Custody timeline"}
                          </button>
                          {canVerify ? (
                            <button
                              type="button"
                              className="btn btn-secondary btn-sm"
                              disabled={verifying}
                              onClick={() => void verifyEvidence(record)}
                            >
                              {verifying ? <Spinner /> : null}
                              {verifying ? "Verifying…" : "Verify"}
                            </button>
                          ) : null}
                        </div>
                        {!canVerify ? <span className="mt-1 block text-xs text-ink-500">Read only</span> : null}
                      </td>
                    </tr>
                    {custodyOpen ? (
                      <CustodyChainPanel
                        record={record}
                        chain={chain}
                        loading={custodyLoading}
                        error={custodyError}
                        verifying={custodyVerifying}
                        verifyResult={chainVerify}
                        verifyError={chainVerifyError}
                        canVerify={canVerify}
                        onReload={() => void loadCustody(record.id)}
                        onVerify={() => void verifyCustody(record)}
                      />
                    ) : null}
                    </Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        ) : null}

        {records.length > 0 ? (
          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-paper-200 bg-paper-100/50 px-4 py-3 text-[11px] text-ink-500 sm:px-5">
            <span>
              Showing {records.length} evidence record{records.length === 1 ? "" : "s"}.
              {hasMore ? " More records exist; this view shows the newest 200." : " End of workspace evidence list."}
            </span>
            <span className="font-mono uppercase tracking-[0.12em]">
              {canVerify ? "Verification records custody and audit events" : "Verification requires evidence.verify"}
            </span>
          </div>
        ) : null}
      </section>
    </div>
  );
}
