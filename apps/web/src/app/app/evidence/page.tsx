"use client";

import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from "react";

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
    setVerifyingId(record.id);
    setVerifyErrors((current) => {
      const next = { ...current };
      delete next[record.id];
      return next;
    });
    setLastVerifyErrorId(null);
    try {
      const result = await apiFetch<EvidenceVerifyResponse>(`/evidence/${record.id}/verify`, {
        method: "POST",
      });
      setVerifyResults((current) => ({ ...current, [record.id]: result }));
      setLastVerifiedId(record.id);
    } catch (caught) {
      setVerifyResults((current) => {
        const next = { ...current };
        delete next[record.id];
        return next;
      });
      setVerifyErrors((current) => ({ ...current, [record.id]: caught }));
      setLastVerifyErrorId(record.id);
    } finally {
      setVerifyingId(null);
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

      {lastVerified ? (
        <div
          className={`rounded-md border p-4 text-sm leading-6 ${
            lastVerified.digest_matches
              ? "border-signal-green/25 bg-signal-green/10 text-signal-green"
              : "border-signal-red/30 bg-signal-red/10 text-signal-red"
          }`}
          role="status"
        >
          <p className="font-semibold">
            {lastVerified.digest_matches
              ? "Evidence integrity verified"
              : "Evidence integrity check failed"}
          </p>
          <p className="mt-1">
            {lastVerified.digest_matches
              ? "The stored original was decrypted, its SHA-256 digest matched the recorded digest and the original remains preserved."
              : failureReasonLabel(lastVerified.failure_reason)}
          </p>
          <dl className="mt-3 grid gap-2 text-xs lg:grid-cols-2">
            <div>
              <dt className="font-semibold uppercase tracking-wide opacity-80">Stored digest</dt>
              <dd className="break-all font-mono">{lastVerified.stored_digest}</dd>
            </div>
            <div>
              <dt className="font-semibold uppercase tracking-wide opacity-80">Computed digest</dt>
              <dd className="break-all font-mono">{lastVerified.computed_digest ?? "Not available"}</dd>
            </div>
            <div>
              <dt className="font-semibold uppercase tracking-wide opacity-80">Verified at</dt>
              <dd>{formatDateTime(lastVerified.verified_at)}</dd>
            </div>
            <div>
              <dt className="font-semibold uppercase tracking-wide opacity-80">Custody event</dt>
              <dd className="break-all font-mono">{lastVerified.custody_event_id}</dd>
            </div>
          </dl>
          {!lastVerified.digest_matches ? (
            <p className="mt-3 text-xs font-semibold">
              Treat this original as untrusted. The failed verification is recorded in the custody chain and audit trail.
            </p>
          ) : null}
        </div>
      ) : null}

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
            <table className="data-table min-w-[1080px]">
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
                  return (
                    <tr key={record.id} className={isExpanded ? "bg-paper-100/50" : undefined}>
                      <td>
                        <p className="font-semibold text-ink">{record.title}</p>
                        <p className="mt-0.5 font-mono text-[10px] text-ink-500">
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
                        ) : (
                          <span className="text-xs text-ink-500">Read only</span>
                        )}
                      </td>
                    </tr>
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
