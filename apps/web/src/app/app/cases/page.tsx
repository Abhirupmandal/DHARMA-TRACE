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
import { apiFetch } from "@/lib/api";
import { eventLabel, formatDateTime, formatDetails, shortId } from "@/lib/format";
import type {
  CaseEvidenceLink,
  CaseEvidenceList,
  CaseIntegrityReport,
  CaseList,
  CaseRecord,
  CaseStatus,
  CaseTimeline,
  CaseTimelineItem,
  EvidenceList,
  EvidenceRecord,
} from "@/lib/types";

const CASE_STATUS_LABELS: Record<CaseStatus, string> = {
  open: "Open",
  under_review: "Under review",
  closed: "Closed",
};

const CASE_STATUS_OPTIONS: CaseStatus[] = ["open", "under_review", "closed"];

function statusTone(status: CaseStatus): "green" | "amber" | "neutral" {
  if (status === "open") return "green";
  if (status === "under_review") return "amber";
  return "neutral";
}

function TimelineItem({ item }: { item: CaseTimelineItem }) {
  const isCustody = item.source === "custody";
  return (
    <li className="relative">
      <span
        aria-hidden="true"
        className={`absolute -left-[35px] top-3 flex h-7 w-7 items-center justify-center rounded-full border-2 text-[10px] font-semibold ${
          isCustody
            ? "border-teal-100 bg-teal-50 text-teal-700"
            : "border-paper-300 bg-paper-100 text-ink-600"
        }`}
      >
        {isCustody ? item.sequence : "•"}
      </span>
      <div className="rounded-md border border-paper-300 bg-paper-50 p-3">
        <div className="flex flex-wrap items-center gap-2">
          <Badge tone={isCustody ? "teal" : "neutral"}>{isCustody ? "Custody" : "Case"}</Badge>
          <Badge tone={item.event_type === "status_changed" ? "amber" : "neutral"}>
            {eventLabel(item.event_type)}
          </Badge>
          {isCustody && item.sequence !== null ? <Badge tone="neutral">#{item.sequence}</Badge> : null}
          <span className="text-xs text-ink-600">{formatDateTime(item.occurred_at)}</span>
          {item.actor_user_id ? (
            <span className="font-mono text-[10px] text-ink-500">
              actor {shortId(item.actor_user_id, 12)}
            </span>
          ) : null}
        </div>
        {item.evidence_title || item.evidence_id ? (
          <p className="mt-2 text-xs text-ink-700">
            {item.evidence_title ?? "Removed evidence"}
            {item.evidence_id ? (
              <span className="ml-2 font-mono text-[10px] text-ink-500">{shortId(item.evidence_id, 12)}</span>
            ) : null}
          </p>
        ) : null}
        <p className="mt-2 break-words text-xs text-ink-700">{formatDetails(item.details)}</p>
        {item.prev_hash || item.event_hash ? (
          <dl className="mt-2 grid gap-2 text-[11px] lg:grid-cols-2">
            <div>
              <dt className="font-semibold uppercase tracking-wide text-ink-500">Previous hash</dt>
              <dd className="break-all font-mono text-ink-700">{item.prev_hash ?? "—"}</dd>
            </div>
            <div>
              <dt className="font-semibold uppercase tracking-wide text-ink-500">Event hash</dt>
              <dd className="break-all font-mono text-ink-700">{item.event_hash ?? "—"}</dd>
            </div>
          </dl>
        ) : null}
      </div>
    </li>
  );
}

export default function CasesPage() {
  const { me } = useSession();
  const canManage = me?.permissions.includes("case.manage") ?? false;
  const canVerify = me?.permissions.includes("evidence.verify") ?? false;

  const [cases, setCases] = useState<CaseRecord[]>([]);
  const [casesLoading, setCasesLoading] = useState(true);
  const [casesError, setCasesError] = useState<unknown>(null);

  const [selectedCaseId, setSelectedCaseId] = useState<string | null>(null);
  const selectedRef = useRef<string | null>(null);

  const [linked, setLinked] = useState<CaseEvidenceLink[]>([]);
  const [linkedLoading, setLinkedLoading] = useState(false);
  const [linkedError, setLinkedError] = useState<unknown>(null);

  const [timeline, setTimeline] = useState<CaseTimeline | null>(null);
  const [timelineLoading, setTimelineLoading] = useState(false);
  const [timelineError, setTimelineError] = useState<unknown>(null);

  const [integrityReport, setIntegrityReport] = useState<CaseIntegrityReport | null>(null);
  const [integrityBusy, setIntegrityBusy] = useState(false);
  const [integrityError, setIntegrityError] = useState<unknown>(null);

  const [evidenceOptions, setEvidenceOptions] = useState<EvidenceRecord[]>([]);
  const [evidenceOptionsLoading, setEvidenceOptionsLoading] = useState(false);
  const [evidenceOptionsError, setEvidenceOptionsError] = useState<unknown>(null);

  const [caseNumber, setCaseNumber] = useState("");
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [classification, setClassification] = useState("");
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState<unknown>(null);
  const [createNotice, setCreateNotice] = useState<string | null>(null);

  const [statusBusy, setStatusBusy] = useState(false);
  const [manageError, setManageError] = useState<unknown>(null);
  const [manageMessage, setManageMessage] = useState<string | null>(null);

  const [linkEvidenceId, setLinkEvidenceId] = useState("");
  const [linkNote, setLinkNote] = useState("");
  const [linking, setLinking] = useState(false);
  const [unlinkingId, setUnlinkingId] = useState<string | null>(null);

  const loadLinked = useCallback(async (caseId: string) => {
    setLinkedLoading(true);
    setLinkedError(null);
    try {
      const data = await apiFetch<CaseEvidenceList>(`/cases/${caseId}/evidence`);
      if (selectedRef.current === caseId) setLinked(data.items);
    } catch (caught) {
      if (selectedRef.current === caseId) setLinkedError(caught);
    } finally {
      if (selectedRef.current === caseId) setLinkedLoading(false);
    }
  }, []);

  const loadTimeline = useCallback(async (caseId: string) => {
    setTimelineLoading(true);
    setTimelineError(null);
    try {
      const data = await apiFetch<CaseTimeline>(`/cases/${caseId}/timeline`);
      if (selectedRef.current === caseId) setTimeline(data);
    } catch (caught) {
      if (selectedRef.current === caseId) setTimelineError(caught);
    } finally {
      if (selectedRef.current === caseId) setTimelineLoading(false);
    }
  }, []);

  const selectCase = useCallback(
    (caseId: string | null) => {
      selectedRef.current = caseId;
      setSelectedCaseId(caseId);
      setLinked([]);
      setLinkedError(null);
      setTimeline(null);
      setTimelineError(null);
      setIntegrityReport(null);
      setIntegrityError(null);
      setManageError(null);
      setManageMessage(null);
      setLinkEvidenceId("");
      setLinkNote("");
      if (caseId) {
        void loadLinked(caseId);
        void loadTimeline(caseId);
      }
    },
    [loadLinked, loadTimeline],
  );

  const loadCases = useCallback(
    async (preferredId?: string) => {
      setCasesLoading(true);
      setCasesError(null);
      try {
        const data = await apiFetch<CaseList>("/cases?limit=200");
        setCases(data.items);
        const current = selectedRef.current;
        const next =
          preferredId && data.items.some((item) => item.id === preferredId)
            ? preferredId
            : current && data.items.some((item) => item.id === current)
              ? current
              : (data.items[0]?.id ?? null);
        if (next !== current) {
          selectCase(next);
        } else if (next) {
          void loadLinked(next);
          void loadTimeline(next);
        }
      } catch (caught) {
        setCasesError(caught);
      } finally {
        setCasesLoading(false);
      }
    },
    [loadLinked, loadTimeline, selectCase],
  );

  const loadEvidenceOptions = useCallback(async () => {
    setEvidenceOptionsLoading(true);
    setEvidenceOptionsError(null);
    try {
      const data = await apiFetch<EvidenceList>("/evidence?limit=200");
      setEvidenceOptions(data.items);
    } catch (caught) {
      setEvidenceOptionsError(caught);
    } finally {
      setEvidenceOptionsLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadCases();
  }, [loadCases]);

  useEffect(() => {
    if (!canManage) return;
    void loadEvidenceOptions();
  }, [canManage, loadEvidenceOptions]);

  const selectedCase = useMemo(
    () => cases.find((item) => item.id === selectedCaseId) ?? null,
    [cases, selectedCaseId],
  );

  const linkedEvidenceIds = useMemo(
    () => new Set(linked.map((item) => item.evidence_id)),
    [linked],
  );

  const availableEvidence = useMemo(
    () => evidenceOptions.filter((record) => !linkedEvidenceIds.has(record.id)),
    [evidenceOptions, linkedEvidenceIds],
  );

  if (!me) return null;

  async function handleCreateCase(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (creating) return;
    setCreateError(null);
    setCreateNotice(null);
    if (!caseNumber.trim()) {
      setCreateError(new Error("Enter a case number."));
      return;
    }
    if (!title.trim()) {
      setCreateError(new Error("Enter a case title."));
      return;
    }
    const body: Record<string, string> = {
      case_number: caseNumber.trim(),
      title: title.trim(),
    };
    if (description.trim()) body.description = description.trim();
    if (classification.trim()) body.classification = classification.trim();

    setCreating(true);
    try {
      const created = await apiFetch<CaseRecord>("/cases", { method: "POST", body });
      setCaseNumber("");
      setTitle("");
      setDescription("");
      setClassification("");
      setCreateNotice(`Case ${created.case_number} was created.`);
      await loadCases(created.id);
    } catch (caught) {
      setCreateError(caught);
    } finally {
      setCreating(false);
    }
  }

  async function changeStatus(nextStatus: CaseStatus) {
    if (!selectedCase || nextStatus === selectedCase.status || statusBusy) return;
    setStatusBusy(true);
    setManageError(null);
    setManageMessage(null);
    try {
      const updated = await apiFetch<CaseRecord>(`/cases/${selectedCase.id}`, {
        method: "PATCH",
        body: { status: nextStatus },
      });
      setCases((current) => current.map((item) => (item.id === updated.id ? updated : item)));
      setManageMessage(`Case status changed to ${CASE_STATUS_LABELS[updated.status]}.`);
      void loadTimeline(updated.id);
    } catch (caught) {
      setManageError(caught);
    } finally {
      setStatusBusy(false);
    }
  }

  async function handleLinkEvidence(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedCaseId || linking) return;
    setManageError(null);
    setManageMessage(null);
    if (!linkEvidenceId) {
      setManageError(new Error("Choose an evidence record to link."));
      return;
    }
    const body: { evidence_id: string; note?: string } = { evidence_id: linkEvidenceId };
    if (linkNote.trim()) body.note = linkNote.trim();

    setLinking(true);
    try {
      const link = await apiFetch<CaseEvidenceLink>(`/cases/${selectedCaseId}/evidence`, {
        method: "POST",
        body,
      });
      setLinkEvidenceId("");
      setLinkNote("");
      setManageMessage(`Linked "${link.evidence.title}" to this case.`);
      await loadCases(selectedCaseId);
    } catch (caught) {
      setManageError(caught);
    } finally {
      setLinking(false);
    }
  }

  async function handleUnlinkEvidence(link: CaseEvidenceLink) {
    if (!selectedCaseId || unlinkingId) return;
    setUnlinkingId(link.evidence_id);
    setManageError(null);
    setManageMessage(null);
    try {
      await apiFetch<void>(`/cases/${selectedCaseId}/evidence/${link.evidence_id}`, {
        method: "DELETE",
      });
      setManageMessage(`Unlinked "${link.evidence.title}" from this case.`);
      await loadCases(selectedCaseId);
    } catch (caught) {
      setManageError(caught);
    } finally {
      setUnlinkingId(null);
    }
  }

  async function handleIntegrityCheck() {
    if (!selectedCaseId || integrityBusy) return;
    const caseId = selectedCaseId;
    setIntegrityBusy(true);
    setIntegrityError(null);
    try {
      const report = await apiFetch<CaseIntegrityReport>(`/cases/${caseId}/integrity-check`, {
        method: "POST",
      });
      if (selectedRef.current !== caseId) return;
      setIntegrityReport(report);
      void loadLinked(caseId);
      void loadTimeline(caseId);
    } catch (caught) {
      if (selectedRef.current === caseId) setIntegrityError(caught);
    } finally {
      setIntegrityBusy(false);
    }
  }

  function downloadIntegrityReport() {
    if (!integrityReport) return;
    const blob = new Blob([JSON.stringify(integrityReport, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `${integrityReport.case_number}-integrity-report.json`;
    anchor.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="space-y-7">
      <PageHeader
        eyebrow="Case management"
        title="Cases"
        description="Group evidence records under a case and view a timeline built from case activity and linked evidence custody events. Cases never copy or change evidence originals."
        actions={
          <>
            <Badge tone="green">{cases.length} case{cases.length === 1 ? "" : "s"}</Badge>
            <button
              type="button"
              onClick={() => void loadCases()}
              className="btn btn-secondary btn-sm"
              disabled={casesLoading}
            >
              {casesLoading ? <Spinner /> : null}
              Refresh
            </button>
          </>
        }
      />

      {canManage ? (
        <section className="card p-6" aria-labelledby="create-case-heading">
          <div className="max-w-2xl">
            <p className="eyebrow">Open a case</p>
            <h2 id="create-case-heading" className="mt-2 font-serif text-2xl font-semibold text-ink">
              Create a case
            </h2>
            <p className="mt-2 text-sm leading-6 text-ink-600">
              New cases start as open. Case numbers are unique in this workspace. Changes are written to the case
              timeline and audit trail.
            </p>
          </div>

          <form onSubmit={handleCreateCase} className="mt-5 space-y-4" noValidate>
            <div className="grid gap-4 md:grid-cols-2">
              <div>
                <label htmlFor="case-number" className="label">
                  Case number
                </label>
                <input
                  id="case-number"
                  type="text"
                  value={caseNumber}
                  onChange={(event) => setCaseNumber(event.target.value)}
                  className="input font-mono text-xs"
                  placeholder="CASE-2026-001"
                  maxLength={60}
                  disabled={creating}
                  required
                />
              </div>
              <div>
                <label htmlFor="case-title" className="label">
                  Title
                </label>
                <input
                  id="case-title"
                  type="text"
                  value={title}
                  onChange={(event) => setTitle(event.target.value)}
                  className="input"
                  placeholder="Synthetic phishing enquiry"
                  maxLength={200}
                  disabled={creating}
                  required
                />
              </div>
              <div>
                <label htmlFor="case-classification" className="label">
                  Classification <span className="font-normal normal-case tracking-normal text-ink-500">(optional)</span>
                </label>
                <input
                  id="case-classification"
                  type="text"
                  value={classification}
                  onChange={(event) => setClassification(event.target.value)}
                  className="input"
                  placeholder="confidential"
                  maxLength={64}
                  disabled={creating}
                />
              </div>
              <div className="md:col-span-2">
                <label htmlFor="case-description" className="label">
                  Description <span className="font-normal normal-case tracking-normal text-ink-500">(optional)</span>
                </label>
                <textarea
                  id="case-description"
                  value={description}
                  onChange={(event) => setDescription(event.target.value)}
                  className="input min-h-[84px]"
                  placeholder="Short summary of the enquiry. Do not paste evidence content."
                  maxLength={4000}
                  disabled={creating}
                />
              </div>
            </div>

            <button type="submit" className="btn btn-primary" disabled={creating}>
              {creating ? <Spinner /> : null}
              {creating ? "Creating…" : "Create case"}
            </button>
          </form>

          <div className="mt-4 space-y-3">
            {createError ? (
              <Notice tone="red" title="Case could not be created">
                <p>{errorMessage(createError)}</p>
              </Notice>
            ) : null}
            {createNotice ? <Notice tone="green">{createNotice}</Notice> : null}
          </div>
        </section>
      ) : (
        <Notice tone="neutral" title="Read-only case view">
          Your role can view cases, linked evidence and timelines but cannot create, update, link or unlink. An owner,
          administrator or analyst can make changes.
        </Notice>
      )}

      {casesError && cases.length === 0 ? <ErrorState error={casesError} onRetry={() => void loadCases()} /> : null}
      {casesError && cases.length > 0 ? <Notice tone="red">{errorMessage(casesError)}</Notice> : null}
      {casesLoading && cases.length === 0 ? <LoadingBlock label="Loading cases" /> : null}
      {!casesLoading && !casesError && cases.length === 0 ? (
        <EmptyState
          title="No cases yet"
          description={
            canManage
              ? "Create the first case above, then link evidence records to build its timeline."
              : "No cases exist in this workspace yet. An owner, administrator or analyst can create one."
          }
        />
      ) : null}

      {cases.length > 0 ? (
        <div className="grid gap-5 xl:grid-cols-[0.8fr_1.2fr]">
          <section aria-labelledby="case-list-heading" className="space-y-3">
            <div>
              <p className="eyebrow">Register</p>
              <h2 id="case-list-heading" className="mt-1 font-serif text-2xl font-semibold text-ink">
                Workspace cases
              </h2>
            </div>
            <div className="card overflow-hidden">
              <ul className="divide-y divide-paper-200">
                {cases.map((item) => {
                  const selected = item.id === selectedCaseId;
                  return (
                    <li key={item.id} className={selected ? "bg-paper-100/70" : undefined}>
                      <button
                        type="button"
                        onClick={() => selectCase(item.id)}
                        aria-pressed={selected}
                        className="flex w-full flex-col gap-2 px-4 py-3.5 text-left transition-colors hover:bg-paper-100/60"
                      >
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono text-[11px] font-semibold text-ink-600">{item.case_number}</span>
                          <Badge tone={statusTone(item.status)}>{CASE_STATUS_LABELS[item.status]}</Badge>
                          {item.classification ? <Badge tone="teal">{item.classification}</Badge> : null}
                        </div>
                        <p className="font-semibold text-ink">{item.title}</p>
                        <div className="flex flex-wrap items-center gap-2 text-[11px] text-ink-500">
                          <span>
                            {item.evidence_count} linked evidence record{item.evidence_count === 1 ? "" : "s"}
                          </span>
                          <span aria-hidden="true">·</span>
                          <span>Updated {formatDateTime(item.updated_at)}</span>
                        </div>
                      </button>
                    </li>
                  );
                })}
              </ul>
              <div className="flex items-center justify-between gap-2 border-t border-paper-200 bg-paper-100/60 px-4 py-2.5 text-[11px] text-ink-500">
                <span>Newest cases first. This view shows up to 200 cases.</span>
                <span className="font-mono uppercase tracking-[0.1em]">Tenant scoped</span>
              </div>
            </div>
          </section>

          <div className="min-w-0 space-y-5">
            {!selectedCase ? (
              <div className="card p-8 text-center text-sm text-ink-500">Select a case to view its evidence and timeline.</div>
            ) : (
              <>
                <section className="card p-6" aria-labelledby="case-detail-heading">
                  <div className="flex flex-wrap items-start justify-between gap-4">
                    <div className="min-w-0">
                      <p className="eyebrow">{selectedCase.case_number}</p>
                      <h2 id="case-detail-heading" className="mt-1 font-serif text-2xl font-semibold text-ink">
                        {selectedCase.title}
                      </h2>
                      <div className="mt-2 flex flex-wrap items-center gap-2">
                        <Badge tone={statusTone(selectedCase.status)}>
                          {CASE_STATUS_LABELS[selectedCase.status]}
                        </Badge>
                        {selectedCase.classification ? (
                          <Badge tone="teal">{selectedCase.classification}</Badge>
                        ) : null}
                        <span className="text-xs text-ink-500">
                          Opened {formatDateTime(selectedCase.created_at)}
                        </span>
                        {selectedCase.closed_at ? (
                          <span className="text-xs text-ink-500">
                            Closed {formatDateTime(selectedCase.closed_at)}
                          </span>
                        ) : null}
                      </div>
                    </div>
                    {canManage ? (
                      <div className="flex items-center gap-2">
                        <label htmlFor="case-status" className="sr-only">
                          Case status
                        </label>
                        <select
                          id="case-status"
                          value={selectedCase.status}
                          onChange={(event) => void changeStatus(event.target.value as CaseStatus)}
                          className="input w-auto py-1.5 text-xs"
                          disabled={statusBusy}
                        >
                          {CASE_STATUS_OPTIONS.map((status) => (
                            <option key={status} value={status}>
                              {CASE_STATUS_LABELS[status]}
                            </option>
                          ))}
                        </select>
                        {statusBusy ? <Spinner /> : null}
                      </div>
                    ) : null}
                  </div>

                  {selectedCase.description ? (
                    <p className="mt-4 whitespace-pre-line text-sm leading-6 text-ink-700">
                      {selectedCase.description}
                    </p>
                  ) : null}

                  <p className="mt-4 break-all border-t border-paper-200 pt-4 font-mono text-[11px] text-ink-500">
                    Case ID {selectedCase.id}
                  </p>

                  {manageError ? (
                    <div className="mt-4">
                      <Notice tone="red">{errorMessage(manageError)}</Notice>
                    </div>
                  ) : null}
                  {manageMessage ? (
                    <div className="mt-4">
                      <Notice tone="green">{manageMessage}</Notice>
                    </div>
                  ) : null}
                </section>

                <section className="card p-6" aria-labelledby="case-evidence-heading">
                  <div>
                    <p className="eyebrow">Evidence links</p>
                    <h2 id="case-evidence-heading" className="mt-1 font-serif text-xl font-semibold text-ink">
                      Linked evidence
                    </h2>
                  </div>

                  {linkedError ? (
                    <div className="mt-4">
                      <ErrorState
                        error={linkedError}
                        onRetry={() => {
                          if (selectedCaseId) void loadLinked(selectedCaseId);
                        }}
                      />
                    </div>
                  ) : null}
                  {linkedLoading && linked.length === 0 ? (
                    <div className="mt-4">
                      <LoadingBlock label="Loading linked evidence" />
                    </div>
                  ) : null}
                  {!linkedLoading && !linkedError && linked.length === 0 ? (
                    <p className="mt-4 text-sm text-ink-500">No evidence is linked to this case yet.</p>
                  ) : null}

                  {linked.length > 0 ? (
                    <ul className="mt-4 divide-y divide-paper-200 rounded-md border border-paper-300">
                      {linked.map((link) => (
                        <li key={link.id} className="flex flex-col gap-3 p-4 sm:flex-row sm:items-start sm:justify-between">
                          <div className="min-w-0">
                            <p className="font-semibold text-ink">{link.evidence.title}</p>
                            <p className="mt-0.5 break-all font-mono text-[10px] text-ink-500">
                              {link.evidence.id} · {link.evidence.content_type}
                            </p>
                            <div className="mt-1.5 flex flex-wrap items-center gap-2">
                              {link.evidence.original_preserved ? (
                                <Badge tone="green">Preserved</Badge>
                              ) : (
                                <Badge tone="red">Not preserved</Badge>
                              )}
                              <span className="font-mono text-[11px] text-ink-600" title={link.evidence.sha256_digest}>
                                SHA-256 {shortId(link.evidence.sha256_digest, 16)}
                              </span>
                              <span className="text-[11px] text-ink-500">
                                Linked {formatDateTime(link.linked_at)}
                              </span>
                            </div>
                            {link.note ? <p className="mt-2 text-xs text-ink-700">{link.note}</p> : null}
                          </div>
                          {canManage ? (
                            <button
                              type="button"
                              className="btn btn-secondary btn-sm shrink-0"
                              disabled={unlinkingId === link.evidence_id}
                              onClick={() => void handleUnlinkEvidence(link)}
                            >
                              {unlinkingId === link.evidence_id ? <Spinner /> : null}
                              {unlinkingId === link.evidence_id ? "Unlinking…" : "Unlink"}
                            </button>
                          ) : null}
                        </li>
                      ))}
                    </ul>
                  ) : null}

                  {canManage ? (
                    evidenceOptionsError ? (
                      <div className="mt-4">
                        <ErrorState error={evidenceOptionsError} onRetry={() => void loadEvidenceOptions()} />
                      </div>
                    ) : evidenceOptionsLoading && evidenceOptions.length === 0 ? (
                      <div className="mt-4">
                        <LoadingBlock label="Loading evidence records" />
                      </div>
                    ) : availableEvidence.length > 0 ? (
                      <form onSubmit={handleLinkEvidence} className="mt-5 space-y-4 border-t border-paper-200 pt-5" noValidate>
                        <div>
                          <p className="eyebrow">Add a link</p>
                          <p className="mt-1 text-xs leading-5 text-ink-500">
                            Linking records a case event and an audit event. It does not change the evidence record or
                            its custody chain.
                          </p>
                        </div>
                        <div className="grid gap-4 md:grid-cols-2">
                          <div>
                            <label htmlFor="link-evidence" className="label">
                              Evidence record
                            </label>
                            <select
                              id="link-evidence"
                              value={linkEvidenceId}
                              onChange={(event) => setLinkEvidenceId(event.target.value)}
                              className="input text-xs"
                              disabled={linking}
                            >
                              <option value="">Choose an evidence record</option>
                              {availableEvidence.map((record) => (
                                <option key={record.id} value={record.id}>
                                  {record.title} · {shortId(record.sha256_digest, 12)}
                                </option>
                              ))}
                            </select>
                          </div>
                          <div>
                            <label htmlFor="link-note" className="label">
                              Note <span className="font-normal normal-case tracking-normal text-ink-500">(optional)</span>
                            </label>
                            <input
                              id="link-note"
                              type="text"
                              value={linkNote}
                              onChange={(event) => setLinkNote(event.target.value)}
                              className="input"
                              placeholder="Why this evidence belongs to the case"
                              maxLength={500}
                              disabled={linking}
                            />
                          </div>
                        </div>
                        <button type="submit" className="btn btn-primary btn-sm" disabled={linking}>
                          {linking ? <Spinner /> : null}
                          {linking ? "Linking…" : "Link evidence"}
                        </button>
                      </form>
                    ) : (
                      <p className="mt-5 border-t border-paper-200 pt-5 text-xs leading-5 text-ink-500">
                        {evidenceOptions.length === 0
                          ? "No evidence records exist in this workspace yet. Upload evidence on the Evidence screen first."
                          : "All evidence records in this workspace are already linked to this case."}
                      </p>
                    )
                  ) : null}
                </section>

                <section className="card p-6" aria-labelledby="case-integrity-heading">
                  <div className="flex flex-wrap items-start justify-between gap-4">
                    <div>
                      <p className="eyebrow">Integrity check</p>
                      <h2 id="case-integrity-heading" className="mt-1 font-serif text-xl font-semibold text-ink">
                        Case integrity report
                      </h2>
                      <p className="mt-1 text-xs leading-5 text-ink-500">
                        Re-checks every linked original, verifies each custody chain and returns a dated report with a
                        SHA-256 report hash. Each check appends a verified custody event.
                      </p>
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      {integrityReport ? (
                        <button type="button" className="btn btn-secondary btn-sm" onClick={downloadIntegrityReport}>
                          Download JSON
                        </button>
                      ) : null}
                      {canVerify ? (
                        <button
                          type="button"
                          className="btn btn-primary btn-sm"
                          onClick={() => void handleIntegrityCheck()}
                          disabled={integrityBusy}
                        >
                          {integrityBusy ? <Spinner /> : null}
                          {integrityBusy ? "Checking…" : "Run integrity check"}
                        </button>
                      ) : (
                        <Badge tone="neutral">Needs evidence.verify</Badge>
                      )}
                    </div>
                  </div>

                  {integrityError ? (
                    <div className="mt-4">
                      <Notice tone="red" title="Integrity check failed">
                        <p>{errorMessage(integrityError)}</p>
                      </Notice>
                    </div>
                  ) : null}

                  {integrityReport ? (
                    <div className="mt-4 space-y-4" aria-live="polite">
                      <div className="flex flex-wrap items-center gap-2">
                        <Badge tone={integrityReport.valid ? "green" : "red"}>
                          {integrityReport.valid ? "All checks passed" : "Checks failed"}
                        </Badge>
                        <Badge tone="neutral">{integrityReport.evidence_count} evidence</Badge>
                        <Badge tone="green">{integrityReport.verified_count} verified</Badge>
                        {integrityReport.failed_count > 0 ? (
                          <Badge tone="red">{integrityReport.failed_count} failed</Badge>
                        ) : null}
                        <span className="text-[11px] text-ink-500">
                          Generated {formatDateTime(integrityReport.generated_at)}
                        </span>
                      </div>
                      <div>
                        <p className="text-[11px] font-semibold uppercase tracking-wide text-ink-500">
                          Report hash (SHA-256)
                        </p>
                        <p className="mt-1 break-all font-mono text-[11px] text-ink-700">{integrityReport.report_hash}</p>
                      </div>
                      {integrityReport.evidence.length === 0 ? (
                        <p className="text-sm text-ink-500">This case has no linked evidence to check.</p>
                      ) : (
                        <ul className="divide-y divide-paper-200 rounded-md border border-paper-300">
                          {integrityReport.evidence.map((item) => (
                            <li key={item.evidence_id} className="space-y-2 p-4">
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="font-semibold text-ink">{item.title}</span>
                                <Badge tone={item.digest_matches ? "green" : "red"}>
                                  {item.digest_matches ? "Digest matches" : "Digest mismatch"}
                                </Badge>
                                <Badge tone={item.custody_valid ? "green" : "red"}>
                                  {item.custody_valid ? "Custody chain valid" : "Custody chain invalid"}
                                </Badge>
                                {item.failure_reason ? <Badge tone="red">{item.failure_reason}</Badge> : null}
                              </div>
                              <p className="break-all font-mono text-[10px] text-ink-500">
                                {item.evidence_id} · SHA-256 {item.sha256_digest}
                              </p>
                              <p className="text-[11px] text-ink-600">
                                Custody events checked {item.custody_checked_events} · head #{item.custody_head_sequence} ·{" "}
                                <span className="break-all font-mono">
                                  {item.custody_head_hash ? shortId(item.custody_head_hash, 24) : "—"}
                                </span>{" "}
                                · checked {formatDateTime(item.verified_at)}
                              </p>
                            </li>
                          ))}
                        </ul>
                      )}
                      <p className="text-[11px] leading-5 text-ink-500">
                        This report is also recorded in the audit trail as case.integrity_checked with the same report
                        hash.
                      </p>
                    </div>
                  ) : null}
                </section>

                <section className="card p-6" aria-labelledby="case-timeline-heading">
                  <div>
                    <p className="eyebrow">Reconstructed timeline</p>
                    <h2 id="case-timeline-heading" className="mt-1 font-serif text-xl font-semibold text-ink">
                      Case timeline
                    </h2>
                    <p className="mt-1 text-xs leading-5 text-ink-500">
                      Built on request from case events and custody events of linked evidence. Oldest first.
                    </p>
                  </div>

                  {timeline ? (
                    <div className="mt-3 flex flex-wrap items-center gap-2">
                      <Badge tone="neutral">{timeline.evidence_count} evidence</Badge>
                      <Badge tone="neutral">{timeline.case_event_count} case events</Badge>
                      <Badge tone="teal">{timeline.custody_event_count} custody events</Badge>
                      <span className="text-[11px] text-ink-500">
                        Built {formatDateTime(timeline.generated_at)}
                      </span>
                    </div>
                  ) : null}

                  {timelineError ? (
                    <div className="mt-4">
                      <ErrorState
                        error={timelineError}
                        onRetry={() => {
                          if (selectedCaseId) void loadTimeline(selectedCaseId);
                        }}
                      />
                    </div>
                  ) : null}
                  {timelineLoading && !timeline ? (
                    <div className="mt-4">
                      <LoadingBlock label="Building case timeline" />
                    </div>
                  ) : null}
                  {!timelineLoading && !timelineError && timeline && timeline.items.length === 0 ? (
                    <div className="mt-4">
                      <EmptyState
                        title="No timeline events"
                        description="This case has no recorded case or custody events yet."
                      />
                    </div>
                  ) : null}

                  {timeline && timeline.items.length > 0 ? (
                    <ol
                      className="relative mt-4 ml-3 space-y-3 border-l-2 border-paper-300 pl-6"
                      aria-label="Case timeline"
                    >
                      {timeline.items.map((item, index) => (
                        <TimelineItem
                          key={`${item.source}-${item.event_type}-${item.sequence ?? item.occurred_at}-${index}`}
                          item={item}
                        />
                      ))}
                    </ol>
                  ) : null}
                </section>
              </>
            )}
          </div>
        </div>
      ) : null}
    </div>
  );
}
