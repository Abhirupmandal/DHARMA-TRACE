import type { Role } from "./types";

export const ROLE_LABELS: Record<Role, string> = {
  owner: "Organisation owner",
  admin: "Administrator",
  analyst: "Analyst",
  reviewer: "Reviewer",
  auditor: "Auditor",
};

export const ROLE_DESCRIPTIONS: Record<Role, string> = {
  owner: "Full control, including encryption-key rotation.",
  admin: "Manages people, invitations and audit access. Cannot change the owner.",
  analyst: "Reads workspace membership. Investigation tools arrive in Phase 2.",
  reviewer: "Reads workspace membership. Human review tools arrive in Phase 5.",
  auditor: "Reads and verifies the tamper-evident audit trail.",
};

export const ASSIGNABLE_ROLES: Role[] = ["admin", "analyst", "reviewer", "auditor"];

export function formatDateTime(value: string | null | undefined): string {
  if (!value) return "Not recorded";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return `${new Intl.DateTimeFormat("en-GB", {
    day: "2-digit",
    month: "short",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    timeZone: "UTC",
  }).format(date)} UTC`;
}

export function shortId(value: string | null | undefined, length = 8): string {
  if (!value) return "—";
  return value.length > length ? `${value.slice(0, length)}…` : value;
}

const EVENT_LABELS: Record<string, string> = {
  case_created: "Case created",
  case_updated: "Case updated",
  status_changed: "Status changed",
  evidence_linked: "Evidence linked",
  evidence_unlinked: "Evidence unlinked",
  ingested: "Ingested",
  accessed: "Accessed",
  verified: "Verified",
  exported: "Exported",
  transferred: "Transferred",
};

export function eventLabel(eventType: string): string {
  return EVENT_LABELS[eventType] ?? eventType;
}

export function formatDetails(details: Record<string, unknown>): string {
  const entries = Object.entries(details);
  if (entries.length === 0) return "—";
  return entries
    .map(([key, value]) => `${key}: ${typeof value === "string" ? value : JSON.stringify(value)}`)
    .join(" · ");
}

export function humanAction(action: string): string {
  return action
    .split(".")
    .map((part) => part.replace(/_/g, " "))
    .join(" · ");
}
