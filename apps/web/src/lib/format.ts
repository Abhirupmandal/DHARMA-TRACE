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

export function humanAction(action: string): string {
  return action
    .split(".")
    .map((part) => part.replace(/_/g, " "))
    .join(" · ");
}
