export type Role = "owner" | "admin" | "analyst" | "reviewer" | "auditor";

export type MembershipStatus = "active" | "suspended";

export interface Tenant {
  id: string;
  slug: string;
  name: string;
  jurisdiction: string;
  status: "active" | "suspended";
  created_at: string;
}

export interface User {
  id: string;
  email: string;
  full_name: string;
  status: "active" | "disabled";
  mfa_enabled: boolean;
  last_login_at: string | null;
  created_at: string;
}

export interface SessionInfo {
  id: string;
  amr: string[];
  ip_address: string | null;
  user_agent: string | null;
  created_at: string;
  last_used_at: string;
  expires_at: string;
  revoked_at: string | null;
  current: boolean;
}

export interface MeResponse {
  user: User;
  tenant: Tenant;
  role: Role;
  permissions: string[];
  session: SessionInfo;
}

export interface TokenResponse {
  mfa_required: false;
  access_token: string;
  token_type: "bearer";
  expires_in: number;
  csrf_token: string;
  user: User;
  tenant: Tenant;
  role: Role;
  permissions: string[];
}

export interface MfaRequiredResponse {
  mfa_required: true;
  challenge_token: string;
  expires_in: number;
}

export type LoginResponse = TokenResponse | MfaRequiredResponse;

export interface Overview {
  tenant: Tenant;
  role: Role;
  member_counts: { active: number; suspended: number; total: number };
  active_sessions: number;
  audit_events: number;
  current_key: TenantKey;
  mfa_adopted_members: number;
  pending_invitations: number;
  platform_phase: string;
}

export interface Member {
  user_id: string;
  email: string;
  full_name: string;
  role: Role;
  status: MembershipStatus;
  mfa_enabled: boolean;
  user_status: "active" | "disabled";
  created_at: string;
  updated_at: string;
}

export interface InvitationCreated {
  id: string;
  email: string;
  role: Role;
  expires_at: string;
  accepted_at: string | null;
  revoked_at: string | null;
  created_at: string;
  invite_token: string;
}

export interface AuditEvent {
  id: string;
  sequence: number;
  actor_user_id: string | null;
  actor_type: string;
  action: string;
  resource_type: string;
  resource_id: string | null;
  outcome: "success" | "failure" | "denied";
  ip_address: string | null;
  user_agent: string | null;
  request_id: string | null;
  details: Record<string, unknown>;
  occurred_at: string;
  prev_hash: string;
  event_hash: string;
}

export interface AuditList {
  items: AuditEvent[];
  has_more: boolean;
}

export interface AuditVerify {
  valid: boolean;
  checked_events: number;
  first_invalid_sequence: number | null;
  head_sequence: number;
  computed_last_hash: string | null;
}

export interface TenantKey {
  version: number;
  algorithm: string;
  kek_id: string;
  status: "active" | "retired";
  created_at: string;
  retired_at: string | null;
}

export interface MfaEnroll {
  secret: string;
  provisioning_uri: string;
}

export interface MfaActivate {
  mfa_enabled: true;
  recovery_codes: string[];
}

export interface AcceptInvitationResponse {
  accepted: true;
  tenant_slug: string;
  requires_login: true;
}

export interface MessageResponse {
  message: string;
}

export interface EvidenceRecord {
  id: string;
  tenant_id: string;
  title: string;
  content_type: string;
  size_bytes: number;
  sha256_digest: string;
  storage_uri: string;
  storage_key_version: number;
  original_preserved: boolean;
  status: "active" | "archived";
  handling_classification: string | null;
  case_reference: string | null;
  metadata: Record<string, unknown>;
  created_by_user_id: string | null;
  created_at: string;
  updated_at: string;
}

export interface EvidenceIngestResponse {
  evidence: EvidenceRecord;
  custody_event_id: string;
}

export interface EvidenceList {
  items: EvidenceRecord[];
  has_more: boolean;
}

export interface EvidenceVerifyResponse {
  evidence_id: string;
  digest_matches: boolean;
  stored_digest: string;
  computed_digest: string | null;
  original_preserved: boolean;
  failure_reason: string | null;
  custody_event_id: string;
  verified_at: string;
}

export interface CustodyEvent {
  id: string;
  tenant_id: string;
  evidence_id: string;
  sequence: number;
  event_type: string;
  actor_user_id: string | null;
  occurred_at: string;
  details: Record<string, unknown>;
  prev_hash: string;
  event_hash: string;
}

export interface CustodyList {
  items: CustodyEvent[];
}

export interface CustodyVerifyResponse {
  valid: boolean;
  checked_events: number;
  first_invalid_sequence: number | null;
  head_sequence: number;
  computed_last_hash: string | null;
}

export type CaseStatus = "open" | "under_review" | "closed";

export interface CaseRecord {
  id: string;
  tenant_id: string;
  case_number: string;
  title: string;
  description: string | null;
  classification: string | null;
  status: CaseStatus;
  created_by_user_id: string | null;
  closed_at: string | null;
  created_at: string;
  updated_at: string;
  evidence_count: number;
}

export interface CaseList {
  items: CaseRecord[];
  has_more: boolean;
}

export interface CaseEvidenceLink {
  id: string;
  case_id: string;
  evidence_id: string;
  linked_by_user_id: string | null;
  linked_at: string;
  note: string | null;
  evidence: EvidenceRecord;
}

export interface CaseEvidenceList {
  items: CaseEvidenceLink[];
}

export interface CaseTimelineItem {
  occurred_at: string;
  source: "case" | "custody";
  event_type: string;
  evidence_id: string | null;
  evidence_title: string | null;
  actor_user_id: string | null;
  sequence: number | null;
  details: Record<string, unknown>;
  prev_hash: string | null;
  event_hash: string | null;
}

export interface CaseTimeline {
  case_id: string;
  generated_at: string;
  evidence_count: number;
  case_event_count: number;
  custody_event_count: number;
  items: CaseTimelineItem[];
}

export interface CaseIntegrityEvidence {
  evidence_id: string;
  title: string;
  content_type: string;
  sha256_digest: string;
  size_bytes: number;
  original_preserved: boolean;
  digest_matches: boolean;
  computed_digest: string | null;
  failure_reason: string | null;
  verified_at: string;
  custody_event_id: string | null;
  custody_valid: boolean;
  custody_checked_events: number;
  custody_head_sequence: number;
  custody_head_hash: string | null;
  custody_first_invalid_sequence: number | null;
}

export interface CaseIntegrityReport {
  report_version: number;
  case_id: string;
  case_number: string;
  case_title: string;
  case_status: CaseStatus;
  generated_at: string;
  generated_by_user_id: string | null;
  valid: boolean;
  evidence_count: number;
  verified_count: number;
  failed_count: number;
  evidence: CaseIntegrityEvidence[];
  report_hash: string;
}

export interface ApiErrorEnvelope {
  error: {
    code: string;
    message: string;
    details?: unknown;
  };
  request_id?: string;
}
