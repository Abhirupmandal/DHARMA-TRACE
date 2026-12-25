from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator, model_validator

from .models import (
    AuditOutcome,
    CaseStatus,
    KeyStatus,
    MembershipStatus,
    Role,
    TenantStatus,
    UserStatus,
)
from .security.rbac import ASSIGNABLE_ROLES

TENANT_SLUG_PATTERN = r"^[a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])$"


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", from_attributes=True)


class TenantOut(StrictModel):
    id: uuid.UUID
    slug: str
    name: str
    jurisdiction: str
    status: TenantStatus
    created_at: datetime


class UserOut(StrictModel):
    id: uuid.UUID
    email: str
    full_name: str
    status: UserStatus
    mfa_enabled: bool
    last_login_at: datetime | None
    created_at: datetime


class MemberOut(StrictModel):
    user_id: uuid.UUID
    email: str
    full_name: str
    role: Role
    status: MembershipStatus
    mfa_enabled: bool
    user_status: UserStatus
    created_at: datetime
    updated_at: datetime


class SessionOut(StrictModel):
    id: uuid.UUID
    amr: list[str]
    ip_address: str | None
    user_agent: str | None
    created_at: datetime
    last_used_at: datetime
    expires_at: datetime
    revoked_at: datetime | None
    current: bool = False


class RegisterOrganizationRequest(StrictModel):
    organization_name: str = Field(min_length=2, max_length=200)
    tenant_slug: str = Field(pattern=TENANT_SLUG_PATTERN)
    jurisdiction: str = Field(pattern=r"^[A-Z]{2}$")
    full_name: str = Field(min_length=2, max_length=200)
    email: EmailStr
    password: str = Field(min_length=1, max_length=256)

    @field_validator("organization_name", "full_name")
    @classmethod
    def strip_names(cls, value: str) -> str:
        cleaned = " ".join(value.split())
        if len(cleaned) < 2:
            raise ValueError("Must contain at least 2 characters")
        return cleaned


class LoginRequest(StrictModel):
    tenant_slug: str = Field(pattern=TENANT_SLUG_PATTERN)
    email: EmailStr
    password: str = Field(min_length=1, max_length=256)


class MfaVerifyRequest(StrictModel):
    challenge_token: str = Field(min_length=20, max_length=4096)
    code: str = Field(min_length=6, max_length=32)


class TokenResponse(StrictModel):
    mfa_required: Literal[False] = False
    access_token: str
    token_type: Literal["bearer"] = "bearer"
    expires_in: int
    csrf_token: str
    user: UserOut
    tenant: TenantOut
    role: Role
    permissions: list[str]


class MfaRequiredResponse(StrictModel):
    mfa_required: Literal[True] = True
    challenge_token: str
    expires_in: int


LoginResponse = TokenResponse | MfaRequiredResponse


class MeResponse(StrictModel):
    user: UserOut
    tenant: TenantOut
    role: Role
    permissions: list[str]
    session: SessionOut


class MfaEnrollResponse(StrictModel):
    secret: str
    provisioning_uri: str


class MfaCodeRequest(StrictModel):
    code: str = Field(min_length=6, max_length=32)


class MfaActivateResponse(StrictModel):
    mfa_enabled: Literal[True] = True
    recovery_codes: list[str]


class MfaDisableRequest(StrictModel):
    password: str = Field(min_length=1, max_length=256)
    code: str = Field(min_length=6, max_length=32)


class MessageResponse(StrictModel):
    message: str


class InvitationCreateRequest(StrictModel):
    email: EmailStr
    role: Role

    @field_validator("role")
    @classmethod
    def role_is_assignable(cls, value: Role) -> Role:
        if value not in ASSIGNABLE_ROLES:
            raise ValueError("This role cannot be assigned by invitation")
        return value


class InvitationOut(StrictModel):
    id: uuid.UUID
    email: str
    role: Role
    expires_at: datetime
    accepted_at: datetime | None
    revoked_at: datetime | None
    created_at: datetime


class InvitationCreatedOut(InvitationOut):
    invite_token: str = Field(description="Returned once. Deliver it to the invitee over a trusted channel.")


class AcceptInvitationRequest(StrictModel):
    token: str = Field(min_length=20, max_length=512)
    full_name: str | None = Field(default=None, max_length=200)
    password: str = Field(min_length=1, max_length=256)


class AcceptInvitationResponse(StrictModel):
    accepted: Literal[True] = True
    tenant_slug: str
    requires_login: Literal[True] = True


class MemberUpdateRequest(StrictModel):
    role: Role | None = None
    status: MembershipStatus | None = None

    @field_validator("role")
    @classmethod
    def role_is_assignable(cls, value: Role | None) -> Role | None:
        if value is not None and value not in ASSIGNABLE_ROLES:
            raise ValueError("This role cannot be assigned in Phase 1")
        return value

    @model_validator(mode="after")
    def at_least_one_change(self) -> MemberUpdateRequest:
        if self.role is None and self.status is None:
            raise ValueError("Provide at least one of role or status")
        return self


class TenantKeyOut(StrictModel):
    version: int
    algorithm: str
    kek_id: str
    status: KeyStatus
    created_at: datetime
    retired_at: datetime | None


class AuditEventOut(StrictModel):
    id: uuid.UUID
    sequence: int
    actor_user_id: uuid.UUID | None
    actor_type: str
    action: str
    resource_type: str
    resource_id: str | None
    outcome: AuditOutcome
    ip_address: str | None
    user_agent: str | None
    request_id: str | None
    details: dict[str, Any]
    occurred_at: datetime
    prev_hash: str
    event_hash: str


class AuditListResponse(StrictModel):
    items: list[AuditEventOut]
    has_more: bool


class AuditVerifyResponse(StrictModel):
    valid: bool
    checked_events: int
    first_invalid_sequence: int | None
    head_sequence: int
    computed_last_hash: str | None


class OverviewResponse(StrictModel):
    tenant: TenantOut
    role: Role
    member_counts: dict[str, int]
    active_sessions: int
    audit_events: int
    current_key: TenantKeyOut
    mfa_adopted_members: int
    pending_invitations: int
    platform_phase: str


class HealthResponse(StrictModel):
    status: Literal["ok", "degraded"]
    service: str
    version: str
    checks: dict[str, str] = Field(default_factory=dict)




class EvidenceIngestRequest(StrictModel):
    title: str = Field(min_length=1, max_length=200)
    content_type: str = Field(min_length=1, max_length=120)
    handling_classification: str | None = Field(default=None, max_length=64)
    case_reference: str | None = Field(default=None, max_length=120)
    metadata: dict[str, Any] = Field(default_factory=dict)


class EvidenceRecordOut(StrictModel):
    id: uuid.UUID
    tenant_id: uuid.UUID
    title: str
    content_type: str
    size_bytes: int
    sha256_digest: str
    storage_uri: str
    storage_key_version: int
    original_preserved: bool
    status: str
    handling_classification: str | None
    case_reference: str | None
    metadata: dict[str, Any] = Field(validation_alias="metadata_json")
    created_by_user_id: uuid.UUID | None
    created_at: datetime
    updated_at: datetime


class EvidenceIngestResponse(StrictModel):
    evidence: EvidenceRecordOut
    custody_event_id: uuid.UUID


class EvidenceVerifyResponse(StrictModel):
    evidence_id: uuid.UUID
    digest_matches: bool
    stored_digest: str
    computed_digest: str | None
    original_preserved: bool
    failure_reason: str | None = None
    custody_event_id: uuid.UUID
    verified_at: datetime


class EvidenceExportRequest(StrictModel):
    password: str = Field(min_length=1, max_length=256)
    mfa_code: str = Field(min_length=6, max_length=32)
    reason: str | None = Field(default=None, max_length=500)

    @field_validator("reason")
    @classmethod
    def clean_reason(cls, value: str | None) -> str | None:
        return _clean_optional_text(value)


class EvidenceListResponse(StrictModel):
    items: list[EvidenceRecordOut]
    has_more: bool


class CustodyEventOut(StrictModel):
    id: uuid.UUID
    tenant_id: uuid.UUID
    evidence_id: uuid.UUID
    sequence: int
    event_type: str
    actor_user_id: uuid.UUID | None
    occurred_at: datetime
    details: dict[str, Any]
    prev_hash: str
    event_hash: str


class CustodyListResponse(StrictModel):
    items: list[CustodyEventOut]


class CustodyVerifyResponse(StrictModel):
    valid: bool
    checked_events: int
    first_invalid_sequence: int | None
    head_sequence: int
    computed_last_hash: str | None


CASE_NUMBER_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._-]{1,58}$"


def _clean_title(value: str | None) -> str:
    cleaned = " ".join((value or "").split())
    if not cleaned:
        raise ValueError("Must not be blank")
    return cleaned


def _clean_optional_text(value: str | None) -> str | None:
    if value is None:
        return None
    cleaned = value.strip()
    return cleaned or None


class CaseCreateRequest(StrictModel):
    case_number: str = Field(pattern=CASE_NUMBER_PATTERN)
    title: str = Field(min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=4000)
    classification: str | None = Field(default=None, max_length=64)

    _strip_title = field_validator("title")(_clean_title)
    _strip_optional = field_validator("description", "classification")(_clean_optional_text)


class CaseUpdateRequest(StrictModel):
    title: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=4000)
    classification: str | None = Field(default=None, max_length=64)
    status: CaseStatus | None = None

    _strip_title = field_validator("title")(_clean_title)
    _strip_optional = field_validator("description", "classification")(_clean_optional_text)

    @model_validator(mode="after")
    def at_least_one_change(self) -> CaseUpdateRequest:
        if not self.model_fields_set:
            raise ValueError("Provide at least one of title, description, classification or status")
        return self


class CaseOut(StrictModel):
    id: uuid.UUID
    tenant_id: uuid.UUID
    case_number: str
    title: str
    description: str | None
    classification: str | None
    status: CaseStatus
    created_by_user_id: uuid.UUID | None
    closed_at: datetime | None
    created_at: datetime
    updated_at: datetime
    evidence_count: int = 0


class CaseListResponse(StrictModel):
    items: list[CaseOut]
    has_more: bool


class CaseEvidenceLinkRequest(StrictModel):
    evidence_id: uuid.UUID
    note: str | None = Field(default=None, max_length=500)

    _strip_note = field_validator("note")(_clean_optional_text)


class CaseEvidenceLinkOut(StrictModel):
    id: uuid.UUID
    case_id: uuid.UUID
    evidence_id: uuid.UUID
    linked_by_user_id: uuid.UUID | None
    linked_at: datetime
    note: str | None
    evidence: EvidenceRecordOut


class CaseEvidenceListResponse(StrictModel):
    items: list[CaseEvidenceLinkOut]


class CaseTimelineItemOut(StrictModel):
    occurred_at: datetime
    source: Literal["case", "custody"]
    event_type: str
    evidence_id: uuid.UUID | None
    evidence_title: str | None
    actor_user_id: uuid.UUID | None
    sequence: int | None
    details: dict[str, Any]
    prev_hash: str | None
    event_hash: str | None


class CaseTimelineResponse(StrictModel):
    case_id: uuid.UUID
    generated_at: datetime
    evidence_count: int
    case_event_count: int
    custody_event_count: int
    items: list[CaseTimelineItemOut]


class CheckpointAuditAnchor(StrictModel):
    sequence: int
    hash: str


class CheckpointCustodyAnchor(StrictModel):
    evidence_id: uuid.UUID
    sequence: int
    hash: str


class CheckpointDocumentOut(StrictModel):
    version: int
    sequence: int
    checkpoint_id: uuid.UUID
    tenant_id: uuid.UUID
    created_at: datetime
    previous_checkpoint_hash: str | None
    audit: CheckpointAuditAnchor
    custody_evidence_count: int
    custody_heads_digest: str
    custody_heads: list[CheckpointCustodyAnchor]
    signing_key_id: str
    checkpoint_hash: str
    signature: str


class CheckpointListResponse(StrictModel):
    items: list[CheckpointDocumentOut]


class CheckpointIssueOut(StrictModel):
    code: str
    checkpoint_sequence: int | None
    evidence_id: uuid.UUID | None
    detail: str


class CheckpointVerifyResponse(StrictModel):
    valid: bool
    checkpoint_count: int
    latest_checkpoint_sequence: int | None
    latest_checkpoint_hash: str | None
    generated_at: datetime
    issues: list[CheckpointIssueOut]


class IntegrityAlertOut(StrictModel):
    id: uuid.UUID
    tenant_id: uuid.UUID
    code: str
    severity: str
    summary: str
    details: dict[str, Any]
    recipient_user_ids: list[uuid.UUID]
    recipient_emails: list[str]
    delivery: dict[str, Any]
    occurrences: int
    created_at: datetime
    last_seen_at: datetime
    resolved_at: datetime | None


class IntegrityAlertListResponse(StrictModel):
    items: list[IntegrityAlertOut]
    has_more: bool


class CaseIntegrityEvidenceOut(StrictModel):
    evidence_id: uuid.UUID
    title: str
    content_type: str
    sha256_digest: str
    size_bytes: int
    original_preserved: bool
    digest_matches: bool
    computed_digest: str | None
    failure_reason: str | None
    verified_at: datetime
    custody_event_id: uuid.UUID | None
    custody_valid: bool
    custody_checked_events: int
    custody_head_sequence: int
    custody_head_hash: str | None
    custody_first_invalid_sequence: int | None


class CaseIntegrityReportOut(StrictModel):
    report_version: int
    case_id: uuid.UUID
    case_number: str
    case_title: str
    case_status: CaseStatus
    generated_at: datetime
    generated_by_user_id: uuid.UUID | None
    valid: bool
    evidence_count: int
    verified_count: int
    failed_count: int
    evidence: list[CaseIntegrityEvidenceOut]
    report_hash: str
