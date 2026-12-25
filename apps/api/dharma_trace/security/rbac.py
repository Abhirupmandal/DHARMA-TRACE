from __future__ import annotations

from enum import StrEnum

from ..models import Role


class Permission(StrEnum):
    TENANT_READ = "tenant.read"
    TENANT_UPDATE = "tenant.update"
    KEY_ROTATE = "tenant.key.rotate"
    MEMBER_READ = "member.read"
    MEMBER_INVITE = "member.invite"
    MEMBER_UPDATE = "member.update"
    AUDIT_READ = "audit.read"
    AUDIT_VERIFY = "audit.verify"
    INTEGRITY_ALERT_READ = "integrity.alert.read"
    EVIDENCE_READ = "evidence.read"
    EVIDENCE_INGEST = "evidence.ingest"
    EVIDENCE_VERIFY = "evidence.verify"
    EVIDENCE_EXPORT = "evidence.export"
    CASE_READ = "case.read"
    CASE_MANAGE = "case.manage"


ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    Role.OWNER: frozenset(Permission),
    Role.ADMIN: frozenset(
        {
            Permission.TENANT_READ,
            Permission.MEMBER_READ,
            Permission.MEMBER_INVITE,
            Permission.MEMBER_UPDATE,
            Permission.AUDIT_READ,
            Permission.AUDIT_VERIFY,
            Permission.EVIDENCE_READ,
            Permission.EVIDENCE_INGEST,
            Permission.EVIDENCE_VERIFY,
            Permission.EVIDENCE_EXPORT,
            Permission.CASE_READ,
            Permission.CASE_MANAGE,
        }
    ),
    Role.ANALYST: frozenset(
        {
            Permission.TENANT_READ,
            Permission.MEMBER_READ,
            Permission.EVIDENCE_READ,
            Permission.EVIDENCE_INGEST,
            Permission.CASE_READ,
            Permission.CASE_MANAGE,
        }
    ),
    Role.REVIEWER: frozenset(
        {
            Permission.TENANT_READ,
            Permission.MEMBER_READ,
            Permission.EVIDENCE_READ,
            Permission.EVIDENCE_VERIFY,
            Permission.CASE_READ,
        }
    ),
    Role.AUDITOR: frozenset(
        {
            Permission.TENANT_READ,
            Permission.MEMBER_READ,
            Permission.AUDIT_READ,
            Permission.AUDIT_VERIFY,
            Permission.INTEGRITY_ALERT_READ,
            Permission.EVIDENCE_READ,
            Permission.EVIDENCE_VERIFY,
            Permission.EVIDENCE_EXPORT,
            Permission.CASE_READ,
        }
    ),
}

ASSIGNABLE_ROLES: tuple[Role, ...] = (
    Role.ADMIN,
    Role.ANALYST,
    Role.REVIEWER,
    Role.AUDITOR,
)

ROLE_LABELS: dict[Role, str] = {
    Role.OWNER: "Organisation owner",
    Role.ADMIN: "Administrator",
    Role.ANALYST: "Analyst",
    Role.REVIEWER: "Reviewer",
    Role.AUDITOR: "Auditor",
}


def permissions_for(role: Role) -> list[str]:
    return sorted(permission.value for permission in ROLE_PERMISSIONS[role])


def has_permission(role: Role, permission: Permission) -> bool:
    return permission in ROLE_PERMISSIONS.get(role, frozenset())
