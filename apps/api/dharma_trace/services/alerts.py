from __future__ import annotations

import hashlib
import json
import logging
import smtplib
import ssl
import urllib.request
import uuid
from datetime import UTC, datetime
from email.message import EmailMessage
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import Settings
from ..db import set_tenant_context, utcnow
from ..models import (
    AuditOutcome,
    IntegrityAlert,
    Membership,
    MembershipStatus,
    Role,
    Tenant,
    User,
    UserStatus,
)
from ..schemas import CheckpointVerifyResponse
from .audit import RequestMeta, append_audit_event

logger = logging.getLogger("dharma_trace.alerts")

ALERT_CODE = "checkpoint_verification_failed"
ALERT_SEVERITY = "critical"
ALERT_ROLES = (Role.OWNER, Role.AUDITOR)
_MAX_ISSUES_IN_DETAILS = 50


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def _iso_utc(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat()


def alert_fingerprint(issue_codes: list[str]) -> str:
    return hashlib.sha256(_canonical(sorted(set(issue_codes))).encode("utf-8")).hexdigest()


def _summary(issue_codes: list[str]) -> str:
    text = "Checkpoint verification failed: " + ", ".join(issue_codes)
    return text[:500]


def _alert_recipients(db: Session, tenant_id: uuid.UUID) -> list[User]:
    rows = db.execute(
        select(Membership, User)
        .join(User, User.id == Membership.user_id)
        .where(
            Membership.tenant_id == tenant_id,
            Membership.status == MembershipStatus.ACTIVE,
            Membership.role.in_(ALERT_ROLES),
            User.status == UserStatus.ACTIVE,
        )
        .order_by(User.email.asc())
    ).all()
    return [user for _, user in rows]


def _email_body(tenant: Tenant, alert: IntegrityAlert) -> str:
    lines = [
        f"Workspace: {tenant.name} ({tenant.slug})",
        f"Alert: {alert.summary}",
        f"First seen: {_iso_utc(alert.created_at)}",
        f"Occurrences: {alert.occurrences}",
        "",
        "Issues:",
    ]
    for issue in alert.details.get("issues", []):
        lines.append(f"- {issue.get('code')}: {issue.get('detail')}")
    lines.extend(
        [
            "",
            "Sign in to the workspace and inspect the audit log and checkpoints.",
            "This alert was sent automatically to workspace owners and auditors.",
        ]
    )
    return "\n".join(lines)


def _send_email(settings: Settings, tenant: Tenant, alert: IntegrityAlert, emails: list[str]) -> str:
    if not settings.smtp_host or not settings.smtp_from or not emails:
        return "skipped"
    message = EmailMessage()
    message["Subject"] = f"[DHARMA TRACE] Checkpoint verification failed for {tenant.slug}"
    message["From"] = settings.smtp_from
    message["To"] = ", ".join(emails)
    message.set_content(_email_body(tenant, alert))
    try:
        with smtplib.SMTP(
            settings.smtp_host,
            settings.smtp_port,
            timeout=settings.alert_timeout_seconds,
        ) as server:
            if settings.smtp_starttls:
                server.starttls(context=ssl.create_default_context())
            if settings.smtp_username and settings.smtp_password is not None:
                server.login(
                    settings.smtp_username, settings.smtp_password.get_secret_value()
                )
            server.send_message(message)
    except Exception:
        logger.warning("integrity_alert_email_failed alert_id=%s", alert.id)
        return "failed"
    return "sent"


def _send_webhook(settings: Settings, tenant: Tenant, alert: IntegrityAlert) -> str:
    if not settings.alert_webhook_url:
        return "skipped"
    payload = {
        "event": "integrity_alert",
        "alert_id": str(alert.id),
        "tenant_id": str(alert.tenant_id),
        "tenant_slug": tenant.slug,
        "code": alert.code,
        "severity": alert.severity,
        "summary": alert.summary,
        "occurrences": alert.occurrences,
        "details": alert.details,
        "created_at": _iso_utc(alert.created_at),
        "last_seen_at": _iso_utc(alert.last_seen_at),
    }
    request = urllib.request.Request(
        settings.alert_webhook_url,
        data=_canonical(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "User-Agent": "dharma-trace-checkpoint-job",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=settings.alert_timeout_seconds) as response:
            response.read(1024)
    except Exception:
        logger.warning("integrity_alert_webhook_failed alert_id=%s", alert.id)
        return "failed"
    return "sent"


def raise_checkpoint_alert(
    db: Session,
    settings: Settings,
    *,
    tenant_id: uuid.UUID,
    verification: CheckpointVerifyResponse,
    meta: RequestMeta | None = None,
) -> IntegrityAlert:
    """Create or update an open integrity alert for a failed verification.

    Recipients are the active workspace owners and auditors. Each failure
    appends an audit event and tries the configured email and webhook channels.
    Delivery problems never discard the stored alert.
    """

    set_tenant_context(db, tenant_id)
    tenant = db.get(Tenant, tenant_id)
    if tenant is None:
        raise RuntimeError("Tenant not found for integrity alert")
    now = utcnow()
    codes = sorted({issue.code for issue in verification.issues})
    fingerprint = alert_fingerprint(codes)
    details = {
        "issue_codes": codes,
        "issue_count": len(verification.issues),
        "issues": [
            issue.model_dump(mode="json")
            for issue in verification.issues[:_MAX_ISSUES_IN_DETAILS]
        ],
        "checkpoint_count": verification.checkpoint_count,
        "latest_checkpoint_sequence": verification.latest_checkpoint_sequence,
        "latest_checkpoint_hash": verification.latest_checkpoint_hash,
        "generated_at": _iso_utc(verification.generated_at),
    }
    recipients = _alert_recipients(db, tenant_id)
    user_ids = [str(user.id) for user in recipients]
    emails = [user.email for user in recipients]

    alert = db.scalar(
        select(IntegrityAlert)
        .where(
            IntegrityAlert.tenant_id == tenant_id,
            IntegrityAlert.code == ALERT_CODE,
            IntegrityAlert.fingerprint == fingerprint,
            IntegrityAlert.resolved_at.is_(None),
        )
        .order_by(IntegrityAlert.created_at.desc())
        .limit(1)
    )
    created = alert is None
    if alert is None:
        alert = IntegrityAlert(
            id=uuid.uuid4(),
            tenant_id=tenant_id,
            code=ALERT_CODE,
            fingerprint=fingerprint,
            severity=ALERT_SEVERITY,
            summary=_summary(codes),
            details=details,
            recipient_user_ids=user_ids,
            recipient_emails=emails,
            delivery={},
            occurrences=1,
            created_at=now,
            last_seen_at=now,
        )
        db.add(alert)
    else:
        alert.occurrences += 1
        alert.last_seen_at = now
        alert.summary = _summary(codes)
        alert.details = details
        alert.recipient_user_ids = user_ids
        alert.recipient_emails = emails
    db.flush()

    delivery = {
        "in_app": "stored",
        "recipient_count": len(emails),
        "email": _send_email(settings, tenant, alert, emails),
        "webhook": _send_webhook(settings, tenant, alert),
    }
    alert.delivery = delivery
    action = "integrity.alert_raised" if created else "integrity.alert_updated"
    append_audit_event(
        db,
        tenant_id=tenant_id,
        action=action,
        resource_type="integrity_alert",
        resource_id=alert.id,
        outcome=AuditOutcome.FAILURE,
        actor_user_id=None,
        actor_type="system",
        details={
            "alert_id": str(alert.id),
            "severity": alert.severity,
            "summary": alert.summary,
            "issue_codes": codes,
            "occurrences": alert.occurrences,
            "recipient_count": len(emails),
            "delivery": delivery,
        },
        meta=meta or RequestMeta(),
    )
    db.flush()
    return alert


def resolve_checkpoint_alerts(
    db: Session,
    *,
    tenant_id: uuid.UUID,
    meta: RequestMeta | None = None,
) -> int:
    """Resolve open checkpoint alerts after a later verification passes."""

    set_tenant_context(db, tenant_id)
    open_alerts = list(
        db.scalars(
            select(IntegrityAlert).where(
                IntegrityAlert.tenant_id == tenant_id,
                IntegrityAlert.code == ALERT_CODE,
                IntegrityAlert.resolved_at.is_(None),
            )
        )
    )
    if not open_alerts:
        return 0
    now = utcnow()
    for alert in open_alerts:
        alert.resolved_at = now
        append_audit_event(
            db,
            tenant_id=tenant_id,
            action="integrity.alert_resolved",
            resource_type="integrity_alert",
            resource_id=alert.id,
            outcome=AuditOutcome.SUCCESS,
            actor_user_id=None,
            actor_type="system",
            details={
                "alert_id": str(alert.id),
                "occurrences": alert.occurrences,
                "resolved_at": _iso_utc(now),
            },
            meta=meta or RequestMeta(),
        )
    db.flush()
    return len(open_alerts)


def list_integrity_alerts(
    db: Session,
    tenant_id: uuid.UUID,
    *,
    limit: int = 50,
    include_resolved: bool = True,
) -> tuple[list[IntegrityAlert], bool]:
    set_tenant_context(db, tenant_id)
    query = select(IntegrityAlert).where(IntegrityAlert.tenant_id == tenant_id)
    if not include_resolved:
        query = query.where(IntegrityAlert.resolved_at.is_(None))
    rows = list(
        db.scalars(
            query.order_by(
                IntegrityAlert.last_seen_at.desc(), IntegrityAlert.id.desc()
            ).limit(limit + 1)
        )
    )
    return rows[:limit], len(rows) > limit
