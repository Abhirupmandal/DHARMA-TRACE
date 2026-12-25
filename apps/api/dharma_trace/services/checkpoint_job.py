from __future__ import annotations

import logging
import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from ..config import Settings
from ..db import set_tenant_context, utcnow
from ..errors import AppError
from ..models import Tenant, TenantStatus
from ..storage.checkpoint_store import CheckpointStore
from .alerts import raise_checkpoint_alert, resolve_checkpoint_alerts
from .audit import RequestMeta
from .checkpoints import create_checkpoint, verify_checkpoints

logger = logging.getLogger("dharma_trace.checkpoint_job")
JOB_USER_AGENT = "dharma-trace-checkpoint-job"


def run_tenant_checkpoint_cycle(
    db: Session,
    settings: Settings,
    store: CheckpointStore,
    tenant: Tenant,
    *,
    meta: RequestMeta,
) -> dict[str, Any]:
    """Create one signed checkpoint, verify it, and alert on failure."""

    entry: dict[str, Any] = {
        "tenant_id": str(tenant.id),
        "tenant_slug": tenant.slug,
        "checkpoint_created": False,
        "verify_valid": None,
    }
    try:
        set_tenant_context(db, tenant.id)
        document = create_checkpoint(
            db,
            settings,
            store,
            tenant_id=tenant.id,
            actor_user_id=None,
            meta=meta,
        )
        db.commit()
        entry.update(
            checkpoint_created=True,
            checkpoint_sequence=document.sequence,
            checkpoint_hash=document.checkpoint_hash,
        )
    except AppError as exc:
        db.rollback()
        entry["create_error"] = exc.code
        logger.warning(
            "checkpoint_create_failed tenant=%s code=%s", tenant.slug, exc.code
        )
    except Exception:
        db.rollback()
        entry["create_error"] = "unexpected_error"
        logger.exception("checkpoint_create_failed tenant=%s", tenant.slug)

    try:
        verification = verify_checkpoints(db, settings, store, tenant_id=tenant.id)
        codes = sorted({issue.code for issue in verification.issues})
        entry.update(
            verify_valid=verification.valid,
            checkpoint_count=verification.checkpoint_count,
            latest_checkpoint_sequence=verification.latest_checkpoint_sequence,
            issue_codes=codes,
        )
        if verification.valid:
            resolved = resolve_checkpoint_alerts(db, tenant_id=tenant.id, meta=meta)
            if resolved:
                db.commit()
                entry["alerts_resolved"] = resolved
            else:
                db.rollback()
        else:
            alert = raise_checkpoint_alert(
                db,
                settings,
                tenant_id=tenant.id,
                verification=verification,
                meta=meta,
            )
            db.commit()
            entry["alert_id"] = str(alert.id)
            entry["alert_occurrences"] = alert.occurrences
            entry["alert_delivery"] = alert.delivery
    except AppError as exc:
        db.rollback()
        entry["verify_error"] = exc.code
        logger.warning(
            "checkpoint_verify_failed tenant=%s code=%s", tenant.slug, exc.code
        )
    except Exception:
        db.rollback()
        entry["verify_error"] = "unexpected_error"
        logger.exception("checkpoint_verify_failed tenant=%s", tenant.slug)

    entry["ok"] = bool(
        entry["checkpoint_created"]
        and entry.get("verify_valid") is True
        and "verify_error" not in entry
    )
    entry["checked_at"] = utcnow().isoformat()
    return entry


def run_checkpoint_cycle(
    session_factory: sessionmaker[Session],
    settings: Settings,
    store: CheckpointStore,
    *,
    tenant_slugs: list[str] | None = None,
) -> dict[str, Any]:
    """Run one checkpoint cycle for every active workspace, or a slug subset."""

    cycle_id = uuid.uuid4().hex[:16]
    started_at = utcnow()
    meta = RequestMeta(
        user_agent=JOB_USER_AGENT,
        request_id=f"checkpoint-job-{cycle_id}",
    )
    results: list[dict[str, Any]] = []
    requested = list(dict.fromkeys(tenant_slugs or []))
    db = session_factory()
    try:
        tenants = list(
            db.scalars(
                select(Tenant)
                .where(Tenant.status == TenantStatus.ACTIVE)
                .order_by(Tenant.slug.asc())
            )
        )
        if requested:
            by_slug = {tenant.slug: tenant for tenant in tenants}
            for slug in requested:
                tenant = by_slug.get(slug)
                if tenant is None:
                    results.append(
                        {
                            "tenant_slug": slug,
                            "ok": False,
                            "error_code": "tenant.not_found",
                        }
                    )
                    continue
                results.append(
                    run_tenant_checkpoint_cycle(
                        db, settings, store, tenant, meta=meta
                    )
                )
        else:
            for tenant in tenants:
                results.append(
                    run_tenant_checkpoint_cycle(
                        db, settings, store, tenant, meta=meta
                    )
                )
    finally:
        db.close()
    return {
        "event": "checkpoint_cycle",
        "cycle_id": cycle_id,
        "started_at": started_at.isoformat(),
        "finished_at": utcnow().isoformat(),
        "ok": all(result.get("ok") for result in results),
        "tenants": results,
    }
