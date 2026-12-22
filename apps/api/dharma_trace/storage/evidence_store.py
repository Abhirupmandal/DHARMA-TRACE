from __future__ import annotations

import os
import uuid
from pathlib import Path
from typing import Protocol

STORAGE_SCHEME = "tenant-store"


def storage_uri_for(tenant_id: uuid.UUID, evidence_id: uuid.UUID) -> str:
    """Opaque, tenant-scoped reference to one stored evidence original."""
    return f"{STORAGE_SCHEME}://{tenant_id}/evidence/{evidence_id}"


class EvidenceObjectStore(Protocol):
    """Storage interface for tenant-isolated evidence originals.

    Implementations store opaque bytes. Encryption and integrity checks are
    the responsibility of the ingestion service that calls this interface,
    so the store never needs to understand plaintext or key material.
    """

    def put(
        self,
        *,
        tenant_id: uuid.UUID,
        evidence_id: uuid.UUID,
        data: bytes,
    ) -> str:
        """Persist ``data`` and return an opaque storage URI."""
        ...

    def get(self, *, tenant_id: uuid.UUID, storage_uri: str) -> bytes:
        """Return the bytes previously stored under ``storage_uri``."""
        ...

    def exists(self, *, tenant_id: uuid.UUID, storage_uri: str) -> bool:
        """Report whether ``storage_uri`` still holds data."""
        ...

    def delete(self, *, tenant_id: uuid.UUID, storage_uri: str) -> None:
        """Remove the stored bytes. Used only for failed ingest rollback."""
        ...


class LocalEncryptedEvidenceStore:
    """Filesystem-backed store used for development and tests.

    Each tenant gets its own directory under ``root``. Paths are derived from
    the tenant and evidence identifiers, so a tenant can never address another
    tenant's objects through this interface.
    """

    def __init__(self, root: str | os.PathLike[str]) -> None:
        self._root = Path(root)

    def _path(self, tenant_id: uuid.UUID, storage_uri: str) -> Path:
        # storage_uri: tenant-store://<tenant_id>/evidence/<evidence_id>
        prefix = f"{STORAGE_SCHEME}://{tenant_id}/evidence/"
        if not storage_uri.startswith(prefix):
            raise ValueError("Storage URI does not belong to this tenant")
        evidence_id = storage_uri[len(prefix):]
        try:
            parsed = uuid.UUID(evidence_id)
        except ValueError as exc:
            raise ValueError("Invalid evidence id in storage URI") from exc
        if parsed != uuid.UUID(evidence_id):
            raise ValueError("Invalid evidence id in storage URI")
        return self._root / str(tenant_id) / f"{evidence_id}.bin"

    def put(self, *, tenant_id: uuid.UUID, evidence_id: uuid.UUID, data: bytes) -> str:
        uri = storage_uri_for(tenant_id, evidence_id)
        path = self._path(tenant_id, uri)
        path.parent.mkdir(parents=True, exist_ok=True)
        # Write atomically via a temp file in the same directory.
        tmp = path.with_suffix(".bin.tmp")
        tmp.write_bytes(data)
        os.replace(tmp, path)
        return uri

    def get(self, *, tenant_id: uuid.UUID, storage_uri: str) -> bytes:
        path = self._path(tenant_id, storage_uri)
        if not path.is_file():
            raise FileNotFoundError(f"Evidence object not found: {storage_uri}")
        return path.read_bytes()

    def exists(self, *, tenant_id: uuid.UUID, storage_uri: str) -> bool:
        return self._path(tenant_id, storage_uri).is_file()

    def delete(self, *, tenant_id: uuid.UUID, storage_uri: str) -> None:
        path = self._path(tenant_id, storage_uri)
        try:
            path.unlink()
        except FileNotFoundError:
            return