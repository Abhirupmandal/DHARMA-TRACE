from __future__ import annotations

import hashlib
import hmac
import os
import uuid
from pathlib import Path
from typing import Protocol

ORIGINAL_SCHEME = "tenant-store"
ANALYSIS_SCHEME = "tenant-analysis"
# Backwards-compatible alias used by callers that only handle originals.
STORAGE_SCHEME = ORIGINAL_SCHEME


class EvidenceIntegrityError(ValueError):
    """Raised when stored bytes do not match their recorded SHA-256 manifest."""


def storage_uri_for(tenant_id: uuid.UUID, evidence_id: uuid.UUID) -> str:
    """Opaque, tenant-scoped reference to one stored evidence original."""
    return f"{ORIGINAL_SCHEME}://{tenant_id}/evidence/{evidence_id}"


def analysis_uri_for(tenant_id: uuid.UUID, evidence_id: uuid.UUID, copy_id: uuid.UUID) -> str:
    """Opaque reference to a derived analysis copy, separate from the original."""
    return (
        f"{ANALYSIS_SCHEME}://{tenant_id}/evidence/{evidence_id}/analysis/{copy_id}"
    )


def _parse_uuid(value: str, label: str) -> uuid.UUID:
    try:
        parsed = uuid.UUID(value)
    except (ValueError, AttributeError) as exc:
        raise ValueError(f"Invalid {label} in storage URI") from exc
    if str(parsed) != value:
        raise ValueError(f"Invalid {label} in storage URI")
    return parsed


class EvidenceObjectStore(Protocol):
    """Storage interface for tenant-isolated evidence originals.

    Implementations store opaque bytes. Encryption and integrity checks are
    the responsibility of the ingestion service that calls this interface,
    so the store never needs to understand plaintext or key material.

    Originals are immutable once written. Analysis copies are written through
    separate methods so analysis can never overwrite an original.
    """

    def put(
        self,
        *,
        tenant_id: uuid.UUID,
        evidence_id: uuid.UUID,
        data: bytes,
    ) -> str:
        """Persist ``data`` once and return an opaque storage URI.

        Raises ``FileExistsError`` if an object already exists at that URI.
        """
        ...

    def get(self, *, tenant_id: uuid.UUID, storage_uri: str) -> bytes:
        """Return the bytes previously stored under ``storage_uri``.

        Raises ``EvidenceIntegrityError`` when the stored bytes do not match
        the SHA-256 manifest recorded when the object was written.
        """
        ...

    def exists(self, *, tenant_id: uuid.UUID, storage_uri: str) -> bool:
        """Report whether ``storage_uri`` still holds a complete object."""
        ...

    def delete(self, *, tenant_id: uuid.UUID, storage_uri: str) -> None:
        """Remove the stored bytes. Used only for failed ingest rollback."""
        ...

    def put_analysis_copy(
        self,
        *,
        tenant_id: uuid.UUID,
        evidence_id: uuid.UUID,
        copy_id: uuid.UUID,
        data: bytes,
    ) -> str:
        """Persist a derived analysis copy under a separate namespace."""
        ...

    def get_analysis_copy(self, *, tenant_id: uuid.UUID, storage_uri: str) -> bytes:
        """Return the bytes of a previously stored analysis copy."""
        ...

    def exists_analysis_copy(self, *, tenant_id: uuid.UUID, storage_uri: str) -> bool:
        """Report whether an analysis copy still exists."""
        ...


class LocalEncryptedEvidenceStore:
    """Filesystem-backed store used for development and tests.

    Each tenant gets its own directory under ``root``. Paths are derived from
    the tenant and evidence identifiers, so a tenant can never address another
    tenant's objects through this interface. Originals are written with
    exclusive create so an existing original can never be overwritten.

    Every object has a SHA-256 manifest sidecar written at the same time. Reads
    verify the stored bytes against the manifest and reject tampered or
    incomplete objects with ``EvidenceIntegrityError``.
    """

    def __init__(self, root: str | os.PathLike[str]) -> None:
        self._root = Path(root)

    def _safe_path(self, *parts: str) -> Path:
        root = self._root.resolve()
        candidate = root.joinpath(*parts)
        resolved = candidate.resolve()
        if resolved != root and root not in resolved.parents:
            raise ValueError("Storage path escapes the store root")
        return candidate

    def _path(self, tenant_id: uuid.UUID, storage_uri: str) -> Path:
        # storage_uri: tenant-store://<tenant_id>/evidence/<evidence_id>
        prefix = f"{ORIGINAL_SCHEME}://{tenant_id}/evidence/"
        if not storage_uri.startswith(prefix):
            raise ValueError("Storage URI does not belong to this tenant")
        evidence_part = storage_uri[len(prefix):]
        if "/" in evidence_part or "\\" in evidence_part:
            raise ValueError("Invalid evidence id in storage URI")
        evidence_id = _parse_uuid(evidence_part, "evidence id")
        return self._safe_path(str(tenant_id), f"{evidence_id}.bin")

    def _analysis_path(self, tenant_id: uuid.UUID, storage_uri: str) -> Path:
        # storage_uri: tenant-analysis://<tenant_id>/evidence/<evidence_id>/analysis/<copy_id>
        prefix = f"{ANALYSIS_SCHEME}://{tenant_id}/evidence/"
        if not storage_uri.startswith(prefix):
            raise ValueError("Storage URI does not belong to this tenant")
        rest = storage_uri[len(prefix):]
        if "\\" in rest:
            raise ValueError("Invalid analysis storage URI")
        parts = rest.split("/")
        if len(parts) != 3 or parts[1] != "analysis":
            raise ValueError("Invalid analysis storage URI")
        evidence_id = _parse_uuid(parts[0], "evidence id")
        copy_id = _parse_uuid(parts[2], "analysis copy id")
        return self._safe_path(str(tenant_id), "analysis", str(evidence_id), f"{copy_id}.bin")

    @staticmethod
    def _manifest_path(path: Path) -> Path:
        return path.with_name(f"{path.name}.sha256")

    @staticmethod
    def _write_new(path: Path, data: bytes) -> None:
        """Create ``path`` exclusively and write ``data``. Never overwrites."""
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError as exc:
            raise FileExistsError(
                "Evidence object already exists and cannot be overwritten"
            ) from exc
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
        except Exception:
            path.unlink(missing_ok=True)
            raise

    @classmethod
    def _write_with_manifest(cls, path: Path, data: bytes) -> None:
        """Write data and its SHA-256 manifest. Clean up if manifest fails."""
        cls._write_new(path, data)
        manifest = cls._manifest_path(path)
        digest = hashlib.sha256(data).hexdigest().encode("ascii")
        try:
            cls._write_new(manifest, digest)
        except Exception:
            path.unlink(missing_ok=True)
            raise

    @classmethod
    def _read_verified(cls, path: Path, *, missing_message: str) -> bytes:
        """Read ``path`` and check its bytes against the stored manifest."""
        if not path.is_file():
            raise FileNotFoundError(missing_message)
        data = path.read_bytes()
        manifest = cls._manifest_path(path)
        if not manifest.is_file():
            raise EvidenceIntegrityError("Stored object integrity manifest is missing")
        expected = manifest.read_text(encoding="ascii", errors="ignore").strip()
        actual = hashlib.sha256(data).hexdigest()
        if not hmac.compare_digest(actual, expected):
            raise EvidenceIntegrityError("Stored object failed integrity check")
        return data

    @staticmethod
    def _object_exists(path: Path) -> bool:
        manifest = LocalEncryptedEvidenceStore._manifest_path(path)
        return path.is_file() and manifest.is_file()

    @staticmethod
    def _delete_object(path: Path) -> None:
        for target in (path, LocalEncryptedEvidenceStore._manifest_path(path)):
            try:
                target.unlink()
            except FileNotFoundError:
                pass

    def put(self, *, tenant_id: uuid.UUID, evidence_id: uuid.UUID, data: bytes) -> str:
        uri = storage_uri_for(tenant_id, evidence_id)
        path = self._path(tenant_id, uri)
        self._write_with_manifest(path, data)
        return uri

    def get(self, *, tenant_id: uuid.UUID, storage_uri: str) -> bytes:
        path = self._path(tenant_id, storage_uri)
        return self._read_verified(
            path, missing_message=f"Evidence object not found: {storage_uri}"
        )

    def exists(self, *, tenant_id: uuid.UUID, storage_uri: str) -> bool:
        return self._object_exists(self._path(tenant_id, storage_uri))

    def delete(self, *, tenant_id: uuid.UUID, storage_uri: str) -> None:
        self._delete_object(self._path(tenant_id, storage_uri))

    def put_analysis_copy(
        self,
        *,
        tenant_id: uuid.UUID,
        evidence_id: uuid.UUID,
        copy_id: uuid.UUID,
        data: bytes,
    ) -> str:
        uri = analysis_uri_for(tenant_id, evidence_id, copy_id)
        path = self._analysis_path(tenant_id, uri)
        self._write_with_manifest(path, data)
        return uri

    def get_analysis_copy(self, *, tenant_id: uuid.UUID, storage_uri: str) -> bytes:
        path = self._analysis_path(tenant_id, storage_uri)
        return self._read_verified(
            path, missing_message=f"Analysis copy not found: {storage_uri}"
        )

    def exists_analysis_copy(self, *, tenant_id: uuid.UUID, storage_uri: str) -> bool:
        return self._object_exists(self._analysis_path(tenant_id, storage_uri))
