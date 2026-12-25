from __future__ import annotations

import json
import os
import uuid
from pathlib import Path
from typing import Any, Protocol


class CheckpointStoreError(ValueError):
    """Raised when a stored checkpoint file cannot be read or parsed."""


class CheckpointStore(Protocol):
    """Append-only store for signed integrity checkpoints.

    Checkpoints live outside the control-plane database so a database
    administrator cannot rewrite them together with the chains they cover.
    Files are written once and never updated or deleted through this store.
    """

    def put(
        self,
        *,
        tenant_id: uuid.UUID,
        sequence: int,
        checkpoint_id: uuid.UUID,
        document: dict[str, Any],
    ) -> str:
        """Write one checkpoint exclusively and return its file name."""
        ...

    def list_raw(self, tenant_id: uuid.UUID) -> list[tuple[str, dict[str, Any]]]:
        """Return ``(file_name, document)`` pairs in ascending sequence order."""
        ...


class FileCheckpointStore:
    """Filesystem-backed checkpoint store for development and single-host use.

    Each tenant has one directory under ``root``. Checkpoint files are created
    with exclusive create so an existing checkpoint cannot be overwritten.
    Production deployments should point ``root`` at storage that the database
    administrator cannot modify, such as a separate account or write-once
    object storage mounted read-write only by the API host.
    """

    def __init__(self, root: str | os.PathLike[str]) -> None:
        self._root = Path(root)

    def _tenant_dir(self, tenant_id: uuid.UUID) -> Path:
        return self._root / str(tenant_id)

    def put(
        self,
        *,
        tenant_id: uuid.UUID,
        sequence: int,
        checkpoint_id: uuid.UUID,
        document: dict[str, Any],
    ) -> str:
        directory = self._tenant_dir(tenant_id)
        directory.mkdir(parents=True, exist_ok=True)
        filename = f"{sequence:08d}-{checkpoint_id}.json"
        path = directory / filename
        data = (
            json.dumps(document, sort_keys=True, indent=2, ensure_ascii=False).encode("utf-8")
            + b"\n"
        )
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError as exc:
            raise FileExistsError(
                "Checkpoint already exists and cannot be overwritten"
            ) from exc
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
        except Exception:
            path.unlink(missing_ok=True)
            raise
        return filename

    def list_raw(self, tenant_id: uuid.UUID) -> list[tuple[str, dict[str, Any]]]:
        directory = self._tenant_dir(tenant_id)
        if not directory.is_dir():
            return []
        items: list[tuple[str, dict[str, Any]]] = []
        for path in sorted(directory.glob("*.json")):
            try:
                document = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                raise CheckpointStoreError(
                    f"Checkpoint file cannot be read: {path.name}"
                ) from exc
            if not isinstance(document, dict):
                raise CheckpointStoreError(
                    f"Checkpoint file is not a JSON object: {path.name}"
                )
            items.append((path.name, document))
        return items
