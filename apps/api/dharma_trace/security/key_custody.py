from __future__ import annotations

import os
import uuid
from typing import Protocol

from ..config import Settings
from ..security.crypto import _KEY_BYTES, EnvelopeKeyManager


class KeyCustodyProvider(Protocol):
    """Abstract interface for per-tenant data-encryption key custody.

    The provider wraps and unwraps DEKs (data-encryption keys) with a KEK
    (key-encryption key). In development the KEK comes from the environment.
    Production deployments should replace this with a KMS or HSM backend that
    implements the same interface.
    """

    def wrap_dek(self, dek: bytes, *, tenant_id: uuid.UUID, version: int) -> bytes:
        """Wrap a DEK with the KEK. Returns nonce + ciphertext."""
        ...

    def unwrap_dek(self, wrapped: bytes, *, tenant_id: uuid.UUID, version: int) -> bytes:
        """Unwrap a DEK that was previously wrapped by this provider."""
        ...

    def generate_dek(self) -> bytes:
        """Generate a new random 32-byte DEK."""
        ...


class EnvironmentKeyCustodyProvider:
    """KEK stored as an environment 32-byte master key.

    This is the Phase 1 behaviour: the master key is read from
    ``DHARMA_MASTER_KEY`` (base64-encoded) and used with AES-256-GCM.
    """

    def __init__(self, settings: Settings) -> None:
        if settings is None:
            raise ValueError("settings is required")
        self._settings = settings
        self._manager = EnvelopeKeyManager(settings.master_key_bytes)

    def wrap_dek(self, dek: bytes, *, tenant_id: uuid.UUID, version: int) -> bytes:
        return self._manager.wrap_dek(dek, tenant_id=tenant_id, version=version)

    def unwrap_dek(self, wrapped: bytes, *, tenant_id: uuid.UUID, version: int) -> bytes:
        return self._manager.unwrap_dek(wrapped, tenant_id=tenant_id, version=version)

    def generate_dek(self) -> bytes:
        return os.urandom(_KEY_BYTES)


class KmsKeyCustodyProvider:
    """KEK stored in a cloud KMS or HSM.

    This class is a stub until a concrete KMS client library is available.
    Subclasses should implement wrap_dek/unwrap_dek by delegating to the
    underlying KMS client. The provider is selected when
    ``DHARMA_KEY_CUSTODY_BACKEND=kms`` is set.

    Supported backends (to be wired by the deployment team):
    - AWS KMS: boto3 client ``encrypt``/``decrypt`` with KeyId
    - GCP Cloud KMS: crypto_client.encrypt/decrypt
    - Azure Key Vault: wrapKey/unwrapKey
    - On-prem HSM: PKCS#11 library calls
    """

    def __init__(
        self,
        settings: Settings,
        *,
        client: object | None = None,
    ) -> None:
        self._settings = settings
        self._client = client
        self._key_id = settings.kms_key_id
        self._region = settings.kms_region
        if self._client is None:
            raise NotImplementedError(
                "KmsKeyCustodyProvider requires a KMS client. "
                "Install the appropriate SDK (boto3, google-cloud-kms, "
                "azure-keyvault-keys) and pass a client instance, "
                "or use EnvironmentKeyCustodyProvider for development."
            )

    def wrap_dek(self, dek: bytes, *, tenant_id: uuid.UUID, version: int) -> bytes:
        # Placeholder: actual implementation delegates to self._client.encrypt()
        raise NotImplementedError("KmsKeyCustodyProvider.wrap_dek not implemented")

    def unwrap_dek(self, wrapped: bytes, *, tenant_id: uuid.UUID, version: int) -> bytes:
        # Placeholder: actual implementation delegates to self._client.decrypt()
        raise NotImplementedError("KmsKeyCustodyProvider.unwrap_dek not implemented")

    def generate_dek(self) -> bytes:
        return os.urandom(_KEY_BYTES)


def build_key_custody_provider(settings: Settings) -> KeyCustodyProvider:
    """Factory: select the provider based on ``settings.key_custody_backend``."""
    backend = getattr(settings, "key_custody_backend", "environment")
    if backend == "environment":
        return EnvironmentKeyCustodyProvider(settings)
    if backend == "kms":
        return KmsKeyCustodyProvider(settings)
    raise ValueError(f"Unknown key custody backend: {backend}")