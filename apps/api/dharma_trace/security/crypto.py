from __future__ import annotations

import os
import uuid

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_NONCE_BYTES = 12
_KEY_BYTES = 32


class EnvelopeKeyManager:
    """Wraps one random data-encryption key (DEK) per tenant with a KEK.

    The master key comes from the environment in Phase 1. Production deployments
    should replace it with an HSM or cloud KMS through the same interface.
    """

    def __init__(self, master_key: bytes) -> None:
        if len(master_key) != _KEY_BYTES:
            raise ValueError("Master key must be 32 bytes")
        self._aead = AESGCM(master_key)

    @staticmethod
    def generate_dek() -> bytes:
        return os.urandom(_KEY_BYTES)

    @staticmethod
    def _aad(tenant_id: uuid.UUID, version: int) -> bytes:
        return f"dharma-trace:tenant-dek:v1:{tenant_id}:{version}".encode()

    def wrap_dek(self, dek: bytes, *, tenant_id: uuid.UUID, version: int) -> bytes:
        if len(dek) != _KEY_BYTES:
            raise ValueError("DEK must be 32 bytes")
        nonce = os.urandom(_NONCE_BYTES)
        ciphertext = self._aead.encrypt(nonce, dek, self._aad(tenant_id, version))
        return nonce + ciphertext

    def unwrap_dek(self, wrapped: bytes, *, tenant_id: uuid.UUID, version: int) -> bytes:
        if len(wrapped) <= _NONCE_BYTES:
            raise ValueError("Invalid wrapped key")
        nonce, ciphertext = wrapped[:_NONCE_BYTES], wrapped[_NONCE_BYTES:]
        try:
            dek = self._aead.decrypt(nonce, ciphertext, self._aad(tenant_id, version))
        except InvalidTag as exc:
            raise ValueError("Unable to unwrap tenant key") from exc
        if len(dek) != _KEY_BYTES:
            raise ValueError("Unwrapped key has invalid length")
        return dek


class SecretBox:
    """Authenticated encryption for small control-plane secrets (MFA seeds)."""

    def __init__(self, key: bytes) -> None:
        if len(key) != _KEY_BYTES:
            raise ValueError("SecretBox key must be 32 bytes")
        self._aead = AESGCM(key)

    @staticmethod
    def _aad(purpose: str, subject: str) -> bytes:
        return f"dharma-trace:{purpose}:{subject}".encode()

    def encrypt(self, plaintext: bytes, *, purpose: str, subject: str) -> bytes:
        nonce = os.urandom(_NONCE_BYTES)
        return nonce + self._aead.encrypt(nonce, plaintext, self._aad(purpose, subject))

    def decrypt(self, token: bytes, *, purpose: str, subject: str) -> bytes:
        nonce, ciphertext = token[:_NONCE_BYTES], token[_NONCE_BYTES:]
        try:
            return self._aead.decrypt(nonce, ciphertext, self._aad(purpose, subject))
        except InvalidTag as exc:
            raise ValueError("Unable to decrypt protected value") from exc
