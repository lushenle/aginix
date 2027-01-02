from __future__ import annotations

import base64
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_VERSION_PREFIX = "v1:"
_NONCE_LEN = 12


class SecretBox:
    """AES-256-GCM authenticated encryption for external source credentials with AAD binding."""

    def __init__(self, key: bytes) -> None:
        if len(key) != 32:
            raise ValueError("SecretBox requires a 32-byte AES-256 key")
        self._aead = AESGCM(key)

    def __repr__(self) -> str:
        return "SecretBox(key='<redacted>')"

    def encrypt(self, plaintext: str, aad: str) -> str:
        clean = plaintext.strip()
        if not clean:
            return ""
        nonce = os.urandom(_NONCE_LEN)
        ct = self._aead.encrypt(nonce, clean.encode("utf-8"), aad.encode("utf-8"))
        token = base64.urlsafe_b64encode(nonce + ct).decode("ascii")
        return f"{_VERSION_PREFIX}{token}"

    def decrypt(self, ciphertext: str, aad: str) -> str:
        clean = ciphertext.strip()
        if not clean:
            return ""
        if not clean.startswith(_VERSION_PREFIX):
            raise ValueError("unsupported ciphertext version")
        raw = base64.urlsafe_b64decode(clean[len(_VERSION_PREFIX) :].encode("ascii"))
        if len(raw) <= _NONCE_LEN + 16:
            raise ValueError("malformed ciphertext")
        nonce, ct = raw[:_NONCE_LEN], raw[_NONCE_LEN:]
        pt = self._aead.decrypt(nonce, ct, aad.encode("utf-8"))
        return pt.decode("utf-8")


def build_credential_aad(tenant_id: str, source_id: str, field: str) -> str:
    return f"aginix:ingest:{tenant_id}:{source_id}:{field}"
