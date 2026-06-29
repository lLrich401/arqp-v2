from __future__ import annotations

import hashlib
import os
import sys
from enum import Enum

try:
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
except ImportError:  # pragma: no cover - exercised only when optional dependency is missing
    ChaCha20Poly1305 = None


AEAD_TAG_SIZE = 16
AEAD_NONCE_SIZE = 12
CLIENT_TO_SERVER = 0x00000001
SERVER_TO_CLIENT = 0x00000002
_DEFAULT_AEAD_KEY = hashlib.sha256(b"arqp-v2-dev-aead-key").digest()
_WARNED_DEFAULT_KEY = False


class SecurityMode(Enum):
    NONE = "none"
    HMAC = "hmac"
    AEAD = "aead"

    @classmethod
    def parse(cls, value: str | "SecurityMode") -> "SecurityMode":
        if isinstance(value, cls):
            return value
        return cls(value.lower())


def load_shared_key() -> bytes:
    raw = os.environ.get("ARQP_SHARED_KEY")
    if raw:
        key = raw.encode()
        if len(key) != 32:
            key = hashlib.sha256(key).digest()
        return key

    global _WARNED_DEFAULT_KEY
    if not _WARNED_DEFAULT_KEY:
        print("warning: ARQP_SHARED_KEY is not set; using development AEAD key", file=sys.stderr)
        _WARNED_DEFAULT_KEY = True
    return _DEFAULT_AEAD_KEY


def normalize_aead_key(key: bytes | None = None) -> bytes:
    if key is None:
        return load_shared_key()
    if len(key) == 32:
        return key
    return hashlib.sha256(key).digest()


def build_nonce(seq: int, connection_id: int, direction_id: int) -> bytes:
    nonce_material = (
        connection_id.to_bytes(8, "big")
        + seq.to_bytes(4, "big")
        + direction_id.to_bytes(4, "big")
    )
    return hashlib.blake2s(nonce_material, digest_size=AEAD_NONCE_SIZE).digest()


def encrypt_payload(
    header_bytes: bytes,
    payload: bytes,
    seq: int,
    connection_id: int,
    direction_id: int,
    key: bytes | None = None,
) -> bytes:
    if ChaCha20Poly1305 is None:
        raise RuntimeError("cryptography is required for AEAD mode")
    cipher = ChaCha20Poly1305(normalize_aead_key(key))
    nonce = build_nonce(seq, connection_id, direction_id)
    return cipher.encrypt(nonce, payload, header_bytes)


def decrypt_payload(
    header_bytes: bytes,
    encrypted_payload: bytes,
    seq: int,
    connection_id: int,
    direction_id: int,
    key: bytes | None = None,
) -> bytes:
    if ChaCha20Poly1305 is None:
        raise RuntimeError("cryptography is required for AEAD mode")
    cipher = ChaCha20Poly1305(normalize_aead_key(key))
    nonce = build_nonce(seq, connection_id, direction_id)
    return cipher.decrypt(nonce, encrypted_payload, header_bytes)
