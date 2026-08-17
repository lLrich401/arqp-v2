from __future__ import annotations

import hashlib
import os
import socket
import sys
from enum import Enum
from ipaddress import ip_address

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

AEAD_TAG_SIZE = 16
AEAD_NONCE_SIZE = 12
CLIENT_TO_SERVER = 0x00000001
SERVER_TO_CLIENT = 0x00000002
_DEFAULT_AEAD_KEY = hashlib.sha256(b"arqp-v2-dev-aead-key").digest()
_WARNED_DEFAULT_KEY = False

LITERAL_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
_LOOPBACK_HOST_CACHE: dict[str, bool] = {}


class SecurityMode(Enum):
    NONE = "none"
    HMAC = "hmac"
    AEAD = "aead"

    @classmethod
    def parse(cls, value: str | SecurityMode) -> SecurityMode:
        if isinstance(value, cls):
            return value
        return cls(str(value).lower())


def _strip_zone_and_brackets(host: str) -> str:
    cleaned = host.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    return cleaned.split("%", 1)[0]


def resolve_host_addresses(host: str) -> list[str]:
    """Resolve a hostname to the list of textual IP addresses it maps to.

    Returns an empty list when the hostname cannot be resolved. Callers must
    treat an empty list as "unknown", never as "safe".
    """
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_UDP)
    except (socket.gaierror, UnicodeError, ValueError, OSError):
        return []
    addresses: list[str] = []
    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        candidate = str(sockaddr[0])
        if candidate not in addresses:
            addresses.append(candidate)
    return addresses


def is_loopback_host(host: str, allow_unspecified: bool = True) -> bool:
    """Return True only when *host* provably refers to the local machine.

    ``127.0.0.1``, ``::1`` and ``localhost`` are always accepted. Any other
    hostname is resolved through DNS and accepted only when every resolved
    address is a loopback address. Unresolvable or partially remote hostnames
    are rejected, so a hostname can never bypass the loopback restriction just
    because it is not a literal IP address.
    """
    if not isinstance(host, str):
        return False
    cleaned = _strip_zone_and_brackets(host)
    if cleaned.lower() in LITERAL_LOOPBACK_HOSTS:
        return True

    try:
        parsed = ip_address(cleaned)
    except ValueError:
        parsed = None
    if parsed is not None:
        if parsed.is_loopback:
            return True
        return bool(allow_unspecified and parsed.is_unspecified)

    cache_key = f"{cleaned.lower()}|{int(allow_unspecified)}"
    cached = _LOOPBACK_HOST_CACHE.get(cache_key)
    if cached is not None:
        return cached

    addresses = resolve_host_addresses(cleaned)
    allowed = bool(addresses) and all(
        is_loopback_host(address, allow_unspecified=False) for address in addresses
    )
    _LOOPBACK_HOST_CACHE[cache_key] = allowed
    return allowed


def clear_loopback_host_cache() -> None:
    _LOOPBACK_HOST_CACHE.clear()


def load_shared_key() -> bytes:
    raw = os.environ.get("ARQP_SHARED_KEY")
    if raw:
        key = raw.encode()
        if len(key) != 32:
            key = hashlib.sha256(key).digest()
        return key

    global _WARNED_DEFAULT_KEY
    if not _WARNED_DEFAULT_KEY:
        print(
            "SECURITY WARNING: ARQP_SHARED_KEY is not set; using a public development AEAD key. "
            "This is only for local demos/tests and is not safe for production or shared networks.",
            file=sys.stderr,
        )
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
    cipher = ChaCha20Poly1305(normalize_aead_key(key))
    nonce = build_nonce(seq, connection_id, direction_id)
    return cipher.decrypt(nonce, encrypted_payload, header_bytes)
