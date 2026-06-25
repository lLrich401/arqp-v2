import hmac
import hashlib

TAG_SIZE = 16


def make_tag(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()[:TAG_SIZE]


def verify_tag(key: bytes, data: bytes, tag: bytes) -> bool:
    expected = make_tag(key, data)
    return hmac.compare_digest(expected, tag)
