import hashlib
import hmac

TAG_SIZE = 16
BytesLike = bytes | bytearray | memoryview


def make_tag(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()[:TAG_SIZE]


def verify_tag(key: bytes, data: bytes, tag: bytes) -> bool:
    expected = make_tag(key, data)
    return hmac.compare_digest(expected, tag)


def make_tag_parts(key: bytes, *chunks: BytesLike) -> bytes:
    signer = hmac.new(key, digestmod=hashlib.sha256)
    for chunk in chunks:
        signer.update(chunk)
    return signer.digest()[:TAG_SIZE]


def verify_tag_parts(key: bytes, tag: bytes, *chunks: BytesLike) -> bool:
    expected = make_tag_parts(key, *chunks)
    return hmac.compare_digest(expected, tag)
