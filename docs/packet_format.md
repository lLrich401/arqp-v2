# Packet Format

ARQP-v2 currently uses a compact fixed header followed by a security-dependent payload section.

```text
NONE:
[ARQP Header][Payload]

HMAC:
[ARQP Header][16-byte truncated HMAC-SHA256 tag][Payload]

AEAD:
[ARQP Header][Encrypted Payload][16-byte ChaCha20-Poly1305 tag]
```

## Header

The current wire header is 29 bytes.

```text
magic           2 bytes
version         1 byte
packet_type     1 byte
priority        1 byte
flags           1 byte
connection_id   8 bytes
seq             4 bytes
deadline_ms     2 bytes
fec_group_id    4 bytes
fec_index       1 byte
fec_k           1 byte
fec_m           1 byte
payload_len     2 bytes
```

Fields such as `tick`, `epoch`, `flow_id`, and `sent_at_ms` remain available inside the Python `Packet` object where useful, but they are not serialized in the compact research wire format.

## Security

HMAC mode authenticates `header + payload` with a truncated 16-byte HMAC-SHA256 tag.

AEAD mode keeps the header plaintext, uses the header as AAD, and encrypts only the payload with ChaCha20-Poly1305.

## FEC Metadata

FEC repair payloads carry length metadata for each DATA shard in the group. This avoids using `rstrip(b"\x00")` and preserves binary payloads that legitimately end in null bytes.
