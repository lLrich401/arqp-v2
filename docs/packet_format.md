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

The current wire header is 37 bytes.

```text
magic           2 bytes
version         1 byte
packet_type     1 byte
priority        1 byte
flags           1 byte
connection_id   8 bytes
seq             4 bytes
sent_at_ms      8 bytes
deadline_ms     2 bytes
fec_group_id    4 bytes
fec_index       1 byte
fec_k           1 byte
fec_m           1 byte
payload_len     2 bytes
```

Fields such as `tick`, `epoch`, and `flow_id` remain available inside the Python `Packet` object where useful, but they are not serialized in the compact research wire format. `sent_at_ms` is serialized so the receiver can enforce packet deadlines after network transit.

## HELLO Payload

HELLO packets use the normal ARQP header with `PacketType.HELLO` and a compact payload:

```text
magic           2 bytes  ("H1")
version         1 byte
security_mode   1 byte   (0=none, 1=hmac, 2=aead)
direction_id    4 bytes
```

The receiver validates protocol version, negotiated security mode, and sender direction before marking the handshake complete.

## Security

HMAC mode authenticates `header + payload` with a truncated 16-byte HMAC-SHA256 tag.

AEAD mode keeps the header plaintext, uses the header as AAD, and encrypts only the payload with ChaCha20-Poly1305.

## FEC Metadata

FEC repair payloads carry length and sequence metadata for each DATA shard in the group.

```text
magic           2 bytes
count           1 byte
payload_len[]   count * 2 bytes
seq[]           count * 4 bytes
xor_repair      variable
```

Length metadata avoids using `rstrip(b"\x00")` and preserves binary payloads that legitimately end in null bytes. Sequence metadata lets the receiver infer a missing trailing DATA shard even when no later DATA packet creates a normal sequence gap.

The FEC packet header field `fec_index` identifies the repair index as `fec_index - fec_k`. Repair index `0` is XOR-compatible. Higher repair indexes use GF(256) weighted parity coefficients so that multiple repair packets can recover multiple missing DATA shards.
