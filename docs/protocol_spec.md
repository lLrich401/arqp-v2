# ARQP-v2 Protocol Specification

ARQP-v2 is a research prototype for priority-aware realtime recovery over UDP.

## Packet Format

Fixed header fields:

| Field | Size | Purpose |
| --- | ---: | --- |
| `magic` | 2 bytes | `AQ` protocol marker |
| `version` | 1 byte | wire version, currently `3` |
| `type` | 1 byte | DATA, ACK, NACK, FEC, HELLO, CLOSE, METRIC |
| `priority` | 1 byte | R0..R3 priority class |
| `flags` | 1 byte | reserved flags |
| `connection_id` | 8 bytes | sender connection identifier |
| `seq` | 4 bytes | DATA or control sequence number |
| `sent_at_ms` | 8 bytes | sender timestamp for deadline checks |
| `deadline_ms` | 2 bytes | packet deadline |
| `fec_group_id` | 4 bytes | FEC group identifier |
| `fec_index` | 1 byte | shard or repair index |
| `fec_k` | 1 byte | data shard count |
| `fec_m` | 1 byte | repair shard count |
| `payload_len` | 2 bytes | plaintext payload length |

HMAC mode appends a 16-byte truncated HMAC tag after the header. AEAD mode encrypts only the payload and authenticates the header as AAD.

## Priority Classes

| Priority | Name | Intended Use | Recovery |
| --- | --- | --- | --- |
| `R3_CRITICAL` | Critical reliable | critical commands/control | ACK-oriented |
| `R2_PROTECTED` | Protected realtime | important state | adaptive FEC plus delayed NACK |
| `R1_FRESH` | Fresh realtime | latest state | no default recovery, adaptive FEC under loss |
| `R0_DISPOSABLE` | Disposable | low-value updates | no recovery |

## FEC Group Behavior

- FEC groups are keyed by `(priority, fec_group_id)`.
- Different priorities are never mixed in the same group.
- `R2_PROTECTED` uses four data shards and adaptive repair shards once estimated loss crosses the R2 threshold.
- `R1_FRESH` can enable FEC only when observed loss crosses the configured threshold.
- Repair payloads include original payload lengths and DATA sequence numbers.
- The first repair is XOR-compatible; additional repairs use GF(256) coefficients.

### FEC Profiles

| Profile | Default | Purpose | R2 behavior |
| --- | --- | --- | --- |
| `balanced` | yes | low overhead research baseline | up to two repair shards for a four-shard R2 group under higher estimated loss |
| `strong` | no | heavier loss or burst-loss experiments | up to three repair shards for a four-shard R2 group |

`ARQPConnection(fec_profile="strong")` and `FECGroupManager(profile="strong")` opt into the stronger profile. The default remains `balanced` for backward compatibility and lower overhead.

## NACK Behavior

- DATA sequence gaps create pending NACKs for recoverable priorities.
- NACKs wait briefly to give FEC repair packets a chance to arrive.
- Successful FEC recovery cancels pending NACKs.
- Due NACKs are coalesced into range payloads.
- NACK repeats use jitter-aware exponential backoff.
- Retransmission is skipped when the cached DATA packet can no longer arrive before its realtime deadline.
- Decoding rejects ranges that expand beyond `1024` sequence numbers.

## Congestion Decision Helper

ARQP-v2 exposes a small sender-side `StableCongestionController`. It classifies congestion from loss, RTT, and jitter, then returns a `CongestionDecision`:

- `allow_send`: whether the packet should be sent.
- `delay_ms`: a pacing hint for callers that can schedule later sends.
- `reason`: `send`, `paced`, `shed-low-priority`, `pacing-window-full`, or `disabled`.

The controller sheds `R0_DISPOSABLE` first, sheds `R1_FRESH` under heavier congestion, and keeps `R2_PROTECTED`/`R3_CRITICAL` available with pacing hints. It uses hysteresis before lowering the congestion state so transient good samples do not immediately remove backpressure.

## Security Modes

- `SecurityMode.NONE`: no authentication or encryption. Test-only and loopback-restricted by default.
- `SecurityMode.HMAC`: authenticates header plus payload with HMAC-SHA256 truncated to 16 bytes.
- `SecurityMode.AEAD`: encrypts payload with ChaCha20-Poly1305 and authenticates header bytes as AAD.

AEAD uses `ARQP_SHARED_KEY` when configured. If missing, the implementation keeps local demos usable by falling back to a public development key and printing a strong warning.

## Limitations

- This is not production-ready.
- No key exchange or key rotation is implemented.
- Replay protection is bounded by in-memory sequence windows.
- Congestion control is an experimental decision helper, not a production congestion-control algorithm.
- Default CSV experiments use local simulation; `experiments/long_run_netem.py` provides a Linux `tc netem`/WAN evidence path.
- The TCP baseline is a controlled TCP-like latency model, not kernel TCP packet capture.
