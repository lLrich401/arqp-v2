# ARQP-v2 Protocol

ARQP-v2 is a priority-aware realtime transport prototype over UDP.

## Priority Classes

| Priority | Name | Policy |
|---|---|---|
| R3 | Critical Reliable | ACK-based retransmission first, no default FEC |
| R2 | Protected Realtime | Default FEC + NACK, deadline-aware |
| R1 | Fresh Realtime | Latest-state oriented, conditional FEC only under loss |
| R0 | Disposable | Loss-tolerant, no FEC |

## Send Pipeline

```text
original payload
-> add plaintext DATA payload to FEC group
-> build FEC repair from plaintext DATA payloads
-> stamp sent_at_ms for deadline enforcement
-> encode header
-> apply security to payload
-> UDP send
```

## Receive Pipeline

```text
UDP receive
-> parse header
-> verify/decrypt payload
-> dispatch FEC/NACK/ACK/DATA handling
-> return packet to application
```

FEC is always computed before encryption, using original DATA payload bytes.

## FEC Optimization

FEC group key:

```text
(priority, fec_group_id)
```

Rules:

- Packets from different priorities are never mixed in one FEC group.
- R3_CRITICAL uses ACK-based retransmission first and is not a default FEC target.
- R2_PROTECTED is protected with `k=4` and adaptive `m=1..2`.
- R1_FRESH is protected only when `loss_rate >= 0.05`, with `k=3`.
- R0_DISPOSABLE is excluded from FEC.
- R2 FEC overhead is capped at 50%; R1 FEC overhead is capped at 25%.
- Repair payloads are weighted parity values computed from original plaintext DATA payloads.
- The first repair is XOR-compatible; later repairs use GF(256) coefficients.
- Repair payloads include per-shard payload lengths and DATA sequence numbers.
- Payloads with different lengths are XORed after zero padding to the longest payload length.

Adaptive repair count:

```text
m = ceil(k * loss_rate * safety_factor)
minimum m = priority policy minimum when FEC is enabled
maximum m = ceil(k * priority max_overhead)
```

## NACK Rate Limiting

The same sequence number is not NACKed repeatedly inside the cooldown window.

```text
NACK cooldown = max(20ms, smoothed_RTT * 0.5)
```

Continuous losses can be encoded as NACK ranges:

```text
2-4,8,10-12
```

NACK range decoding rejects malformed payloads and ranges that would expand to more than 1024 sequence numbers.

## Security Layer

Modes:

- NONE: Experimental mode without authentication or encryption. It warns at construction time and is restricted to loopback IP peers unless `allow_insecure_remote=True`.
- HMAC: MVP authentication mode using HMAC-SHA256 over header and payload.
- AEAD: Raw UDP deployment mode using ChaCha20-Poly1305.

AEAD policy:

- Header stays plaintext.
- Payload is encrypted.
- Header bytes are passed as AAD and authenticated.
- Existing HMAC tag is disabled in AEAD mode.
- Nonce must not be reused for the same key.

AEAD nonce layout:

```text
BLAKE2s-96(connection_id(8 bytes) + seq(4 bytes) + direction_id(4 bytes))
```

Direction IDs:

```text
client_to_server = 0x00000001
server_to_client = 0x00000002
```

Key source:

```text
ARQP_SHARED_KEY
```

If the environment variable is missing, development examples use a built-in development key and print a warning.

## HELLO Handshake

HELLO is an explicit preflight control packet. Its payload carries:

```text
magic = "H1"
protocol version
security mode id
sender direction id
```

The receiver validates version, security mode, and direction id against the local connection configuration. A valid HELLO binds the same remote address and remote `connection_id` rules used by DATA/FEC/control packets, records peer metadata, and marks `handshake_complete`.

If a peer receives a valid HELLO and has not sent its own HELLO yet, it automatically sends a HELLO response. The examples send HELLO before application DATA. Existing programmatic tests and in-memory experiments can still drive packet flows directly without requiring a completed handshake.

Applications that want to enforce the preflight can construct `ARQPConnection(require_handshake=True)`. In that mode, `send_data()` fails until a valid peer HELLO has completed.

## Connection Binding

Each `ARQPConnection` instance binds to the first accepted remote address and remote `connection_id`.
Outgoing packets continue to use the local `connection_id`, so client and server examples may use different IDs in each direction. Once the remote identity is bound, packets from a different address or a different remote `connection_id` are dropped before they update metrics or recovery state.

## Sequence Replay Window

DATA packets use sequence numbers `1..0x7fffffff`. Control packets are allocated from `0x80000000..0xffffffff`.

The receiver keeps a bounded replay window for recently accepted DATA sequence numbers. Duplicate DATA packets are dropped before application delivery, and DATA packets older than the replay window are treated as stale replay. Recovered DATA is also registered in the replay window, so a late original copy of the same DATA sequence is not delivered a second time.

Control packet sequence numbers are also remembered in the replay window. A repeated ACK, NACK, FEC, HELLO, or CLOSE with the same control sequence number is dropped before reprocessing. This prevents duplicate NACK packets from triggering repeated retransmissions.

## Receive State Machines

### DATA receive flow

```text
UDP packet
-> parse header
-> verify/decrypt payload
-> dispatch PacketType.DATA
-> record DATA seq and priority
-> record FEC shard when fec_group_id > 0
-> drop expired, duplicate, or stale replay DATA
-> ACK only when policy requires it or the DATA was recovered
-> run DATA loss detection for R2/R3
-> deliver DATA to application
```

R1_FRESH and R0_DISPOSABLE are not NACK recovery targets by default. R2_PROTECTED is protected by FEC/NACK, and R3_CRITICAL is the ACK-oriented reliability class.

### R2 loss detect flow

```text
R2 DATA received
-> update DATA receive window
-> compute missing DATA seq values
-> ignore seq already seen as DATA
-> ignore control seq space
-> keep only seq values that correspond to an R2 FEC index gap
-> log loss-detect type=DATA missing=[...]
-> increment detected_missing_data_count
-> update raw_loss_rate
```

### Pending NACK flow

```text
missing R2 DATA seq
-> queue pending NACK
-> wait fec_wait_ms = max(20ms, smoothed_rtt_ms * 0.5)
-> if FEC recovery succeeds before timeout, cancel NACK
-> if timeout expires, send binary NACK range
```

The pending window prevents an immediate NACK storm when a repair packet is likely to arrive soon.

### FEC repair receive flow

```text
FEC packet received
-> skip DATA loss tracking
-> record as control packet
-> group by (priority, fec_group_id)
-> parse repair payload length and sequence metadata
-> infer missing DATA seq values from missing FEC indexes when possible
-> solve parity recovery when missing shard count <= available repair count
```

FEC packets are control packets. Missing FEC sequence numbers do not generate NACK.

### Recover-success delivery flow

```text
one or more missing shards recovered
-> trim recovered bytes using FEC length metadata
-> create recovered DATA packet
-> register recovered seq in receive window
-> ACK recovered DATA seq once
-> cancel pending NACK
-> enqueue recovered DATA for application delivery
-> increment recovered_data_count
-> update recovered_loss_rate
```

Recovered DATA follows the same application delivery path as ordinary DATA, so application code can echo or consume it without a separate FEC-specific callback.

### Recover-fail NACK flow

```text
more missing shards than available repairs, or insufficient metadata
-> FEC cannot recover the full group
-> keep pending NACK entries
-> after fec_wait_ms, send NACK
-> sender retransmits cached DATA when available
-> increment unrecovered_data_count when NACK timeout is reached
-> decrement unrecovered_data_count if retransmitted DATA later arrives
-> update final_loss_rate
```

This behavior makes the current FEC boundary explicit: R2 can recover up to the available repair count when enough repair packets arrive. The default `balanced` profile emits up to two repairs, while the optional `strong` profile can emit up to three repairs for heavier loss experiments. Larger multi-loss groups still require fallback.

## Binary Control Payloads

ACK payload:

```text
uint32 seq
```

NACK payload:

```text
uint32 start, uint32 end
```

Multiple NACK ranges are encoded by concatenating range records.
Decoding rejects malformed ranges and payloads that would expand to more than 1024 sequence numbers.

## Metrics Model

Metrics distinguish packets seen on the wire from packets accepted into protocol state:

- `wire_received_*`: decoded packets observed at the transport boundary.
- `received_*`: packets accepted after peer binding, replay, deadline, and control replay checks.
- `dropped_*`: packets rejected after decode because of identity mismatch, replay, deadline, malformed HELLO, or similar policy checks.

This keeps experiment counters from treating duplicate or replayed packets as successfully accepted application/protocol input.

## State Cleanup

`ARQPConnection` prunes old retransmission cache entries, pending NACKs, FEC receive groups, and replay bookkeeping using a bounded TTL. DATA sequence tracking is also bounded by the replay window, preventing long-running connections from retaining unbounded per-sequence state.
