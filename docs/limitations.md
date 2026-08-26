# ARQP-v2 Limitations

ARQP-v2 is a research prototype, not a commercial transport protocol.

The current design is intentionally small so that the recovery behavior can be inspected and measured clearly. The tradeoff is that several production-grade concerns remain out of scope.

## FEC Limits

- The default `balanced` R2 FEC profile uses up to two weighted parity repairs for a group of four DATA shards.
- The optional `strong` profile can emit up to three R2 repair shards for heavier loss experiments.
- R2 can recover up to the available repair count per group when enough repair packets arrive.
- If losses exceed the available repair count, recovery is limited.
- When FEC cannot recover the group, ARQP-v2 falls back to NACK.
- At high `drop_rate`, recovery success is limited by consecutive losses and retransmission loss.

## Experiment Limits

- Default CSV experiments use local packet loss simulation.
- `experiments/long_run_netem.py` provides a Linux `tc netem`/WAN echo measurement path, but those results depend on host kernel, NIC, VM, and interface configuration.
- The TCP baseline uses a controlled retransmission-delay model rather than kernel-level packet loss injection.
- The UDP baseline is intentionally simple and has no recovery path.

## Protocol Limits

- R1_FRESH is intentionally not recovered by default, so fresh-state traffic can be dropped without repair.
- The stable congestion controller provides priority shedding and pacing decisions, but it should not be considered production-grade congestion control.
- Key exchange is not implemented; AEAD uses a pre-shared key model.
- A single `ARQPConnection` binds to one remote address and remote connection ID; connection migration is not implemented.
- Replay protection is a bounded in-memory sequence window, not a full session resumption or key-rotation design.
- State cleanup uses local TTL and bounded windows; it is not a full production session lifecycle manager.
- HELLO validates preconfigured protocol/security/direction settings, but it is not a cryptographic key exchange.
- `SecurityMode.NONE` is restricted to loopback IP peers by default, but it remains unauthenticated and should not be used on real networks.
- QUIC DATAGRAM integration is future work.
- Full Reed-Solomon/RaptorQ-style FEC, connection migration, and large multi-client WAN validation remain future work.

## Streaming and Compute Limits

- `recv_many(max_packets=64)` is a bounded micro-batch receive API. It reduces repeated receive/cleanup calls, but it is not a distributed stream-processing engine.
- Packet decode, authentication, metrics, and FEC recovery currently execute synchronously in each connection's event path.
- The asyncio example keeps per-client protocol state, but recovery computation still runs on the event-loop thread. High connection counts need worker offload and queue-watermark backpressure.
- `UDPTransport` reuses its socket receive buffer, then creates an application-owned `bytes` value. End-to-end zero-copy delivery and SIMD-accelerated FEC are not implemented.
- Current benchmarks measure packet and loopback paths. A sustained multi-client streaming-load benchmark with queue depth, event-loop lag, throughput, and tail latency remains future work.

These boundaries distinguish the implemented transport micro-batching from general-purpose stream computation. The current design favors inspectable, bounded per-packet work for the research prototype.

## Deployment Status

This repository is intended for research experiments, competition submission, and portfolio demonstration. It is not a production-ready transport protocol.
