# ARQP-v2 Limitations

ARQP-v2 is a research prototype, not a commercial transport protocol.

The current design is intentionally small so that the recovery behavior can be inspected and measured clearly. The tradeoff is that several production-grade concerns remain out of scope.

## FEC Limits

- Current R2 FEC uses two weighted parity repairs for a group of four DATA shards.
- R2 can recover up to two lost DATA shards per group when enough repair packets arrive.
- If losses exceed the available repair count, recovery is limited.
- When FEC cannot recover the group, ARQP-v2 falls back to NACK.
- At high `drop_rate`, recovery success is limited by consecutive losses and retransmission loss.

## Experiment Limits

- Current experiments use local packet loss simulation.
- The experiments do not use OS-level network emulation such as `tc netem`.
- The TCP baseline uses a controlled retransmission-delay model rather than kernel-level packet loss injection.
- The UDP baseline is intentionally simple and has no recovery path.

## Protocol Limits

- R1_FRESH is intentionally not recovered by default, so fresh-state traffic can be dropped without repair.
- Congestion control is minimal and should not be considered production-ready.
- Key exchange is not implemented; AEAD uses a pre-shared key model.
- QUIC DATAGRAM integration is future work.

## Deployment Status

This repository is intended for research experiments, competition submission, and portfolio demonstration. It is not a production-ready transport protocol.
