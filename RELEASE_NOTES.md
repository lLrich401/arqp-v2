# Release Notes

## v1.0-research

This release packages ARQP-v2 as a research-ready prototype for GitHub publication, competition submission, and portfolio review.

## Implemented Features

- UDP-based ARQP packet transport
- Priority classes: R3_CRITICAL, R2_PROTECTED, R1_FRESH, R0_DISPOSABLE
- Priority-isolated FEC groups using `(priority, fec_group_id)`
- R2_PROTECTED weighted parity FEC repair generation and recovery
- FEC payload length metadata for binary-safe recovery
- FEC shard sequence metadata for trailing-loss recovery
- Two-repair R2 policy for recovering up to two missing shards per group
- Adaptive R2 repair count based on estimated loss
- Random and burst loss experiment modes
- Traffic mix experiment for different R2/R1 ratios
- Simulated DATA delivery latency metrics
- README result table generation from `results/summary.csv`
- Pending NACK wait window and NACK cancellation after FEC recovery
- NACK fallback retransmission handling in the integrated experiment
- Recovered DATA delivery into the application receive path
- Binary ACK and NACK range payloads
- HMAC authentication mode
- ChaCha20-Poly1305 AEAD payload encryption mode
- Manual, random, and burst packet drop simulation
- UDP baseline experiment
- TCP baseline latency experiment
- Integrated ARQP/UDP/TCP experiment runner
- CSV and PNG result generation

## Experiment Summary

The integrated experiment compares ARQP-v2, UDP, and TCP over drop rates:

```text
0.0, 0.05, 0.1, 0.2, 0.3
```

The generated `results/summary.csv` shows:

- UDP `final_loss_rate` increases as `drop_rate` increases.
- ARQP-v2 keeps `final_loss_rate` lower than UDP under nonzero loss.
- ARQP-v2 keeps `critical_delivery_rate` higher than UDP in the tested range.
- ARQP-v2 introduces overhead, reported as `overhead_ratio`.

## Test Result

Current validation:

```text
71 passed
```

## Known Limitations

- R2 FEC can recover up to two losses per group when both repair packets arrive.
- Larger multi-loss groups require NACK fallback.
- High drop rates reduce recovery effectiveness.
- Experiments use local packet loss simulation.
- AEAD uses a pre-shared key model.
- This is a research prototype, not a commercial protocol implementation.

## Future Work

- Add larger Reed-Solomon or fountain-code style FEC for heavier burst loss.
- Add stronger congestion control.
- Add real network emulation experiments with delay, jitter, and burst loss.
- Add QUIC DATAGRAM integration.
- Add key exchange and session negotiation.
- Expand workloads beyond the current fixed payload set.
