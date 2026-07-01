# Release Notes

## Unreleased

### Performance and Reliability

- Added `experiments/arqp_benchmark.py` for local packet encode/decode and in-process connection loopback benchmarks.
- Added JSON benchmark output support for reproducible performance evidence.
- Reduced packet HMAC overhead by signing header and payload chunks without concatenating them first.
- Reused `struct.Struct` instances for packet headers and control payloads.
- Reused `struct.Struct` instances for FEC repair metadata and cached GF(256) multiplication tables.
- Cached FEC coefficient rows used by weighted repair generation and multi-shard recovery.
- Reused the UDP receive buffer through `recvfrom_into`.
- Added `recv_many()` for batched receive processing with one pending-NACK flush and cleanup pass per batch.
- Updated example client/server and local experiments to use batched receive paths.
- Switched the application receive queue to `deque` for constant-time delivery.
- Made FEC adaptation consume raw/final loss and jitter-aware per-priority effective loss estimates.
- Tuned R2 FEC overhead so zero or very low estimated loss can skip repair shards.
- Added `--jobs` to experiment runners for parallel drop-rate execution.
- Coalesced due NACKs into range payloads and added jitter-aware exponential NACK backoff.
- Skipped retransmission of cached DATA packets that can no longer meet their realtime deadline.
- Added deadline success/miss metrics to ARQP, UDP, TCP-like experiments, and summary CSV output.
- Updated the TCP-like baseline to model retransmission latency and realtime deadline misses while preserving high delivery rate.
- Extended default experiment drop rates to `0.0..0.8` and default all-experiment trials to `300`.
- Added recovery attempt/success/failure rates and recovered critical/normal packet counters.
- Added deadline and presentation-oriented plots.
- Added experiment, protocol spec, threat model, SDG use-case, security, and contributing documentation.
- Added benchmark smoke tests and Linux `netem` reproducibility profiles.
- Strengthened the AEAD development-key warning when `ARQP_SHARED_KEY` is not set.
- Added selectable FEC profiles, including `strong` for heavier R2 repair experiments.
- Added a stable congestion decision helper with priority shedding, pacing hints, and recovery hysteresis.
- Added `examples/async_server.py` for asyncio multi-client ARQP echo serving.
- Added `experiments/long_run_netem.py` for long-running UDP socket measurements under Linux `tc netem` or real WAN links.
- Added `experiments/generate_report.py` and `docs/performance_report.md` for paper-style performance analysis.

## v1.0.0rc1

This release candidate tightens the protocol surface and project quality gates. It includes a wire-format breaking change from packet version 2 to version 3.

### Breaking Changes

- Wire protocol version is now `3`.
- The fixed ARQP header now serializes `sent_at_ms`, increasing the header from 29 bytes to 37 bytes.
- `SecurityMode.NONE` warns at construction time and blocks non-loopback IP peers unless `allow_insecure_remote=True` is passed.

### Added

- HELLO preflight control packet with version, security-mode, and direction validation.
- Optional `require_handshake=True` mode to block DATA sends until HELLO completes.
- Remote address and remote `connection_id` binding for each `ARQPConnection`.
- DATA/control replay windows that suppress duplicate DATA delivery and duplicate control reprocessing.
- Receiver-side deadline enforcement using serialized `sent_at_ms`.
- Separate `wire_received_*`, accepted `received_*`, and `dropped_*` metrics.
- TTL/window cleanup for retransmission cache, pending NACKs, FEC receive groups, and replay bookkeeping.
- NACK range expansion limit to avoid oversized control payload processing.
- Stronger default connection IDs using `secrets.randbits`.
- GitHub Actions CI for lint, type check, tests, compile check, and package build.
- Ruff and mypy configuration.
- `py.typed` marker for typed package consumers.
- Subprocess smoke test for `examples/server.py` and `examples/client.py`.
- Wheel/sdist packaging validation.

### Experiment Refresh

- Regenerated random-loss ARQP/UDP/TCP CSVs and summary.
- Regenerated burst-loss summary.
- Regenerated traffic-mix CSV.
- Regenerated PNG result graphs.
- Updated README result tables from the refreshed summary.

### Validation

Current local validation:

```text
ruff: all checks passed
mypy: no issues found in 18 source files
pytest: 97 passed
compileall: passed
python -m build: built sdist and wheel
wheel install/import smoke check: passed
```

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
97 passed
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
