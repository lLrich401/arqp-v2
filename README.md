# ARQP-v2

[English](README.md) | [Korean](README.ko.md)

**ARQP-v2** is a priority-aware realtime UDP transport research prototype with FEC, delayed NACK, recovered DATA delivery, HMAC/AEAD security, and UDP baseline experiments.

It explores a practical networking question:

> Can a lightweight UDP protocol layer reduce final packet loss for important realtime packets without turning every packet into TCP-style reliable traffic?

ARQP-v2 combines packet priority classes, XOR-based FEC, delayed NACK fallback, recovered DATA delivery, and optional payload security. The repository includes the protocol implementation, UDP/TCP baselines, CSV experiment output, graph generation scripts, and tests.

## One-command judge demo

After installation, one command tells the complete project story: the problem, a real injected packet loss, FEC recovery, delayed-NACK cancellation, application delivery, comparative UDP evidence, and the measured cost.

```bash
python contest_demo.py
```

This does not replay a prepared success log. It launches the localhost UDP server and client, deliberately drops one `R2_PROTECTED` packet, and verifies four required recovery events from the live output. A missing event prevents `DEMO PASS` and returns exit code `1`.

---

## Project Status

ARQP-v2 is currently released as a **v1.0.0rc1 research prototype**.

Recommended GitHub repository description:

```text
Priority-aware realtime UDP transport research prototype with FEC, delayed NACK, AEAD/HMAC, and UDP baseline experiments.
```

This project is **not** intended to replace TCP, QUIC, or production transport protocols. It demonstrates a focused research idea:

> Priority-aware recovery can reduce final packet loss for important realtime packets compared with plain UDP, while keeping the recovery policy selective rather than fully reliable.

---

## Problem

Realtime applications often contain mixed traffic:

* critical state that should arrive whenever possible
* protected realtime data that benefits from lightweight recovery
* fresh state where old packets are not worth recovering
* disposable updates where loss is acceptable

Plain UDP gives low latency but does not recover packet loss. TCP reliably delivers bytes, but retransmission and strict ordering can add latency that is not always appropriate for realtime state synchronization.

ARQP-v2 targets the middle ground:

> Protect important packets, avoid low-value recovery, and measure the overhead cost explicitly.

---

## Design Goal

ARQP-v2 is designed around one core idea:

> Not every packet deserves the same reliability.

Instead of treating all packets equally, ARQP-v2 classifies traffic by priority and applies different recovery policies depending on importance.

| Priority | Name | Purpose | Recovery Policy |
| --- | --- | --- | --- |
| `R3_CRITICAL` | Critical Reliable | control, session, critical commands | reliable handling / ACK-oriented |
| `R2_PROTECTED` | Protected Realtime | important realtime state | FEC + delayed NACK fallback |
| `R1_FRESH` | Fresh Realtime | state where old data becomes stale | usually no recovery |
| `R0_DISPOSABLE` | Disposable | low-value updates | loss accepted |

The main research target is `R2_PROTECTED` traffic.

---

## TCP / UDP / ARQP-v2 Comparison

### UDP Baseline

* low latency
* simple packet delivery
* no built-in recovery
* packet loss directly becomes final loss

### TCP Baseline

* reliable ordered byte-stream delivery
* strong correctness for complete delivery
* loss appears as retransmission latency
* less suitable when old realtime packets become stale

### ARQP-v2

* uses UDP as the carrier
* separates traffic by priority
* applies FEC to `R2_PROTECTED` packets
* waits briefly before sending NACK
* cancels NACK when FEC succeeds
* delivers recovered DATA back into the application receive path
* reports overhead ratio in experiment output

ARQP-v2 does not claim to be better than TCP in all cases. It focuses on realtime packet recovery where selective reliability is more useful than full byte-stream reliability.

---

## Core Features

* UDP-based realtime transport prototype
* HELLO preflight handshake with version, security-mode, and direction validation
* Priority-based packet classes: `R3_CRITICAL`, `R2_PROTECTED`, `R1_FRESH`, `R0_DISPOSABLE`
* `R2_PROTECTED` weighted parity FEC recovery
* Optional `strong` FEC profile for heavier burst-loss experiments
* Priority-isolated FEC groups
* FEC group key: `(priority, fec_group_id)`
* FEC payload length metadata
* FEC shard sequence metadata for trailing-loss recovery
* Per-priority adaptive FEC loss estimates
* Binary payload preservation, including payloads ending in `\x00`
* Pending NACK window: `max(20ms, smoothed_rtt_ms * 0.5)`
* NACK cancellation after successful FEC recovery
* Stable congestion decision helper with priority shedding and pacing hints
* Deadline-aware retransmission skip for packets that can no longer arrive in time
* Recovered DATA delivery into the application receive path
* Batch receive API: `recv_many(max_packets=64)`
* Deadline enforcement using serialized `sent_at_ms`
* Replay-window duplicate DATA/control suppression
* Separate wire, accepted, and dropped receive metrics
* Binary ACK/NACK payload formats
* HMAC authentication mode
* ChaCha20-Poly1305 AEAD payload encryption mode
* `SecurityMode.NONE` warning and loopback-only default restriction
* Lossy transport wrapper for experiments
* UDP baseline experiment
* TCP baseline experiment
* Local packet and connection loopback benchmarks
* Async multi-client echo server example
* Long-run WAN/netem measurement harness
* Paper-style performance report generator
* Parallel drop-rate experiment execution with `--jobs`
* CSV result generation
* PNG graph generation
* Pytest test suite

---

## Protocol Flow

### Normal DATA Flow

```text
Application payload
-> ARQP packet creation
-> priority assignment
-> optional FEC group insertion
-> optional HMAC / AEAD security
-> UDP send
-> receiver parses packet
-> receiver validates security
-> receiver processes DATA
-> receiver sends ACK when required
-> application receives DATA
```

### R2 Loss Recovery Flow

```text
R2 DATA packet is missing
-> receiver detects DATA sequence gap
-> receiver creates pending NACK
-> receiver waits for FEC repair packet
-> if FEC succeeds:
     recover DATA
     cancel pending NACK
     deliver recovered DATA to application
-> if FEC fails or timeout occurs:
     send NACK
```

### FEC Recovery Flow

```text
R2 DATA group
-> weighted FEC repair packets generated
-> up to two missing R2 DATA shards can be recovered in the default policy
-> recovered payload is restored using length metadata
-> missing sequence can be inferred from FEC metadata
-> recovered DATA is delivered like normal DATA
```

---

## Installation

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e .[dev]
```

---

## Run Local Demo

Start a server:

```powershell
python examples/server.py --security hmac --host 127.0.0.1 --port 19007
```

Or start the asyncio multi-client server:

```powershell
python examples/async_server.py --security hmac --host 127.0.0.1 --port 19007 --fec-profile strong --congestion-control
```

Start a client with one manual `R2_PROTECTED` DATA drop:

```powershell
python examples/client.py --security hmac --port 19007 --drop-data-seq 3
```

Expected recovery-related logs:

```text
sent hello seq=2147483648
recover-success priority=R2_PROTECTED missing_seq=3
nack-cancel missing_seq=3 reason=fec_recovered
received type=DATA payload=b'server-echo:arqp-random-999'
```

---

## AEAD Mode

ARQP-v2 supports ChaCha20-Poly1305 AEAD payload encryption.

```powershell
python examples/server.py --security aead --host 127.0.0.1 --port 19007
python examples/client.py --security aead --port 19007 --drop-data-seq 3
```

Supported security modes:

```text
none
hmac
aead
```

`none` is unauthenticated, warns at connection creation, and is restricted to loopback IP peers unless explicitly overridden in code.

For AEAD, set a shared key:

```powershell
$env:ARQP_SHARED_KEY="your-32-byte-or-derived-secret"
```

If `ARQP_SHARED_KEY` is missing, examples use a public development key and print a strong warning. That fallback is only for local demos/tests and is not safe for production.

---

## Experiments

Run ARQP-v2, UDP baseline, and TCP baseline experiments:

```powershell
python experiments/run_all_experiments.py --security aead --trials 300 --deadline-ms 100 --drop-rates 0.0 0.05 0.1 0.2 0.3 0.4 0.5 0.6 0.7 0.8 --results-dir results
```

Add `--jobs N` to cap parallel drop-rate workers. The default `--jobs 0` uses an automatic CPU/work-item limit.

Run the same experiment with a burst loss model:

```powershell
python experiments/run_all_experiments.py --security hmac --trials 300 --deadline-ms 100 --drop-rates 0.0 0.05 0.1 0.2 0.3 0.4 0.5 0.6 0.7 0.8 --loss-model burst --results-dir results/burst
```

Run traffic mix experiments with different `R2_PROTECTED` ratios:

```powershell
python experiments/traffic_mix_experiment.py --security hmac --trials 50 --drop-rates 0.1 0.2 0.3 --r2-ratios 0.25 0.5 0.75
```

Generate benchmark evidence:

```powershell
python experiments/arqp_benchmark.py --mode all --count 1000 --payload-size 128 --json --output results/benchmark.json
```

Generate a report-style performance summary:

```powershell
python experiments/generate_report.py --summary results/summary.csv --benchmark results/benchmark.json --output docs/performance_report.md
```

Run a Linux WAN/netem measurement against a local echo server:

```bash
python experiments/long_run_netem.py --profile random_5 --interface eth0 --apply-netem --start-local-server --duration-sec 600 --pps 20 --results-dir results/wan
```

Use `--dry-run` first to print the `tc netem` commands without applying them.

Update the English and Korean README result tables from `results/summary.csv`:

```powershell
python experiments/update_readme_results.py --readme README.md --summary results/summary.csv --language en
python experiments/update_readme_results.py --readme README.ko.md --summary results/summary.csv --language ko
```

Generated CSV files:

```text
results/arqp_results.csv
results/udp_results.csv
results/tcp_results.csv
results/summary.csv
results/burst/summary.csv
results/traffic_mix_results.csv
results/benchmark.json
```

Generate graphs:

```powershell
python experiments/plot_results.py --results-dir results
```

Generated graph files:

```text
results/final_loss_rate.png
results/true_final_loss_rate.png
results/critical_delivery_rate.png
results/deadline_miss_rate.png
results/critical_deadline_success_rate.png
results/recovery_success_rate.png
results/overhead_ratio.png
results/recovery_success.png
results/presentation_summary.png
```

If these files are missing, run `run_all_experiments.py` first and then run `plot_results.py --results-dir results`.

---

## Experiment Summary

The following result was produced with:

```powershell
python experiments/run_all_experiments.py --security aead --trials 300 --deadline-ms 100 --drop-rates 0.0 0.05 0.1 0.2 0.3 0.4 0.5 0.6 0.7 0.8 --results-dir results
```

<!-- arqp-results:start -->
| drop_rate | ARQP-v2 final loss | UDP final loss | ARQP-v2 critical delivery | UDP critical delivery | ARQP-v2 overhead ratio |
| --------: | -----------------: | -------------: | ------------------------: | --------------------: | ---------------------: |
| 0.00 | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 0.7235 |
| 0.05 | 0.0071 | 0.0521 | 1.0000 | 0.9358 | 0.7759 |
| 0.10 | 0.0167 | 0.0996 | 1.0000 | 0.8900 | 0.7867 |
| 0.20 | 0.0512 | 0.1929 | 1.0000 | 0.8025 | 0.8139 |
| 0.30 | 0.0904 | 0.2942 | 1.0000 | 0.7125 | 0.8263 |
| 0.40 | 0.1487 | 0.3917 | 0.9950 | 0.6175 | 0.8347 |
| 0.50 | 0.2167 | 0.4950 | 0.9692 | 0.5092 | 0.8410 |
| 0.60 | 0.3104 | 0.6017 | 0.9033 | 0.3958 | 0.8448 |
| 0.70 | 0.4417 | 0.7008 | 0.7742 | 0.3025 | 0.8470 |
| 0.80 | 0.6150 | 0.8058 | 0.5625 | 0.1992 | 0.8488 |
<!-- arqp-results:end -->

In the simulated lossy environment, ARQP-v2 reduces final packet loss compared with the UDP baseline across the tested non-zero drop rates.

The generated table above is the source of truth for the exact numbers. It is updated directly from `results/summary.csv`.

The tradeoff is overhead. ARQP-v2 uses additional bytes for headers, ACK/NACK control, FEC repair packets, FEC metadata, retransmission attempts, and optional security metadata.

---

## Result Graphs

If these files are missing, run `python experiments/plot_results.py --results-dir results` after generating experiment CSVs.

![Final Loss Rate](results/final_loss_rate.png)

![True Final Loss Rate](results/true_final_loss_rate.png)

![Critical Delivery Rate](results/critical_delivery_rate.png)

![Deadline Miss Rate](results/deadline_miss_rate.png)

![Critical Deadline Success Rate](results/critical_deadline_success_rate.png)

![Recovery Success Rate](results/recovery_success_rate.png)

![Overhead Ratio](results/overhead_ratio.png)

![Recovery Success](results/recovery_success.png)

![Presentation Summary](results/presentation_summary.png)

---

## Result Interpretation

Important columns:

| Column | Meaning |
| --- | --- |
| `raw_loss_rate` | DATA sequence gaps observed before recovery |
| `detected_loss_rate` | receiver-observed sequence gap loss |
| `recovery_fail_rate` | detected losses still unrecovered after FEC/NACK processing |
| `true_final_loss_rate` | actual delivery failure rate: `1 - delivered_data_packets / expected_data_packets` |
| `final_loss_rate` | kept for compatibility; in current experiment output this follows `true_final_loss_rate` |
| `critical_delivery_rate` | delivery rate for important traffic |
| `deadline_success_rate` | delivered-before-deadline DATA packets divided by expected DATA packets |
| `deadline_miss_rate` | delivered-after-deadline DATA packets divided by expected DATA packets |
| `critical_deadline_success_rate` | deadline success rate for `R2_PROTECTED` and `R3_CRITICAL` packets |
| `critical_deadline_miss_rate` | deadline miss rate for `R2_PROTECTED` and `R3_CRITICAL` packets |
| `overhead_ratio` | protocol overhead relative to total transmitted bytes |
| `recovery_attempt_count` | detected missing DATA packets that ARQP-v2 attempted to recover |
| `recovery_success_count` | average FEC recoveries per trial |
| `recovery_success_rate` | recovery successes divided by recovery attempts |
| `recovered_critical_packets` | recovered important packets |
| `recovered_normal_packets` | recovered non-critical packets |
| `average_delivery_latency_ms` | simulated average DATA delivery latency |
| `p95_delivery_latency_ms` | simulated p95 DATA delivery latency |

The expected research result is not zero overhead.

ARQP-v2 spends additional bandwidth to improve important packet delivery. The experiment checks whether that cost reduces final loss compared with plain UDP.

FEC repair packets include per-shard sequence metadata, so a trailing missing R2 shard can be inferred even when no later DATA packet creates a normal sequence gap. R2 uses adaptive weighted parity repairs: zero or very low estimated loss can skip repair shards to reduce overhead, while higher estimated loss emits repairs and can recover up to the available repair count when enough repairs arrive. The published CSV results use the default `balanced` profile; the optional `strong` profile is for heavier loss experiments. Longer consecutive loss ranges can still exceed FEC capacity, so performance evaluation should use `true_final_loss_rate` together with `critical_delivery_rate`.

Summary:

> ARQP-v2 reduces final loss by using selective recovery for important packets, while exposing the bandwidth overhead required to do so.

See `docs/result_analysis.md` for a report-style interpretation.

---

## TCP Baseline Note

TCP and ARQP-v2 optimize for different goals.

TCP provides reliable ordered byte-stream delivery. ARQP-v2 provides selective recovery for priority-classified datagrams.

The TCP-like baseline keeps high delivery rate, but models retransmission latency and deadline misses under loss. This shows why reliable delivery can still be unsuitable for realtime state: late packets can become useless even when eventually delivered.

Therefore, TCP is included as a realtime tradeoff reference point, not as a direct replacement target. The main comparison target for packet-loss behavior is the UDP baseline.

---

## Limitations

See `docs/limitations.md`.

`recv_many(max_packets=64)` is a bounded receive micro-batch, not a distributed stream-processing engine. Packet decode, authentication, and FEC recovery currently run synchronously in each connection's event path. Large multi-client deployments still need worker offload, queue-watermark backpressure, and dedicated streaming-load benchmarks.

Short version:

* The default `balanced` R2 FEC profile can recover up to two lost DATA shards per group when enough repair packets arrive.
* The optional `strong` FEC profile can emit up to three R2 repair shards for heavier loss experiments.
* Multiple losses beyond available repair count are not fully recoverable by FEC alone.
* High drop-rate environments reduce recovery effectiveness.
* Default CSV experiments use local packet loss simulation; `experiments/long_run_netem.py` is available for Linux WAN/netem evidence.
* This is a research prototype, not a production transport.
* The stable congestion controller provides priority shedding and pacing decisions, but it is not production-grade congestion control.
* QUIC DATAGRAM integration is future work.
* Full Reed-Solomon/RaptorQ-style coding, connection migration, and very large multi-client WAN validation remain future work.

These limitations are intentional research boundaries, not hidden assumptions.

---

## Folder Structure

```text
src/arqp/              Protocol implementation
src/arqp/transport/    UDP transport and lossy transport wrappers
examples/              Local client/server demos
experiments/           ARQP, UDP, TCP experiments and plotting scripts
docs/                  Protocol spec, threat model, result analysis, limitations
tests/                 Pytest coverage
results/               Generated CSV and PNG experiment outputs
```

---

## Testing

Run the full test suite:

```powershell
pytest
```

Expected result:

```text
118 passed
```

---

## Reproducibility Checklist

Before publishing or submitting the project, verify:

* `pytest` passes
* `ruff` and `mypy` pass
* `python -m build` succeeds
* wheel install/import smoke check succeeds
* `python experiments/arqp_benchmark.py --mode all --count 1000 --payload-size 128 --json --output results/benchmark.json` runs
* `python experiments/generate_report.py --summary results/summary.csv --benchmark results/benchmark.json --output docs/performance_report.md` runs
* `python experiments/long_run_netem.py --profile random_5 --interface eth0 --dry-run --results-dir results/wan` runs
* benchmark smoke tests cover packet encode/decode and in-memory loopback paths
* `python experiments/run_all_experiments.py --security aead --trials 300 --deadline-ms 100 --drop-rates 0.0 0.05 0.1 0.2 0.3 0.4 0.5 0.6 0.7 0.8 --results-dir results` runs
* `python experiments/run_all_experiments.py --security aead --trials 300 --deadline-ms 100 --drop-rates 0.0 0.05 0.1 0.2 0.3 0.4 0.5 0.6 0.7 0.8 --results-dir results --jobs 4` runs
* `python experiments/plot_results.py --results-dir results` runs
* example client/server smoke test passes
* UDP baseline comparison is available
* TCP baseline reference is available
* `results/summary.csv` is generated
* result graphs are generated
* limitations are documented
* README contains experiment results
* license file exists

---

## Release Notes

Recommended release tag:

```text
v1.0.0rc1
```

See [RELEASE_NOTES.md](RELEASE_NOTES.md).

---

## License

This project is released under the MIT License.

Copyright (c) 2026 lLrich

See [LICENSE](LICENSE).
