# ARQP-v2

[English](README.md) | [Korean](README.ko.md)

**ARQP-v2** is a priority-aware realtime UDP transport research prototype with FEC, delayed NACK, recovered DATA delivery, HMAC/AEAD security, and UDP baseline experiments.

It explores a practical networking question:

> Can a lightweight UDP protocol layer reduce final packet loss for important realtime packets without turning every packet into TCP-style reliable traffic?

ARQP-v2 combines packet priority classes, XOR-based FEC, delayed NACK fallback, recovered DATA delivery, and optional payload security. The repository includes the protocol implementation, UDP/TCP baselines, CSV experiment output, graph generation scripts, and tests.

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
* Priority-isolated FEC groups
* FEC group key: `(priority, fec_group_id)`
* FEC payload length metadata
* FEC shard sequence metadata for trailing-loss recovery
* Binary payload preservation, including payloads ending in `\x00`
* Pending NACK window: `max(20ms, smoothed_rtt_ms * 0.5)`
* NACK cancellation after successful FEC recovery
* Recovered DATA delivery into the application receive path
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

If `ARQP_SHARED_KEY` is missing, examples use a development key and print a warning.

---

## Experiments

Run ARQP-v2, UDP baseline, and TCP baseline experiments:

```powershell
python experiments/run_all_experiments.py --security hmac --trials 50 --drop-rates 0.0 0.05 0.1 0.2 0.3 --loss-model random
```

Run the same experiment with a burst loss model:

```powershell
python experiments/run_all_experiments.py --security hmac --trials 50 --drop-rates 0.0 0.05 0.1 0.2 0.3 --loss-model burst --results-dir results/burst
```

Run traffic mix experiments with different `R2_PROTECTED` ratios:

```powershell
python experiments/traffic_mix_experiment.py --security hmac --trials 50 --drop-rates 0.1 0.2 0.3 --r2-ratios 0.25 0.5 0.75
```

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
```

Generate graphs:

```powershell
python experiments/plot_results.py
```

Generated graph files:

```text
results/final_loss_rate.png
results/true_final_loss_rate.png
results/critical_delivery_rate.png
results/overhead_ratio.png
results/recovery_success.png
```

If these files are missing, run `run_all_experiments.py` first and then run `plot_results.py`.

---

## Experiment Summary

The following result was produced with:

```powershell
python experiments/run_all_experiments.py --security hmac --trials 50 --drop-rates 0.0 0.05 0.1 0.2 0.3 --loss-model random
```

<!-- arqp-results:start -->
| drop_rate | ARQP-v2 final loss | UDP final loss | ARQP-v2 critical delivery | UDP critical delivery | ARQP-v2 overhead ratio |
| --------: | -----------------: | -------------: | ------------------------: | --------------------: | ---------------------: |
| 0.00 | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 0.7645 |
| 0.05 | 0.0100 | 0.0550 | 1.0000 | 0.9300 | 0.7844 |
| 0.10 | 0.0200 | 0.1025 | 0.9900 | 0.8750 | 0.7892 |
| 0.20 | 0.0775 | 0.2175 | 0.9900 | 0.7650 | 0.8154 |
| 0.30 | 0.1075 | 0.3225 | 0.9650 | 0.6600 | 0.8243 |
<!-- arqp-results:end -->

In the simulated lossy environment, ARQP-v2 reduced final packet loss compared with the UDP baseline across all tested non-zero drop rates.

At 30% simulated DATA loss, ARQP-v2 reduced final loss from `0.3225` to `0.1050` and improved critical delivery from `0.6600` to `0.9700` compared with the UDP baseline.

The tradeoff is overhead. ARQP-v2 uses additional bytes for headers, ACK/NACK control, FEC repair packets, FEC metadata, retransmission attempts, and optional security metadata.

---

## Result Graphs

If these files are missing, run `python experiments/plot_results.py` after generating experiment CSVs.

![Final Loss Rate](results/final_loss_rate.png)

![True Final Loss Rate](results/true_final_loss_rate.png)

![Critical Delivery Rate](results/critical_delivery_rate.png)

![Overhead Ratio](results/overhead_ratio.png)

![Recovery Success](results/recovery_success.png)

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
| `overhead_ratio` | protocol overhead relative to total transmitted bytes |
| `recovery_success_count` | average FEC recoveries per trial |
| `average_delivery_latency_ms` | simulated average DATA delivery latency |
| `p95_delivery_latency_ms` | simulated p95 DATA delivery latency |

The expected research result is not zero overhead.

ARQP-v2 spends additional bandwidth to improve important packet delivery. The experiment checks whether that cost reduces final loss compared with plain UDP.

FEC repair packets include per-shard sequence metadata, so a trailing missing R2 shard can be inferred even when no later DATA packet creates a normal sequence gap. R2 uses adaptive weighted parity repairs: low estimated loss emits fewer repairs, while higher estimated loss emits two repairs and can recover up to two missing shards per group when both repairs arrive. Longer consecutive loss ranges can still exceed FEC capacity, so performance evaluation should use `true_final_loss_rate` together with `critical_delivery_rate`.

Summary:

> ARQP-v2 reduces final loss by using selective recovery for important packets, while exposing the bandwidth overhead required to do so.

See `docs/result_analysis.md` for a report-style interpretation.

---

## TCP Baseline Note

TCP and ARQP-v2 optimize for different goals.

TCP provides reliable ordered byte-stream delivery. ARQP-v2 provides selective recovery for priority-classified datagrams.

Therefore, TCP is included as a reference point, not as a direct replacement target. The main comparison target for packet-loss behavior is the UDP baseline.

---

## Limitations

See `docs/limitations.md`.

Short version:

* Default R2 FEC can recover up to two lost DATA shards per group when both repair packets arrive.
* Multiple losses beyond available repair count are not fully recoverable by the current FEC scheme.
* High drop-rate environments reduce recovery effectiveness.
* Experiments use local packet loss simulation.
* This is a research prototype, not a production transport.
* Production-grade congestion control is not fully implemented.
* QUIC DATAGRAM integration is future work.
* Larger Reed-Solomon, RaptorQ, or other advanced FEC schemes are future work.
* Large-scale multi-client validation is future work.
* Real wide-area network deployment testing is future work.

These limitations are intentional research boundaries, not hidden assumptions.

---

## Folder Structure

```text
src/arqp/              Protocol implementation
src/arqp/transport/    UDP transport and lossy transport wrappers
examples/              Local client/server demos
experiments/           ARQP, UDP, TCP experiments and plotting scripts
docs/                  Protocol notes, result analysis, limitations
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
94 passed
```

---

## Reproducibility Checklist

Before publishing or submitting the project, verify:

* `pytest` passes
* `ruff` and `mypy` pass
* `python -m build` succeeds
* wheel install/import smoke check succeeds
* `python experiments/arqp_benchmark.py --mode all --count 1000 --json` runs
* `run_all_experiments.py` runs
* `plot_results.py` runs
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
