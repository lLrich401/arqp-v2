# ARQP-v2 Performance Report

## Abstract

ARQP-v2 is a priority-aware realtime UDP transport prototype. The evaluation compares ARQP-v2 against plain UDP and a TCP-like reliability baseline under controlled packet loss. The main result at 30.00% simulated loss is that ARQP-v2 lowers final loss from 29.42% to 9.04% while keeping protected/critical delivery 28.75% higher than UDP.

## Methodology

- Protocols: ARQP-v2, UDP baseline, TCP-like retransmission-latency baseline.
- Workload: alternating `R2_PROTECTED` and `R1_FRESH` realtime packets.
- Deadline model: global 100 ms evaluation deadline unless a priority is stricter.
- Main command: `python experiments/run_all_experiments.py --security aead --trials 300 --deadline-ms 100 --drop-rates 0.0 0.05 0.1 0.2 0.3 0.4 0.5 0.6 0.7 0.8 --results-dir results`.
- Graph command: `python experiments/plot_results.py --results-dir results`.

## Key Results

| Drop | ARQP final loss | UDP final loss | Loss reduction | ARQP critical delivery | UDP critical delivery | TCP deadline miss | ARQP deadline miss | ARQP overhead |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 30.00% | 9.04% | 29.42% | 69.26% | 100.00% | 71.25% | 30.75% | 0.00% | 0.8263 |

At the highest configured drop rate (80.00%), ARQP-v2 still reports critical delivery of 56.25%, while UDP critical delivery is 19.92%. This highlights the intended tradeoff: ARQP spends overhead selectively to preserve important realtime packets.

## TCP-like Baseline Interpretation

The TCP-like baseline keeps delivery high by modeling retransmission, but retransmission increases latency. This is why the report includes deadline miss rate alongside delivery rate. A packet that arrives after its realtime deadline is counted as a realtime failure even when it eventually arrives.

## Local Microbenchmark Evidence

| Benchmark | Messages | Payload bytes | msg/s | p95 latency ms | Peak memory bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| packet_encode_decode | 1000 | 128 | 54053.18 | 0.0188 | 34111 |
| connection_loopback | 1000 | 128 | 2919.04 | 0.3862 | 192504 |


## WAN/netem Evidence

No WAN/netem CSV was provided. Use `experiments/long_run_netem.py` for physical-link evidence.


## Threats To Validity

- The deterministic CSV experiments are simulations, not packet captures from kernel TCP or production WAN traffic.
- The TCP-like baseline models retransmission latency and reliability, but it is not a full TCP congestion-control implementation.
- The WAN/netem harness depends on host kernel, NIC, VM, and `tc` behavior; record manifest files with every run.
- ARQP-v2 uses a pre-shared key model and is not production-ready.

## Reproducibility Checklist

- Commit the exact source revision.
- Save `results/summary.csv`, all PNG graphs, and `results/benchmark.json`.
- For netem/WAN runs, save `results/wan/wan_manifest.json` and `results/wan/wan_results.csv`.
- Re-run `python -m ruff check .`, `python -m mypy`, `python -m pytest`, `python -m compileall -q src tests examples experiments`, and `python -m build`.
