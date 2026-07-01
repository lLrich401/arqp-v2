# Experiments

ARQP-v2 includes deterministic local experiments for comparing ARQP-v2, UDP, and a TCP-like reliability baseline under simulated packet loss.

## Run All Experiments

```powershell
python experiments/run_all_experiments.py --security aead --trials 300 --deadline-ms 100 --drop-rates 0.0 0.05 0.1 0.2 0.3 0.4 0.5 0.6 0.7 0.8 --results-dir results
python experiments/plot_results.py --results-dir results
```

Experiment runners support drop-rate parallelism:

```powershell
python experiments/run_all_experiments.py --security aead --trials 300 --deadline-ms 100 --drop-rates 0.0 0.05 0.1 0.2 0.3 0.4 0.5 0.6 0.7 0.8 --results-dir results --jobs 4
```

Use `--jobs 0` for automatic CPU/work-item sizing, or `--jobs 1` for fully sequential execution.

Local microbenchmarks are available for packet encode/decode and in-memory
connection loopback overhead:

```powershell
python experiments/arqp_benchmark.py --mode all --count 1000 --payload-size 128 --json --output results/benchmark.json
```

For Linux network emulation profiles, see `experiments/netem.md`.

For a long-running UDP socket measurement under Linux `tc netem`, use:

```bash
python experiments/long_run_netem.py --profile random_5 --interface eth0 --dry-run --results-dir results/wan
python experiments/long_run_netem.py --profile random_5 --interface eth0 --apply-netem --start-local-server --duration-sec 600 --pps 20 --results-dir results/wan
```

The first command prints the `tc` commands without changing the host. The second
command applies netem, starts a local ARQP echo server, records echo latency and
deadline results, and writes `results/wan/wan_manifest.json` plus
`results/wan/wan_results.csv`.

Generate the report-style performance analysis:

```powershell
python experiments/generate_report.py --summary results/summary.csv --benchmark results/benchmark.json --output docs/performance_report.md
```

Outputs:

- `results/arqp_results.csv`
- `results/udp_results.csv`
- `results/tcp_results.csv`
- `results/summary.csv`
- `results/true_final_loss_rate.png`
- `results/critical_delivery_rate.png`
- `results/deadline_miss_rate.png`
- `results/critical_deadline_success_rate.png`
- `results/recovery_success_rate.png`
- `results/overhead_ratio.png`
- `results/presentation_summary.png`
- `results/benchmark.json`
- `docs/performance_report.md`
- `results/wan/wan_manifest.json` when running the netem harness
- `results/wan/wan_results.csv` when running the netem harness

## Metrics

- `true_final_loss_rate`: fraction of DATA packets that never reached the receiver.
- `critical_delivery_rate`: delivery rate for `R2_PROTECTED` and `R3_CRITICAL` packets.
- `deadline_success_count`: delivered DATA packets that arrived before their evaluation deadline.
- `deadline_miss_count`: delivered DATA packets that arrived after their evaluation deadline.
- `deadline_success_rate`: deadline successes divided by expected DATA packets.
- `deadline_miss_rate`: deadline misses divided by expected DATA packets.
- `critical_deadline_success_rate`: deadline success rate for critical/protected packets.
- `critical_deadline_miss_rate`: deadline miss rate for critical/protected packets.
- `recovery_attempt_count`: detected missing DATA packets that ARQP-v2 attempted to recover.
- `recovery_success_count`: recovered DATA packets. This field is preserved for compatibility.
- `recovery_fail_count`: detected recovery failures that remained unrecovered.
- `recovery_success_rate`: recovery successes divided by recovery attempts.
- `recovered_critical_packets`: recovered `R2_PROTECTED` or `R3_CRITICAL` packets.
- `recovered_normal_packets`: recovered non-critical packets.
- `overhead_ratio`: protocol overhead bytes divided by total bytes.

R2 FEC uses adaptive overhead tuning. At zero or very low estimated loss it can
skip repair shards, and once the estimated loss crosses the R2 threshold it
emits weighted repair shards for protected packets.

The default `balanced` FEC profile is the source of truth for the published CSV
results. Use `ARQPConnection(fec_profile="strong")` or the async server
`--fec-profile strong` flag for heavier loss experiments where up to three R2
repair shards per group are acceptable.

## Why Deadline Miss Rate Matters

Realtime communication can fail even when a packet eventually arrives. A late state update, safety alert, or sensor reading may be useless after its deadline. ARQP-v2 therefore reports both reliability and realtime usefulness.

The default experiment deadline is `100ms`. If a priority already defines a stricter deadline, the stricter priority deadline is used.

## TCP-like Baseline

The TCP-like baseline keeps `delivery_rate` high because reliable streams retransmit lost data. It also models retransmission latency. Under loss, packets still arrive, but more of them miss the realtime deadline.

This shows the intended tradeoff:

- UDP is fast but loses packets.
- TCP-like delivery is reliable but can be late.
- ARQP-v2 selectively recovers important packets while tracking both final loss and deadline misses.

## Reproducibility

Run the full quality gate before comparing results:

```powershell
python -m ruff check .
python -m mypy
python -m pytest
python -m compileall -q src tests examples experiments
python -m build
```

When comparing real-network profiles, record the exact `tc netem` profile,
security mode, trial count, drop-rate list, and deadline value beside the CSV
and PNG outputs.
