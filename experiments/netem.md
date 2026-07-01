# Linux netem profiles

Use these commands on a Linux host or VM to emulate real network loss and
latency before running the example client/server or packet capture workflows.
Replace `eth0` with the interface that carries the test traffic.

## Quick random-loss profile

```bash
sudo tc qdisc replace dev eth0 root netem loss 5% delay 50ms 10ms distribution normal
```

## Heavy random-loss profile

```bash
sudo tc qdisc replace dev eth0 root netem loss 30% delay 80ms 20ms distribution normal
```

## Burst-loss profile

```bash
sudo tc qdisc replace dev eth0 root netem loss 10% 40% delay 60ms 15ms distribution normal
```

The second loss value is correlation. Higher correlation creates clustered loss
and is a useful stress test for the current FEC/NACK recovery limits.

## High-jitter realtime profile

```bash
sudo tc qdisc replace dev eth0 root netem loss 5% delay 40ms 80ms distribution normal
```

This profile is useful for checking deadline miss behavior even when final
delivery remains high.

## Cleanup

```bash
sudo tc qdisc del dev eth0 root
```

## Long-run ARQP harness

`experiments/long_run_netem.py` can apply one of the profiles, run an actual UDP
ARQP echo workload, and save a manifest plus CSV evidence:

```bash
python experiments/long_run_netem.py --profile random_5 --interface eth0 --dry-run --results-dir results/wan
python experiments/long_run_netem.py --profile random_5 --interface eth0 --apply-netem --start-local-server --duration-sec 600 --pps 20 --results-dir results/wan
```

Outputs:

- `results/wan/wan_manifest.json`: profile, `tc` commands, and run arguments.
- `results/wan/wan_results.csv`: sent/echoed packets, delivery rate, deadline miss rate, and latency summary.

For two-host WAN tests, start `examples/async_server.py` or `examples/server.py`
on the receiver and run `long_run_netem.py` on the sender without
`--start-local-server`.

## Notes

- WSL often cannot control `netem` reliably. Prefer two Linux VMs or a Linux
  host with a separate test interface.
- Keep the same random seed and experiment arguments when comparing CSV/PNG
  outputs.
- Deadline-sensitive runs should record both `delivery_rate` and
  `deadline_miss_rate`; late packets are failures for realtime workloads even
  when they eventually arrive.
