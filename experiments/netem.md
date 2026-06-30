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

## Notes

- WSL often cannot control `netem` reliably. Prefer two Linux VMs or a Linux
  host with a separate test interface.
- Keep the same random seed and experiment arguments when comparing CSV/PNG
  outputs.
- Deadline-sensitive runs should record both `delivery_rate` and
  `deadline_miss_rate`; late packets are failures for realtime workloads even
  when they eventually arrive.
