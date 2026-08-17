"""Long-run WAN/netem measurement harness for ARQP-v2.

The deterministic CSV experiments remain the default reproducibility path. This
script is for evidence runs on Linux hosts, VMs, or real WAN links where packets
actually traverse UDP sockets. It can optionally apply a tc netem profile before
running a long ARQP echo workload.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import statistics
import subprocess
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from common import DEFAULT_DEADLINE_MS, effective_deadline_ms

from arqp import ARQPConnection, PacketType, Priority, SecurityMode
from arqp.loss_estimator import LOSS_ESTIMATOR_MODES, LOSS_ESTIMATOR_ONLINE
from arqp.security import CLIENT_TO_SERVER, SERVER_TO_CLIENT
from arqp.transport.udp import UDPTransport

ROOT = Path(__file__).resolve().parents[1]


@dataclass(frozen=True, slots=True)
class NetemProfile:
    name: str
    loss_pct: float
    delay_ms: float
    jitter_ms: float
    correlation_pct: float = 0.0
    distribution: str = "normal"


NETEM_PROFILES: dict[str, NetemProfile] = {
    "clean": NetemProfile("clean", 0.0, 10.0, 1.0),
    "random_5": NetemProfile("random_5", 5.0, 50.0, 10.0),
    "random_30": NetemProfile("random_30", 30.0, 80.0, 20.0),
    "burst_10": NetemProfile("burst_10", 10.0, 60.0, 15.0, correlation_pct=40.0),
    "jitter_5": NetemProfile("jitter_5", 5.0, 40.0, 80.0),
}

WAN_FIELDS = [
    "profile",
    "duration_sec",
    "pps",
    "sent_packets",
    "received_echoes",
    "delivery_rate",
    "deadline_success_count",
    "deadline_miss_count",
    "deadline_success_rate",
    "deadline_miss_rate",
    "average_latency_ms",
    "p95_latency_ms",
    "payload_bytes",
]


def build_netem_command(interface: str, profile: NetemProfile) -> list[str]:
    command = ["tc", "qdisc", "replace", "dev", interface, "root", "netem"]
    if profile.loss_pct > 0:
        command.extend(["loss", f"{profile.loss_pct:g}%"])
        if profile.correlation_pct > 0:
            command.append(f"{profile.correlation_pct:g}%")
    if profile.delay_ms > 0:
        command.extend(["delay", f"{profile.delay_ms:g}ms", f"{profile.jitter_ms:g}ms"])
        if profile.distribution:
            command.extend(["distribution", profile.distribution])
    return command


def build_netem_cleanup_command(interface: str) -> list[str]:
    return ["tc", "qdisc", "del", "dev", interface, "root"]


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, round((pct / 100) * (len(ordered) - 1))))
    return ordered[index]


def write_manifest(path: Path, manifest: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def write_csv(path: Path, row: dict[str, float | int | str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as fp:
        writer = csv.DictWriter(fp, fieldnames=WAN_FIELDS)
        writer.writeheader()
        writer.writerow({field: row.get(field, 0.0) for field in WAN_FIELDS})


def run_command(command: list[str], dry_run: bool) -> None:
    printable = " ".join(command)
    if dry_run:
        print(f"dry-run: {printable}")
        return
    subprocess.run(command, check=True)


def wait_for_server_ready(process: subprocess.Popen[str], timeout_sec: float = 5.0) -> None:
    assert process.stdout is not None
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        line = process.stdout.readline()
        if "ARQP server listening" in line:
            return
        if process.poll() is not None:
            raise RuntimeError(f"local server exited early with code {process.returncode}")
    raise TimeoutError("local server did not become ready")


def start_local_server(args: argparse.Namespace) -> subprocess.Popen[str]:
    command = [
        sys.executable,
        str(ROOT / "examples" / "server.py"),
        "--host",
        args.server_host,
        "--port",
        str(args.port),
        "--security",
        args.security,
    ]
    env = os.environ.copy()
    env["PYTHONUNBUFFERED"] = "1"
    process = subprocess.Popen(
        command,
        cwd=ROOT,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    wait_for_server_ready(process)
    return process


def drain_incoming(conn: ARQPConnection, send_times: dict[int, float], latencies_ms: list[float]) -> None:
    while True:
        items = conn.recv_many()
        if not items:
            return
        for packet, _addr in items:
            if packet.packet_type != PacketType.DATA:
                continue
            prefix = b"server-echo:arqp-wan:"
            if not packet.payload.startswith(prefix):
                continue
            try:
                seq_text = packet.payload[len(prefix):].split(b":", 1)[0]
                seq = int(seq_text)
            except ValueError:
                continue
            sent_at = send_times.pop(seq, None)
            if sent_at is not None:
                latencies_ms.append((time.monotonic() - sent_at) * 1000)


def run_wan_client(args: argparse.Namespace) -> dict[str, float | int | str]:
    security_mode = SecurityMode.parse(args.security)
    server = (args.host, args.port)
    transport = UDPTransport(timeout=args.recv_timeout_ms / 1000)
    conn = ARQPConnection(
        transport,
        peer=server,
        security_mode=security_mode,
        tx_direction_id=CLIENT_TO_SERVER,
        rx_direction_id=SERVER_TO_CLIENT,
        fec_profile=args.fec_profile,
        loss_estimator_mode=args.loss_estimator,
        oracle_loss_rate=max(args.assumed_loss_rate, 0.0),
    )
    conn.send_hello()

    interval_sec = 1.0 / max(1.0, args.pps)
    deadline = time.monotonic() + args.duration_sec
    next_send = time.monotonic()
    seq = 0
    payload_bytes = 0
    send_times: dict[int, float] = {}
    latencies_ms: list[float] = []

    while time.monotonic() < deadline:
        now = time.monotonic()
        if now >= next_send:
            priority = Priority.R2_PROTECTED if seq % 2 == 0 else Priority.R1_FRESH
            payload = f"arqp-wan:{seq}:{priority.name}".encode()
            conn.send_data(payload, priority=priority, tick=seq)
            send_times[seq] = time.monotonic()
            payload_bytes += len(payload)
            seq += 1
            next_send += interval_sec
        drain_incoming(conn, send_times, latencies_ms)

    drain_deadline = time.monotonic() + args.drain_sec
    while time.monotonic() < drain_deadline and send_times:
        drain_incoming(conn, send_times, latencies_ms)
    conn.transport.close()

    received = len(latencies_ms)
    success_count = 0
    miss_count = 0
    for latency_ms in latencies_ms:
        if latency_ms <= effective_deadline_ms("R2_PROTECTED", args.deadline_ms):
            success_count += 1
        else:
            miss_count += 1

    return {
        "profile": args.profile,
        "duration_sec": args.duration_sec,
        "pps": args.pps,
        "sent_packets": seq,
        "received_echoes": received,
        "delivery_rate": received / seq if seq else 1.0,
        "deadline_success_count": success_count,
        "deadline_miss_count": miss_count,
        "deadline_success_rate": success_count / seq if seq else 1.0,
        "deadline_miss_rate": miss_count / seq if seq else 0.0,
        "average_latency_ms": statistics.fmean(latencies_ms) if latencies_ms else 0.0,
        "p95_latency_ms": percentile(latencies_ms, 95),
        "payload_bytes": payload_bytes,
    }


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run long ARQP UDP measurements under optional tc netem.")
    parser.add_argument("--profile", choices=sorted(NETEM_PROFILES), default="random_5")
    parser.add_argument("--interface", default="eth0")
    parser.add_argument("--apply-netem", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--server-host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=19007)
    parser.add_argument("--start-local-server", action="store_true")
    parser.add_argument("--security", choices=["none", "hmac", "aead"], default="hmac")
    parser.add_argument("--fec-profile", choices=["balanced", "strong"], default="balanced")
    parser.add_argument("--duration-sec", type=float, default=60.0)
    parser.add_argument("--drain-sec", type=float, default=5.0)
    parser.add_argument("--pps", type=float, default=20.0)
    parser.add_argument("--deadline-ms", type=float, default=DEFAULT_DEADLINE_MS)
    parser.add_argument(
        "--loss-estimator",
        choices=list(LOSS_ESTIMATOR_MODES),
        default=LOSS_ESTIMATOR_ONLINE,
        help="online (default) learns from observations; oracle uses --assumed-loss-rate",
    )
    parser.add_argument(
        "--assumed-loss-rate",
        type=float,
        default=0.05,
        help="loss rate used only when --loss-estimator oracle is selected",
    )
    parser.add_argument("--recv-timeout-ms", type=float, default=20.0)
    parser.add_argument("--results-dir", default="results/wan")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    profile = NETEM_PROFILES[args.profile]
    results_dir = Path(args.results_dir)
    netem_command = build_netem_command(args.interface, profile)
    cleanup_command = build_netem_cleanup_command(args.interface)
    manifest = {
        "profile": asdict(profile),
        "netem_command": netem_command,
        "cleanup_command": cleanup_command,
        "args": vars(args),
        "started_at_epoch_ms": int(time.time() * 1000),
    }
    server_process: subprocess.Popen[str] | None = None

    try:
        if args.apply_netem:
            if os.name == "nt":
                raise RuntimeError("tc netem requires Linux; run this script on a Linux host or VM")
            run_command(netem_command, args.dry_run)
        elif args.dry_run:
            run_command(netem_command, dry_run=True)
            run_command(cleanup_command, dry_run=True)

        if args.start_local_server and not args.dry_run:
            server_process = start_local_server(args)

        row = run_wan_client(args) if not args.dry_run else {
            "profile": args.profile,
            "duration_sec": args.duration_sec,
            "pps": args.pps,
            "sent_packets": 0,
            "received_echoes": 0,
            "delivery_rate": 0.0,
            "deadline_success_count": 0,
            "deadline_miss_count": 0,
            "deadline_success_rate": 0.0,
            "deadline_miss_rate": 0.0,
            "average_latency_ms": 0.0,
            "p95_latency_ms": 0.0,
            "payload_bytes": 0,
        }
        write_csv(results_dir / "wan_results.csv", row)
        manifest["completed_at_epoch_ms"] = int(time.time() * 1000)
        manifest["result"] = row
        write_manifest(results_dir / "wan_manifest.json", manifest)
        print(f"wrote {results_dir / 'wan_results.csv'}")
        print(f"wrote {results_dir / 'wan_manifest.json'}")
    finally:
        if args.apply_netem and not args.dry_run and os.name != "nt":
            run_command(cleanup_command, dry_run=False)
        if server_process is not None:
            server_process.terminate()
            try:
                server_process.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                server_process.kill()
                server_process.communicate(timeout=5)


if __name__ == "__main__":
    main()
