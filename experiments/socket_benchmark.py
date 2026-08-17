"""Real-socket UDP / TCP / ARQP-v2 comparison harness.

Unlike ``run_loss_experiment.py`` (in-process deterministic simulation), every
run here goes through actual kernel sockets:

* ``udp``  - raw ``SOCK_DGRAM`` echo, no reliability.
* ``tcp``  - real ``SOCK_STREAM`` echo with length-prefixed framing.
* ``arqp`` - ARQP-v2 over :class:`arqp.transport.udp.UDPTransport`.

Network conditions are expected to be supplied by the kernel (``tc netem``)
rather than emulated in Python. Use ``--netem-check`` to print the exact
commands for the interface that actually carries the traffic.

netem interface guidance
------------------------
``tc qdisc ... dev eth0`` has **no effect on loopback traffic**. When client and
server run on the same host (the default here) the packets never leave ``lo``,
so the qdisc must be installed on ``lo``::

    sudo tc qdisc replace dev lo root netem loss 5% delay 20ms 5ms distribution normal
    sudo tc qdisc del dev lo root

Note that ``dev lo`` applies the delay/loss once per direction on the same
interface, so a round trip sees the configured delay twice. For a cleaner
setup use a veth pair or two hosts and apply netem to the egress interface of
each side.
"""

from __future__ import annotations

import argparse
import json
import socket
import struct
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from common import (
    DEFAULT_DEADLINE_MS,
    PAYLOADS,
    build_payloads,
    build_priority_mix,
    experiment_metadata,
    normalize_priority_ratios,
    percentile,
    priority_ratios_from_args,
    summarize_samples,
    write_csv,
    write_manifest,
)

from arqp import ARQPConnection, PacketType, Priority, SecurityMode
from arqp.loss_estimator import LOSS_ESTIMATOR_MODES, LOSS_ESTIMATOR_ONLINE
from arqp.security import CLIENT_TO_SERVER, SERVER_TO_CLIENT
from arqp.transport.udp import UDPTransport

LOOPBACK = "127.0.0.1"
TRANSPORTS = ("udp", "tcp", "arqp")
LENGTH_PREFIX = struct.Struct("!I")

FIELDS = [
    "transport",
    "packet_count",
    "sent_packets",
    "delivered_packets",
    "delivery_rate",
    "loss_rate",
    "on_time_packets",
    "late_packets",
    "on_time_delivery_rate",
    "late_delivery_rate",
    "realtime_success_rate",
    "deadline_miss_rate",
    "average_rtt_ms",
    "median_rtt_ms",
    "p95_rtt_ms",
    "p99_rtt_ms",
    "rtt_std_ms",
    "rtt_ci95_low",
    "rtt_ci95_high",
    "wall_clock_ms",
]


@dataclass(slots=True)
class TrialResult:
    transport: str
    sent_packets: int
    delivered_packets: int
    on_time_packets: int
    rtts_ms: list[float] = field(default_factory=list)
    wall_clock_ms: float = 0.0

    def to_row(self) -> dict[str, float]:
        stats = summarize_samples(self.rtts_ms)
        sent = max(1, self.sent_packets)
        late = self.delivered_packets - self.on_time_packets
        return {
            "packet_count": float(self.sent_packets),
            "sent_packets": float(self.sent_packets),
            "delivered_packets": float(self.delivered_packets),
            "delivery_rate": self.delivered_packets / sent,
            "loss_rate": 1.0 - (self.delivered_packets / sent),
            "on_time_packets": float(self.on_time_packets),
            "late_packets": float(late),
            "on_time_delivery_rate": self.on_time_packets / sent,
            "late_delivery_rate": late / sent,
            "realtime_success_rate": self.on_time_packets / sent,
            "deadline_miss_rate": late / sent,
            "average_rtt_ms": stats["mean"],
            "median_rtt_ms": stats["median"],
            "p95_rtt_ms": stats["p95"],
            "p99_rtt_ms": stats["p99"],
            "rtt_std_ms": stats["std"],
            "rtt_ci95_low": stats["ci95_low"],
            "rtt_ci95_high": stats["ci95_high"],
            "wall_clock_ms": self.wall_clock_ms,
        }


class UDPEchoServer:
    """Blocking UDP echo server running on a background thread."""

    def __init__(self, host: str = LOOPBACK) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((host, 0))
        self.sock.settimeout(0.2)
        self.address: tuple[str, int] = self.sock.getsockname()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                data, addr = self.sock.recvfrom(65535)
            except (TimeoutError, OSError):
                continue
            try:
                self.sock.sendto(data, addr)
            except OSError:
                continue

    def close(self) -> None:
        self._stop.set()
        self._thread.join(timeout=2.0)
        self.sock.close()


class TCPEchoServer:
    """Blocking TCP echo server with 4-byte length-prefixed framing."""

    def __init__(self, host: str = LOOPBACK) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((host, 0))
        self.sock.listen(4)
        self.sock.settimeout(0.2)
        self.address: tuple[str, int] = self.sock.getsockname()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                client, _addr = self.sock.accept()
            except (TimeoutError, OSError):
                continue
            threading.Thread(target=self._handle, args=(client,), daemon=True).start()

    def _handle(self, client: socket.socket) -> None:
        client.settimeout(0.5)
        with client:
            while not self._stop.is_set():
                header = recv_exactly(client, LENGTH_PREFIX.size)
                if header is None:
                    return
                (length,) = LENGTH_PREFIX.unpack(header)
                body = recv_exactly(client, length)
                if body is None:
                    return
                try:
                    client.sendall(header + body)
                except OSError:
                    return

    def close(self) -> None:
        self._stop.set()
        self._thread.join(timeout=2.0)
        self.sock.close()


def recv_exactly(sock: socket.socket, size: int) -> bytes | None:
    chunks: list[bytes] = []
    remaining = size
    while remaining > 0:
        try:
            chunk = sock.recv(remaining)
        except (TimeoutError, OSError):
            return None
        if not chunk:
            return None
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def run_udp_trial(
    payloads: list[bytes],
    deadline_ms: float,
    timeout_ms: float,
    pacing_ms: float,
) -> TrialResult:
    server = UDPEchoServer()
    server.start()
    result = TrialResult("udp", len(payloads), 0, 0)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout_ms / 1000.0)
    started = time.perf_counter()
    try:
        for payload in payloads:
            sent_at = time.perf_counter()
            try:
                sock.sendto(payload, server.address)
                echoed, _addr = sock.recvfrom(65535)
            except (TimeoutError, OSError):
                echoed = b""
            rtt_ms = (time.perf_counter() - sent_at) * 1000.0
            if echoed == payload:
                result.delivered_packets += 1
                result.rtts_ms.append(rtt_ms)
                if rtt_ms <= deadline_ms:
                    result.on_time_packets += 1
            if pacing_ms > 0:
                time.sleep(pacing_ms / 1000.0)
    finally:
        sock.close()
        server.close()
    result.wall_clock_ms = (time.perf_counter() - started) * 1000.0
    return result


def run_tcp_trial(
    payloads: list[bytes],
    deadline_ms: float,
    timeout_ms: float,
    pacing_ms: float,
) -> TrialResult:
    server = TCPEchoServer()
    server.start()
    result = TrialResult("tcp", len(payloads), 0, 0)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout_ms / 1000.0)
    started = time.perf_counter()
    try:
        sock.connect(server.address)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        for payload in payloads:
            sent_at = time.perf_counter()
            try:
                sock.sendall(LENGTH_PREFIX.pack(len(payload)) + payload)
                header = recv_exactly(sock, LENGTH_PREFIX.size)
                echoed = b"" if header is None else (recv_exactly(sock, LENGTH_PREFIX.unpack(header)[0]) or b"")
            except (TimeoutError, OSError):
                echoed = b""
            rtt_ms = (time.perf_counter() - sent_at) * 1000.0
            if echoed == payload:
                result.delivered_packets += 1
                result.rtts_ms.append(rtt_ms)
                if rtt_ms <= deadline_ms:
                    result.on_time_packets += 1
            if pacing_ms > 0:
                time.sleep(pacing_ms / 1000.0)
    finally:
        sock.close()
        server.close()
    result.wall_clock_ms = (time.perf_counter() - started) * 1000.0
    return result


def run_arqp_trial(
    payloads: list[bytes],
    priority_names: list[str],
    deadline_ms: float,
    timeout_ms: float,
    pacing_ms: float,
    security_mode: SecurityMode = SecurityMode.HMAC,
    loss_estimator: str = LOSS_ESTIMATOR_ONLINE,
    recovery_rounds: int = 3,
    drain_timeout_ms: float = 2.0,
) -> TrialResult:
    # The receive loop is drained repeatedly, so the socket timeout bounds how
    # long each empty drain blocks. Keep it short and independent of the
    # request timeout used for the UDP/TCP echo clients.
    server_transport = UDPTransport(bind_addr=(LOOPBACK, 0), timeout=drain_timeout_ms / 1000.0)
    server_address = server_transport.sock.getsockname()
    client_transport = UDPTransport(bind_addr=(LOOPBACK, 0), timeout=drain_timeout_ms / 1000.0)
    client = ARQPConnection(
        client_transport,
        peer=server_address,
        connection_id=4242,
        security_mode=security_mode,
        tx_direction_id=CLIENT_TO_SERVER,
        rx_direction_id=SERVER_TO_CLIENT,
        loss_estimator_mode=loss_estimator,
    )
    server = ARQPConnection(
        server_transport,
        connection_id=4242,
        security_mode=security_mode,
        tx_direction_id=SERVER_TO_CLIENT,
        rx_direction_id=CLIENT_TO_SERVER,
        loss_estimator_mode=loss_estimator,
    )
    server.metrics.set_expected_data_packets(len(payloads))

    result = TrialResult("arqp", len(payloads), 0, 0)
    send_time_by_payload: dict[bytes, float] = {}
    acknowledged: set[bytes] = set()
    started = time.perf_counter()
    try:
        for index, payload in enumerate(payloads):
            priority = Priority[priority_names[index]]
            send_time_by_payload[payload] = time.perf_counter()
            client.send_data(payload, priority, tick=index)
            # A single pass keeps the loss-free path free of extra blocking
            # reads that would otherwise inflate the measured round trip.
            echo_arqp_server(server, single_pass=True)
            collect_arqp_echo(client, send_time_by_payload, acknowledged, result, deadline_ms, single_pass=True)
            if pacing_ms > 0:
                time.sleep(pacing_ms / 1000.0)

        for _round in range(max(0, recovery_rounds)):
            echo_arqp_server(server)
            collect_arqp_echo(client, send_time_by_payload, acknowledged, result, deadline_ms)
            if len(acknowledged) >= len(payloads):
                break
            for pending in server.pending_nacks.values():
                pending.due_at_ms = 0
            server.recv_many()
            echo_arqp_server(server)
            collect_arqp_echo(client, send_time_by_payload, acknowledged, result, deadline_ms)
    finally:
        client_transport.close()
        server_transport.close()
    result.wall_clock_ms = (time.perf_counter() - started) * 1000.0
    return result


def echo_arqp_server(server: ARQPConnection, single_pass: bool = False) -> None:
    """Receive ARQP DATA and echo the payload back to the sender."""
    while True:
        items = server.recv_many(1 if single_pass else 64)
        if not items:
            return
        for packet, addr in items:
            if packet.packet_type != PacketType.DATA or not packet.payload:
                continue
            server.peer = addr
            server.send_data(packet.payload, packet.priority)
        if single_pass:
            return


def collect_arqp_echo(
    client: ARQPConnection,
    send_time_by_payload: dict[bytes, float],
    acknowledged: set[bytes],
    result: TrialResult,
    deadline_ms: float,
    single_pass: bool = False,
) -> None:
    while True:
        items = client.recv_many(1 if single_pass else 64)
        if not items:
            return
        for packet, _addr in items:
            if packet.packet_type != PacketType.DATA:
                continue
            payload = packet.payload
            if payload in acknowledged:
                continue
            sent_at = send_time_by_payload.get(payload)
            if sent_at is None:
                continue
            acknowledged.add(payload)
            rtt_ms = (time.perf_counter() - sent_at) * 1000.0
            result.delivered_packets += 1
            result.rtts_ms.append(rtt_ms)
            if rtt_ms <= deadline_ms:
                result.on_time_packets += 1
        if single_pass:
            return


def netem_commands(interface: str, loss_percent: float, delay_ms: float, jitter_ms: float) -> list[str]:
    return [
        (
            f"sudo tc qdisc replace dev {interface} root netem "
            f"loss {loss_percent}% delay {delay_ms}ms {jitter_ms}ms distribution normal"
        ),
        f"sudo tc qdisc del dev {interface} root",
    ]


def print_netem_guidance(args: argparse.Namespace) -> None:
    print("netem guidance:")
    print(f"  host={args.host}")
    if args.host in {LOOPBACK, "::1", "localhost"}:
        print("  traffic stays on the loopback interface; 'dev eth0' would have NO effect.")
        print("  apply the qdisc to 'lo' (delay is applied once per direction):")
    else:
        print("  apply the qdisc to the egress interface that carries this traffic:")
    for command in netem_commands(args.netem_interface, args.netem_loss, args.netem_delay_ms, args.netem_jitter_ms):
        print(f"    {command}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--transports", nargs="+", choices=list(TRANSPORTS), default=list(TRANSPORTS))
    parser.add_argument("--trials", type=int, default=3)
    parser.add_argument("--packet-count", type=int, default=len(PAYLOADS))
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--r0-ratio", type=float, default=None)
    parser.add_argument("--r1-ratio", type=float, default=None)
    parser.add_argument("--r2-ratio", type=float, default=None)
    parser.add_argument("--r3-ratio", type=float, default=None)
    parser.add_argument("--deadline-ms", type=float, default=DEFAULT_DEADLINE_MS)
    parser.add_argument("--timeout-ms", type=float, default=200.0)
    parser.add_argument("--pacing-ms", type=float, default=0.0)
    parser.add_argument("--host", default=LOOPBACK)
    parser.add_argument("--security", choices=["none", "hmac", "aead"], default="hmac")
    parser.add_argument(
        "--loss-estimator",
        choices=list(LOSS_ESTIMATOR_MODES),
        default=LOSS_ESTIMATOR_ONLINE,
    )
    parser.add_argument("--netem-interface", default="lo")
    parser.add_argument("--netem-loss", type=float, default=0.0)
    parser.add_argument("--netem-delay-ms", type=float, default=0.0)
    parser.add_argument("--netem-jitter-ms", type=float, default=0.0)
    parser.add_argument("--netem-check", action="store_true", help="print netem guidance and exit")
    parser.add_argument("--output", default="results/socket_benchmark.csv")
    parser.add_argument("--manifest", default=None)
    return parser.parse_args()


def run_benchmark(
    transports: list[str],
    trials: int,
    payloads: list[bytes],
    priority_names: list[str],
    deadline_ms: float = DEFAULT_DEADLINE_MS,
    timeout_ms: float = 200.0,
    pacing_ms: float = 0.0,
    security_mode: SecurityMode = SecurityMode.HMAC,
    loss_estimator: str = LOSS_ESTIMATOR_ONLINE,
) -> list[dict[str, float]]:
    rows: list[dict[str, float]] = []
    for name in transports:
        trial_rows: list[dict[str, float]] = []
        for _trial in range(max(1, trials)):
            if name == "udp":
                trial = run_udp_trial(payloads, deadline_ms, timeout_ms, pacing_ms)
            elif name == "tcp":
                trial = run_tcp_trial(payloads, deadline_ms, timeout_ms, pacing_ms)
            elif name == "arqp":
                trial = run_arqp_trial(
                    payloads,
                    priority_names,
                    deadline_ms,
                    timeout_ms,
                    pacing_ms,
                    security_mode=security_mode,
                    loss_estimator=loss_estimator,
                )
            else:
                raise ValueError(f"unknown transport: {name}")
            trial_rows.append(trial.to_row())
        row: dict[str, float] = {}
        for key in trial_rows[0]:
            values = [item[key] for item in trial_rows]
            row[key] = sum(values) / len(values)
            row[f"{key}_p95"] = percentile(values, 0.95)
        row["transport"] = name  # type: ignore[assignment]
        rows.append(row)
    return rows


def main() -> None:
    args = parse_args()
    if args.netem_check:
        print_netem_guidance(args)
        return

    ratios = priority_ratios_from_args(args)
    payloads = build_payloads(args.packet_count)
    priority_names = build_priority_mix(args.packet_count, ratios, seed=args.seed)
    security_mode = SecurityMode.parse(args.security)
    print_netem_guidance(args)
    rows = run_benchmark(
        args.transports,
        args.trials,
        payloads,
        priority_names,
        deadline_ms=args.deadline_ms,
        timeout_ms=args.timeout_ms,
        pacing_ms=args.pacing_ms,
        security_mode=security_mode,
        loss_estimator=args.loss_estimator,
    )
    write_csv(args.output, FIELDS, rows)
    manifest_path = args.manifest if args.manifest is not None else f"{args.output}.manifest.json"
    write_manifest(
        manifest_path,
        {
            **experiment_metadata(
                trials=args.trials,
                seed=args.seed,
                packet_count=args.packet_count,
                loss_model="kernel-netem",
                loss_scope="all-types",
                drop_rate=args.netem_loss / 100.0,
                base_delay_ms=args.netem_delay_ms,
                jitter_std_ms=args.netem_jitter_ms,
                fec_profile="balanced",
                security_mode=security_mode.value,
                loss_estimator=args.loss_estimator,
                deadline_ms=args.deadline_ms,
            ),
            "measurement": "real-sockets",
            "netem_interface": args.netem_interface,
            "netem_commands": netem_commands(
                args.netem_interface,
                args.netem_loss,
                args.netem_delay_ms,
                args.netem_jitter_ms,
            ),
            "priority_ratios": normalize_priority_ratios(ratios) if ratios else None,
        },
    )
    for row in rows:
        print(
            f"{row['transport']:>5} delivery_rate={row['delivery_rate']:.4f} "
            f"realtime_success_rate={row['realtime_success_rate']:.4f} "
            f"median_rtt_ms={row['median_rtt_ms']:.3f} p95_rtt_ms={row['p95_rtt_ms']:.3f}"
        )
    print(f"wrote {args.output}")
    print(f"wrote {manifest_path}")
    print(json.dumps({"transports": args.transports, "trials": args.trials}))


if __name__ == "__main__":
    main()
