"""Local ARQP microbenchmarks.

The packet benchmark measures encode/decode hot-path cost. The loopback
benchmark measures ARQPConnection send/receive overhead with in-memory
transports, so it is deterministic and does not require examples/server.py.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import tracemalloc
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from statistics import median
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from arqp import ARQPConnection, Packet, PacketType, Priority, SecurityMode, decode_packet, encode_packet
from arqp.constants import DEFAULT_SECRET_KEY, MAX_PACKET_SIZE
from arqp.security import CLIENT_TO_SERVER, SERVER_TO_CLIENT
from arqp.transport.base import Address


@dataclass(slots=True)
class MemoryTransport:
    incoming: deque[tuple[bytes, Address]]
    sent: deque[tuple[bytes, Address]]

    def send(self, data: bytes, addr: Address) -> None:
        self.sent.append((data, addr))

    def recv(self, max_size: int = MAX_PACKET_SIZE) -> tuple[bytes, Address]:
        if not self.incoming:
            raise TimeoutError()
        return self.incoming.popleft()

    def close(self) -> None:
        return


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, int(round((pct / 100) * (len(ordered) - 1)))))
    return ordered[index]


def summarize(name: str, count: int, payload_bytes: int, elapsed_seconds: float, cpu_seconds: float, peak_bytes: int, latencies_ms: list[float]) -> dict[str, Any]:
    total_payload_bytes = count * payload_bytes
    return {
        "name": name,
        "messages": count,
        "payload_bytes": payload_bytes,
        "elapsed_seconds": round(elapsed_seconds, 6),
        "cpu_seconds": round(cpu_seconds, 6),
        "messages_per_second": round(count / elapsed_seconds, 2) if elapsed_seconds > 0 else 0.0,
        "payload_mbps": round((total_payload_bytes * 8) / elapsed_seconds / 1_000_000, 3) if elapsed_seconds > 0 else 0.0,
        "latency_ms_p50": round(median(latencies_ms), 6) if latencies_ms else 0.0,
        "latency_ms_p95": round(percentile(latencies_ms, 95), 6),
        "latency_ms_p99": round(percentile(latencies_ms, 99), 6),
        "peak_memory_bytes": peak_bytes,
    }


def run_measured(fn: Any) -> tuple[Any, float, float, int]:
    tracemalloc.start()
    cpu_start = time.process_time()
    wall_start = time.perf_counter()
    result = fn()
    elapsed_seconds = time.perf_counter() - wall_start
    cpu_seconds = time.process_time() - cpu_start
    _current, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return result, elapsed_seconds, cpu_seconds, peak_bytes


def packet_benchmark(count: int, payload_size: int, security_mode: SecurityMode) -> dict[str, Any]:
    payload = b"x" * payload_size
    packet = Packet(
        PacketType.DATA,
        Priority.R2_PROTECTED,
        connection_id=123,
        seq=1,
        payload=payload,
        deadline_ms=300,
        sent_at_ms=1,
    )
    latencies_ms: list[float] = []

    def bench() -> None:
        for seq in range(1, count + 1):
            packet.seq = seq
            start_ns = time.perf_counter_ns()
            raw = encode_packet(packet, DEFAULT_SECRET_KEY, security_mode, CLIENT_TO_SERVER)
            decoded = decode_packet(raw, DEFAULT_SECRET_KEY, security_mode, CLIENT_TO_SERVER)
            latencies_ms.append((time.perf_counter_ns() - start_ns) / 1_000_000)
            if decoded.seq != seq:
                raise RuntimeError("decoded packet sequence mismatch")

    _result, elapsed_seconds, cpu_seconds, peak_bytes = run_measured(bench)
    return summarize("packet_encode_decode", count, payload_size, elapsed_seconds, cpu_seconds, peak_bytes, latencies_ms)


def move_all_sent(source: MemoryTransport, target: MemoryTransport, source_addr: Address) -> None:
    while source.sent:
        raw, _addr = source.sent.popleft()
        target.incoming.append((raw, source_addr))


def loopback_benchmark(count: int, payload_size: int, security_mode: SecurityMode) -> dict[str, Any]:
    client_addr = ("127.0.0.1", 50000)
    server_addr = ("127.0.0.1", 9000)
    client_transport = MemoryTransport(deque(), deque())
    server_transport = MemoryTransport(deque(), deque())
    client = ARQPConnection(
        client_transport,
        peer=server_addr,
        connection_id=111,
        security_mode=security_mode,
        tx_direction_id=CLIENT_TO_SERVER,
        rx_direction_id=SERVER_TO_CLIENT,
        allow_insecure_remote=True,
    )
    server = ARQPConnection(
        server_transport,
        connection_id=222,
        security_mode=security_mode,
        tx_direction_id=SERVER_TO_CLIENT,
        rx_direction_id=CLIENT_TO_SERVER,
        allow_insecure_remote=True,
    )
    payload = b"x" * payload_size
    latencies_ms: list[float] = []

    def bench() -> None:
        delivered = 0
        for seq in range(count):
            priority = Priority.R2_PROTECTED if seq % 5 == 0 else Priority.R1_FRESH
            start_ns = time.perf_counter_ns()
            client.send_data(payload, priority=priority, tick=seq)
            move_all_sent(client_transport, server_transport, client_addr)
            while True:
                items = server.recv_many()
                if not items:
                    break
                for packet, _addr in items:
                    if packet.packet_type == PacketType.DATA:
                        delivered += 1
                        latencies_ms.append((time.perf_counter_ns() - start_ns) / 1_000_000)
            move_all_sent(server_transport, client_transport, server_addr)
            while client.recv_many():
                continue
        if delivered != count:
            raise RuntimeError(f"loopback delivered {delivered}/{count} data packets")

    _result, elapsed_seconds, cpu_seconds, peak_bytes = run_measured(bench)
    summary = summarize("connection_loopback", count, payload_size, elapsed_seconds, cpu_seconds, peak_bytes, latencies_ms)
    summary["overhead_ratio"] = round(client.metrics.overhead_ratio(), 6)
    summary["fec_packets"] = client.metrics.metrics.fec_packets
    summary["control_packets"] = client.metrics.metrics.sent_control_packets
    return summary


def write_results(results: list[dict[str, Any]], output: str | Path) -> None:
    output_path = Path(output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(results, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def print_results(results: list[dict[str, Any]], as_json: bool) -> None:
    if as_json:
        print(json.dumps(results, indent=2, sort_keys=True))
        return
    for result in results:
        print(
            "{name}: messages={messages} msg_s={messages_per_second} "
            "p50_ms={latency_ms_p50} p95_ms={latency_ms_p95} p99_ms={latency_ms_p99} "
            "cpu_s={cpu_seconds} peak_mem={peak_memory_bytes} overhead={overhead}".format(
                overhead=result.get("overhead_ratio", "n/a"),
                **result,
            )
        )


def main() -> None:
    parser = argparse.ArgumentParser(description="Run local ARQP performance benchmarks.")
    parser.add_argument("--mode", choices=["packet", "loopback", "all"], default="all")
    parser.add_argument("--security", choices=[mode.value for mode in SecurityMode], default=SecurityMode.HMAC.value)
    parser.add_argument("--count", type=int, default=10_000)
    parser.add_argument("--payload-size", type=int, default=128)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--output", help="write benchmark results as JSON")
    args = parser.parse_args()

    security_mode = SecurityMode.parse(args.security)
    results: list[dict[str, Any]] = []
    if args.mode in {"packet", "all"}:
        results.append(packet_benchmark(args.count, args.payload_size, security_mode))
    if args.mode in {"loopback", "all"}:
        results.append(loopback_benchmark(args.count, args.payload_size, security_mode))
    if args.output:
        write_results(results, args.output)
    print_results(results, args.json)


if __name__ == "__main__":
    main()
