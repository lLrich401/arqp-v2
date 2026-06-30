from __future__ import annotations

import argparse
import sys
from collections import deque
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidTag

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from common import (
    DEADLINE_FIELDS,
    DEFAULT_DEADLINE_MS,
    DEFAULT_DROP_RATES,
    LOSS_MODEL_BURST,
    LOSS_MODEL_RANDOM,
    PAYLOADS,
    PRIORITY_NAMES,
    RECOVERY_FIELDS,
    DataLossModel,
    build_loss_model,
    deadline_metrics,
    is_critical_priority,
    recovery_success_rate,
    resolve_parallel_jobs,
    write_csv,
)

from arqp import ARQPConnection, PacketType, Priority, SecurityMode
from arqp.constants import MAX_PACKET_SIZE
from arqp.security import CLIENT_TO_SERVER, SERVER_TO_CLIENT
from arqp.transport.base import Address, Transport


class MemoryTransport(Transport):
    def __init__(self) -> None:
        self.incoming: deque[tuple[bytes, Address]] = deque()
        self.sent: list[tuple[bytes, Address]] = []

    def send(self, data: bytes, addr: Address) -> None:
        self.sent.append((data, addr))

    def recv(self, max_size: int = MAX_PACKET_SIZE) -> tuple[bytes, Address]:
        if not self.incoming:
            raise TimeoutError()
        return self.incoming.popleft()

    def close(self) -> None:
        return


def deliver_client_packets_to_server(
    client: ARQPConnection,
    server: ARQPConnection,
    client_transport: MemoryTransport,
    server_transport: MemoryTransport,
    start_index: int,
    loss_model: DataLossModel,
    network_time_ms: float,
    network_arrival_ms_by_seq: dict[int, float],
    verbose: bool = False,
) -> int:
    next_index = len(client_transport.sent)
    for raw, _addr in client_transport.sent[start_index:]:
        packet = safe_decode_for_experiment(server, raw, client.tx_direction_id, verbose)
        if packet is None:
            continue
        if packet.packet_type == PacketType.DATA and loss_model.should_drop_data():
            if verbose:
                print(f"drop-test type=DATA seq={packet.seq} reason={loss_model.mode}")
            continue
        if packet.packet_type == PacketType.DATA:
            network_arrival_ms_by_seq.setdefault(packet.seq, network_time_ms)
        server_transport.incoming.append((raw, ("client", 50000)))
    return next_index


def drain_server_application(
    server: ARQPConnection,
    delivered_to_server: list,
    app_time_ms: float,
    send_time_ms_by_seq: dict[int, float],
    delivery_latency_ms_by_seq: dict[int, float],
) -> None:
    while True:
        items = server.recv_many()
        if not items:
            break
        for packet, addr in items:
            delivered_to_server.append(packet)
            if packet.packet_type == PacketType.DATA:
                delivery_latency_ms_by_seq.setdefault(
                    packet.seq,
                    app_time_ms - send_time_ms_by_seq.get(packet.seq, 0.0),
                )
            if packet.packet_type == PacketType.DATA and packet.payload:
                server.peer = addr
                server.send_data(b"server-echo:" + packet.payload, packet.priority)


def force_pending_nacks_due(conn: ARQPConnection) -> None:
    for pending in conn.pending_nacks.values():
        pending.due_at_ms = 0


def deliver_server_nacks_to_client(
    client: ARQPConnection,
    server: ARQPConnection,
    client_transport: MemoryTransport,
    server_transport: MemoryTransport,
    start_index: int,
    verbose: bool = False,
) -> int:
    next_index = len(server_transport.sent)
    for raw, _addr in server_transport.sent[start_index:]:
        packet = safe_decode_for_experiment(client, raw, server.tx_direction_id, verbose)
        if packet is None or packet.packet_type != PacketType.NACK:
            continue
        client_transport.incoming.append((raw, ("server", 9000)))

    while client.recv_many():
        continue
    return next_index


def safe_decode_for_experiment(
    conn: ARQPConnection,
    raw: bytes,
    sender_direction_id: int,
    verbose: bool = False,
):
    try:
        return conn.decode_incoming_packet(raw, sender_direction_id)
    except (InvalidTag, ValueError):
        conn.metrics.on_auth_failed()
        if verbose:
            print(f"auth-fail action=drop direction_id={sender_direction_id}")
        return None


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--security", choices=["none", "hmac", "aead"], default="hmac")
    parser.add_argument("--trials", type=int, default=20)
    parser.add_argument("--drop-rates", type=float, nargs="+", default=DEFAULT_DROP_RATES)
    parser.add_argument("--loss-model", choices=[LOSS_MODEL_RANDOM, LOSS_MODEL_BURST], default=LOSS_MODEL_RANDOM)
    parser.add_argument("--burst-length", type=int, default=3)
    parser.add_argument("--deadline-ms", type=float, default=DEFAULT_DEADLINE_MS)
    parser.add_argument("--output", default="results/arqp_loss_experiment.csv")
    parser.add_argument("--jobs", type=int, default=0, help="parallel drop-rate jobs; 0 uses CPU/work auto")
    parser.add_argument("--verbose", action="store_true")
    return parser.parse_args()


def percentile(values: list[float], percentile_value: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, int(round((len(ordered) - 1) * percentile_value))))
    return ordered[index]


def run_trial(
    drop_rate: float,
    security_mode: SecurityMode,
    seed: int,
    verbose: bool = False,
    payloads: list[bytes] | None = None,
    priority_names: list[str] | None = None,
    loss_model: str = LOSS_MODEL_RANDOM,
    burst_length: int = 3,
    deadline_ms: float = DEFAULT_DEADLINE_MS,
) -> dict[str, float]:
    payloads = payloads if payloads is not None else PAYLOADS
    priority_names = priority_names if priority_names is not None else PRIORITY_NAMES
    loss = build_loss_model(drop_rate, seed, loss_model, burst_length)
    client_transport = MemoryTransport()
    server_transport = MemoryTransport()
    client = ARQPConnection(client_transport, peer=("server", 9000), connection_id=123, security_mode=security_mode)
    client.metrics.metrics.loss_rate = drop_rate
    server = ARQPConnection(
        server_transport,
        connection_id=123,
        security_mode=security_mode,
        tx_direction_id=SERVER_TO_CLIENT,
        rx_direction_id=CLIENT_TO_SERVER,
        fec_debug_side="test" if verbose else None,
    )

    priorities = [Priority[name] for name in priority_names]
    send_time_ms_by_seq: dict[int, float] = {}
    index_by_seq: dict[int, int] = {}

    for i, payload in enumerate(payloads):
        seq = client.send_data(payload, priorities[i], tick=i)
        send_time_ms_by_seq[seq] = i * 1.0
        index_by_seq[seq] = i

    expected_client_data = len(payloads)
    server.metrics.set_expected_data_packets(expected_client_data)
    delivered_to_server = []
    delivery_latency_ms_by_seq: dict[int, float] = {}
    network_arrival_ms_by_seq: dict[int, float] = {}
    client_sent_cursor = deliver_client_packets_to_server(
        client,
        server,
        client_transport,
        server_transport,
        0,
        loss,
        10.0,
        network_arrival_ms_by_seq,
        verbose,
    )
    drain_server_application(server, delivered_to_server, 12.0, send_time_ms_by_seq, delivery_latency_ms_by_seq)

    server_sent_cursor = 0
    for recovery_round in range(3):
        force_pending_nacks_due(server)
        server.recv_many()
        server_sent_cursor = deliver_server_nacks_to_client(
            client,
            server,
            client_transport,
            server_transport,
            server_sent_cursor,
            verbose,
        )
        if len(client_transport.sent) == client_sent_cursor:
            break
        round_network_time_ms = 45.0 + recovery_round * 25.0
        client_sent_cursor = deliver_client_packets_to_server(
            client,
            server,
            client_transport,
            server_transport,
            client_sent_cursor,
            loss,
            round_network_time_ms,
            network_arrival_ms_by_seq,
            verbose,
        )
        drain_server_application(
            server,
            delivered_to_server,
            round_network_time_ms + 2.0,
            send_time_ms_by_seq,
            delivery_latency_ms_by_seq,
        )
        if not server.pending_nacks:
            break

    delivered_to_client = 0
    for raw, _addr in server_transport.sent:
        packet = safe_decode_for_experiment(client, raw, server.tx_direction_id, verbose)
        if packet is None:
            continue
        if packet.packet_type == PacketType.DATA:
            delivered_to_client += 1

    metrics = server.metrics.metrics
    client_metrics = client.metrics.metrics
    delivered_data_by_seq = {
        packet.seq: packet
        for packet in delivered_to_server
        if packet.packet_type == PacketType.DATA
    }
    delivered_data_packets = list(delivered_data_by_seq.values())
    expected_data_packets = len(payloads)
    delivered_data_count = len(delivered_data_packets)
    expected_r2_packets = sum(1 for priority in priorities if priority == Priority.R2_PROTECTED)
    delivered_r2_packets = sum(1 for packet in delivered_data_packets if packet.priority == Priority.R2_PROTECTED)
    expected_r3_packets = sum(1 for priority in priorities if priority == Priority.R3_CRITICAL)
    delivered_r3_packets = sum(1 for packet in delivered_data_packets if packet.priority == Priority.R3_CRITICAL)
    true_final_loss_rate = 1 - (delivered_data_count / expected_data_packets if expected_data_packets else 1.0)
    r2_delivery_rate = delivered_r2_packets / expected_r2_packets if expected_r2_packets else 1.0
    r3_delivery_rate = delivered_r3_packets / expected_r3_packets if expected_r3_packets else 1.0
    total_payload_bytes = metrics.payload_bytes + client.metrics.metrics.payload_bytes
    total_overhead_bytes = metrics.overhead_bytes + client.metrics.metrics.overhead_bytes
    total_bytes = total_payload_bytes + total_overhead_bytes
    critical_sent = sum(1 for priority in priorities if priority in {Priority.R2_PROTECTED, Priority.R3_CRITICAL})
    critical_received = sum(1 for packet in delivered_data_packets if packet.priority in {Priority.R2_PROTECTED, Priority.R3_CRITICAL})
    latency_values = list(delivery_latency_ms_by_seq.values())
    delivery_latency_ms_by_index = {
        index_by_seq[seq]: latency
        for seq, latency in delivery_latency_ms_by_seq.items()
        if seq in index_by_seq
    }
    recovered_critical_packets = 0
    recovered_normal_packets = 0
    for seq in server.recovered_data_seqs:
        index = index_by_seq.get(seq)
        if index is None:
            continue
        if is_critical_priority(priority_names[index]):
            recovered_critical_packets += 1
        else:
            recovered_normal_packets += 1

    recovery_attempt_count = float(metrics.detected_missing_data_count)
    result = {
        "sent_packets": metrics.sent_packets + client.metrics.metrics.sent_packets,
        "received_packets": metrics.received_packets + client.metrics.metrics.received_packets,
        "wire_received_packets": metrics.wire_received_packets + client_metrics.wire_received_packets,
        "expected_data_packets": expected_data_packets,
        "delivered_data_packets": delivered_data_count,
        "detected_missing_data_count": metrics.detected_missing_data_count,
        "recovered_data_count": metrics.recovered_data_count,
        "unrecovered_data_count": metrics.unrecovered_data_count,
        "expected_r3_packets": expected_r3_packets,
        "delivered_r3_packets": delivered_r3_packets,
        "r3_delivery_rate": r3_delivery_rate,
        "r3_true_final_loss_rate": 1 - r3_delivery_rate,
        "expected_r2_packets": expected_r2_packets,
        "delivered_r2_packets": delivered_r2_packets,
        "r2_delivery_rate": r2_delivery_rate,
        "r2_true_final_loss_rate": 1 - r2_delivery_rate,
        "sent_data_packets": metrics.sent_data_packets + client_metrics.sent_data_packets,
        "sent_control_packets": metrics.sent_control_packets + client_metrics.sent_control_packets,
        "received_data_packets": metrics.received_data_packets + client_metrics.received_data_packets,
        "received_control_packets": metrics.received_control_packets + client_metrics.received_control_packets,
        "wire_received_data_packets": metrics.wire_received_data_packets + client_metrics.wire_received_data_packets,
        "wire_received_control_packets": (
            metrics.wire_received_control_packets + client_metrics.wire_received_control_packets
        ),
        "dropped_packets": metrics.dropped_packets + client_metrics.dropped_packets,
        "dropped_data_packets": metrics.dropped_data_packets + client_metrics.dropped_data_packets,
        "dropped_control_packets": metrics.dropped_control_packets + client_metrics.dropped_control_packets,
        "auth_failed_packets": metrics.auth_failed_packets + client_metrics.auth_failed_packets,
        "detected_loss_rate": metrics.raw_loss_rate,
        "raw_loss_rate": metrics.raw_loss_rate,
        "recovered_loss_rate": metrics.recovered_loss_rate,
        "recovery_fail_rate": metrics.final_loss_rate,
        "detected_final_loss_rate": metrics.final_loss_rate,
        "true_final_loss_rate": true_final_loss_rate,
        "final_loss_rate": true_final_loss_rate,
        "fec_packets": metrics.fec_packets + client.metrics.metrics.fec_packets,
        "retransmitted_packets": metrics.retransmitted_packets + client.metrics.metrics.retransmitted_packets,
        "recovery_attempt_count": recovery_attempt_count,
        "recovery_success_count": metrics.recovery_success_count,
        "recovery_fail_count": metrics.recovery_fail_count,
        "recovery_success_rate": recovery_success_rate(metrics.recovery_success_count, recovery_attempt_count),
        "recovered_critical_packets": recovered_critical_packets,
        "recovered_normal_packets": recovered_normal_packets,
        "overhead_bytes": total_overhead_bytes,
        "payload_bytes": total_payload_bytes,
        "overhead_ratio": total_overhead_bytes / total_bytes if total_bytes else 0.0,
        "critical_delivery_rate": critical_received / critical_sent if critical_sent else 1.0,
        "average_delivery_latency_ms": sum(latency_values) / len(latency_values) if latency_values else 0.0,
        "p95_delivery_latency_ms": percentile(latency_values, 0.95),
        "delivered_to_client": delivered_to_client,
    }
    result.update(deadline_metrics(priority_names, delivery_latency_ms_by_index, deadline_ms))
    return result


FIELDS = [
    "drop_rate",
    "sent_packets",
    "received_packets",
    "wire_received_packets",
    "expected_data_packets",
    "delivered_data_packets",
    "detected_missing_data_count",
    "recovered_data_count",
    "unrecovered_data_count",
    "expected_r3_packets",
    "delivered_r3_packets",
    "r3_delivery_rate",
    "r3_true_final_loss_rate",
    "expected_r2_packets",
    "delivered_r2_packets",
    "r2_delivery_rate",
    "r2_true_final_loss_rate",
    "sent_data_packets",
    "sent_control_packets",
    "received_data_packets",
    "received_control_packets",
    "wire_received_data_packets",
    "wire_received_control_packets",
    "dropped_packets",
    "dropped_data_packets",
    "dropped_control_packets",
    "auth_failed_packets",
    "detected_loss_rate",
    "raw_loss_rate",
    "recovered_loss_rate",
    "recovery_fail_rate",
    "detected_final_loss_rate",
    "true_final_loss_rate",
    "final_loss_rate",
    "fec_packets",
    "retransmitted_packets",
    *RECOVERY_FIELDS,
    "overhead_bytes",
    "payload_bytes",
    "overhead_ratio",
    "critical_delivery_rate",
    *DEADLINE_FIELDS,
    "average_delivery_latency_ms",
    "p95_delivery_latency_ms",
]


@dataclass(frozen=True, slots=True)
class DropRateJob:
    drop_rate: float
    trials: int
    security: str
    verbose: bool
    payloads: list[bytes] | None
    priority_names: list[str] | None
    loss_model: str
    burst_length: int
    deadline_ms: float


def run_drop_rate_job(job: DropRateJob) -> dict[str, float]:
    totals: dict[str, float] = {}
    security_mode = SecurityMode.parse(job.security)
    for trial in range(job.trials):
        result = run_trial(
            job.drop_rate,
            security_mode,
            seed=trial,
            verbose=job.verbose,
            payloads=job.payloads,
            priority_names=job.priority_names,
            loss_model=job.loss_model,
            burst_length=job.burst_length,
            deadline_ms=job.deadline_ms,
        )
        for key, value in result.items():
            totals[key] = totals.get(key, 0.0) + value
    row = {"drop_rate": job.drop_rate}
    for key, value in totals.items():
        row[key] = value / job.trials
    return row


def run_experiment(
    drop_rates: list[float],
    trials: int,
    security_mode: SecurityMode,
    output: str | Path = "results/arqp_results.csv",
    verbose: bool = False,
    payloads: list[bytes] | None = None,
    priority_names: list[str] | None = None,
    loss_model: str = LOSS_MODEL_RANDOM,
    burst_length: int = 3,
    deadline_ms: float = DEFAULT_DEADLINE_MS,
    jobs: int = 1,
) -> list[dict[str, float]]:
    work = [
        DropRateJob(
            drop_rate=drop_rate,
            trials=trials,
            security=security_mode.value,
            verbose=verbose,
            payloads=payloads,
            priority_names=priority_names,
            loss_model=loss_model,
            burst_length=burst_length,
            deadline_ms=deadline_ms,
        )
        for drop_rate in drop_rates
    ]
    parallel_jobs = resolve_parallel_jobs(jobs, len(work))
    if parallel_jobs == 1:
        rows = [run_drop_rate_job(job) for job in work]
    else:
        try:
            with ProcessPoolExecutor(max_workers=parallel_jobs) as executor:
                rows = list(executor.map(run_drop_rate_job, work))
        except OSError:
            rows = [run_drop_rate_job(job) for job in work]
    write_csv(output, FIELDS, rows)
    return rows


def print_rows(rows: list[dict[str, float]], output: str | Path) -> None:
    for row in rows:
        print(
            f"drop_rate = {row['drop_rate']} "
            f"raw_loss_rate={row.get('raw_loss_rate', 0.0):.4f} "
            f"recovered_loss_rate={row.get('recovered_loss_rate', 0.0):.4f} "
            f"final_loss_rate={row.get('final_loss_rate', 0.0):.4f} "
            f"fec_packets={row.get('fec_packets', 0.0):.2f} "
            f"retransmitted_packets={row.get('retransmitted_packets', 0.0):.2f} "
            f"overhead_ratio={row.get('overhead_ratio', 0.0):.4f}"
        )
    print(f"wrote {output}")


def main() -> None:
    args = parse_args()
    security_mode = SecurityMode.parse(args.security)
    rows = run_experiment(
        args.drop_rates,
        args.trials,
        security_mode,
        args.output,
        args.verbose,
        loss_model=args.loss_model,
        burst_length=args.burst_length,
        deadline_ms=args.deadline_ms,
        jobs=args.jobs,
    )
    print_rows(rows, args.output)


if __name__ == "__main__":
    main()
