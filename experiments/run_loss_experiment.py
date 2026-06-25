from __future__ import annotations

import argparse
import random
import socket
import sys
from pathlib import Path

from cryptography.exceptions import InvalidTag

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from arqp import ARQPConnection, PacketType, Priority, SecurityMode
from arqp.constants import MAX_PACKET_SIZE
from arqp.security import CLIENT_TO_SERVER, SERVER_TO_CLIENT
from arqp.transport.base import Address, Transport
from common import DEFAULT_DROP_RATES, PAYLOADS, PRIORITY_NAMES, write_csv


class MemoryTransport(Transport):
    def __init__(self) -> None:
        self.incoming: list[tuple[bytes, Address]] = []
        self.sent: list[tuple[bytes, Address]] = []

    def send(self, data: bytes, addr: Address) -> None:
        self.sent.append((data, addr))

    def recv(self, max_size: int = MAX_PACKET_SIZE) -> tuple[bytes, Address]:
        if not self.incoming:
            raise socket.timeout()
        return self.incoming.pop(0)

    def close(self) -> None:
        return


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
    parser.add_argument("--output", default="results/arqp_loss_experiment.csv")
    parser.add_argument("--verbose", action="store_true")
    return parser.parse_args()


def run_trial(drop_rate: float, security_mode: SecurityMode, seed: int, verbose: bool = False) -> dict[str, float]:
    rng = random.Random(seed)
    client_transport = MemoryTransport()
    server_transport = MemoryTransport()
    client = ARQPConnection(client_transport, peer=("server", 9000), connection_id=123, security_mode=security_mode)
    server = ARQPConnection(
        server_transport,
        connection_id=123,
        security_mode=security_mode,
        tx_direction_id=SERVER_TO_CLIENT,
        rx_direction_id=CLIENT_TO_SERVER,
        fec_debug_side="test" if verbose else None,
    )

    priorities = [Priority[name] for name in PRIORITY_NAMES]

    for i, payload in enumerate(PAYLOADS):
        client.send_data(payload, priorities[i], tick=i)

    expected_client_data = len(PAYLOADS)
    server.metrics.set_expected_data_packets(expected_client_data)
    delivered_to_server = []
    for raw, addr in client_transport.sent:
        packet = safe_decode_for_experiment(server, raw, client.tx_direction_id, verbose)
        if packet is None:
            continue
        if packet.packet_type == PacketType.DATA and rng.random() < drop_rate:
            if verbose:
                print(f"drop-test type=DATA seq={packet.seq} reason=random")
            continue
        server_transport.incoming.append((raw, ("client", 50000)))

    while True:
        item = server.recv_once()
        if item is None:
            break
        packet, addr = item
        delivered_to_server.append(packet)
        if packet.packet_type == PacketType.DATA and packet.payload:
            server.peer = addr
            server.send_data(b"server-echo:" + packet.payload, packet.priority)

    for pending in server.pending_nacks.values():
        pending.due_at_ms = 0
    server.recv_once()

    delivered_to_client = 0
    for raw, addr in server_transport.sent:
        packet = safe_decode_for_experiment(client, raw, server.tx_direction_id, verbose)
        if packet is None:
            continue
        if packet.packet_type == PacketType.DATA:
            delivered_to_client += 1

    metrics = server.metrics.metrics
    client_metrics = client.metrics.metrics
    delivered_data_packets = [
        packet for packet in delivered_to_server
        if packet.packet_type == PacketType.DATA
    ]
    expected_data_packets = len(PAYLOADS)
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
    return {
        "sent_packets": metrics.sent_packets + client.metrics.metrics.sent_packets,
        "received_packets": metrics.received_packets + client.metrics.metrics.received_packets,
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
        "recovery_success_count": metrics.recovery_success_count,
        "recovery_fail_count": metrics.recovery_fail_count,
        "overhead_bytes": total_overhead_bytes,
        "payload_bytes": total_payload_bytes,
        "overhead_ratio": total_overhead_bytes / total_bytes if total_bytes else 0.0,
        "critical_delivery_rate": critical_received / critical_sent if critical_sent else 1.0,
        "delivered_to_client": delivered_to_client,
    }


FIELDS = [
    "drop_rate",
    "sent_packets",
    "received_packets",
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
    "recovery_success_count",
    "recovery_fail_count",
    "overhead_bytes",
    "payload_bytes",
    "overhead_ratio",
    "critical_delivery_rate",
]


def run_experiment(
    drop_rates: list[float],
    trials: int,
    security_mode: SecurityMode,
    output: str | Path = "results/arqp_results.csv",
    verbose: bool = False,
) -> list[dict[str, float]]:
    rows = []
    for drop_rate in drop_rates:
        totals: dict[str, float] = {}
        for trial in range(trials):
            result = run_trial(drop_rate, security_mode, seed=trial, verbose=verbose)
            for key, value in result.items():
                totals[key] = totals.get(key, 0.0) + value
        row = {"drop_rate": drop_rate}
        for key, value in totals.items():
            row[key] = value / trials
        rows.append(row)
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
    rows = run_experiment(args.drop_rates, args.trials, security_mode, args.output, args.verbose)
    print_rows(rows, args.output)


if __name__ == "__main__":
    main()
