import argparse
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from arqp import ARQPConnection, Priority, SecurityMode
from arqp.security import CLIENT_TO_SERVER, SERVER_TO_CLIENT
from arqp.transport.lossy import LossyTransport
from arqp.transport.udp import UDPTransport

PAYLOADS = [
    b"net-test-ABC",
    b"packet-77",
    b"arqp-random-999",
    b"loss-check-ZZ",
    b"priority-r2-data",
    b"fresh-state-12345",
    b"short",
    b"longer-payload-for-fec-test",
]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9000)
    parser.add_argument("--security", choices=["none", "hmac", "aead"], default="hmac")
    parser.add_argument("--drop-rate", type=float, default=0.0)
    parser.add_argument("--drop-data-seq", type=int, action="append", default=[])
    parser.add_argument("--drop-fec", action="store_true")
    parser.add_argument(
        "--receive-rounds",
        type=int,
        default=40,
        help="maximum receive polling rounds; lower values are useful for short demonstrations",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    security_mode = SecurityMode.parse(args.security)
    server = (args.host, args.port)
    udp = UDPTransport(timeout=0.2)
    conn = ARQPConnection(
        udp,
        peer=server,
        security_mode=security_mode,
        tx_direction_id=CLIENT_TO_SERVER,
        rx_direction_id=SERVER_TO_CLIENT,
        fec_debug_side="client",
    )
    conn.transport = LossyTransport(
        udp,
        drop_rate=args.drop_rate,
        drop_data_seqs=set(args.drop_data_seq),
        drop_fec=args.drop_fec,
        secret_key=conn.secret_key,
        security_mode=conn.security_mode,
        direction_id=CLIENT_TO_SERVER,
    )
    if args.drop_rate > 0.0 or args.drop_data_seq or args.drop_fec:
        conn.metrics.metrics.loss_rate = max(args.drop_rate, 0.05)
    print(f"security={conn.security_mode.name}")
    hello_seq = conn.send_hello()
    print(f"sent hello seq={hello_seq}")

    priorities = [
        Priority.R2_PROTECTED,
        Priority.R1_FRESH,
        Priority.R2_PROTECTED,
        Priority.R1_FRESH,
        Priority.R2_PROTECTED,
        Priority.R1_FRESH,
        Priority.R2_PROTECTED,
        Priority.R1_FRESH,
    ]

    for i, payload in enumerate(PAYLOADS):
        priority = priorities[i]
        seq = conn.send_data(payload, priority=priority, tick=i)
        print(f"sent seq={seq} priority={priority.name} payload={payload!r}")
        time.sleep(0.005)

    for _ in range(args.receive_rounds):
        items = conn.recv_many()
        for packet, _ in items:
            payload = conn._decode_ack_payload(packet.payload) if packet.packet_type.name == "ACK" else packet.payload
            print(f"received type={packet.packet_type.name} seq={packet.seq} payload={payload!r}")
            conn.flush_debug_logs()
        time.sleep(0.02)

    print("metrics:", conn.metrics.metrics)
    conn.transport.close()


if __name__ == "__main__":
    main()
