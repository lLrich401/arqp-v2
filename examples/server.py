import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from arqp import ARQPConnection, PacketType, SecurityMode
from arqp.security import CLIENT_TO_SERVER, SERVER_TO_CLIENT
from arqp.transport.lossy import LossyTransport
from arqp.transport.udp import UDPTransport


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=9000)
    parser.add_argument("--security", choices=["none", "hmac", "aead"], default="hmac")
    parser.add_argument("--drop-rate", type=float, default=0.0)
    parser.add_argument("--drop-data-seq", type=int, action="append", default=[])
    parser.add_argument("--drop-fec", action="store_true")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    security_mode = SecurityMode.parse(args.security)
    udp = UDPTransport((args.host, args.port), timeout=0.5)
    conn = ARQPConnection(
        udp,
        security_mode=security_mode,
        tx_direction_id=SERVER_TO_CLIENT,
        rx_direction_id=CLIENT_TO_SERVER,
        fec_debug_side="server",
    )
    conn.transport = LossyTransport(
        udp,
        drop_rate=args.drop_rate,
        drop_data_seqs=set(args.drop_data_seq),
        drop_fec=args.drop_fec,
        secret_key=conn.secret_key,
        security_mode=conn.security_mode,
        direction_id=SERVER_TO_CLIENT,
    )
    print(f"ARQP server listening on {args.host}:{args.port} security={conn.security_mode.name}")

    try:
        while True:
            items = conn.recv_many()
            if not items:
                conn.flush_debug_logs()
                continue
            for packet, addr in items:
                recovered = packet.seq in conn.recovered_data_seqs
                if recovered:
                    print(
                        f"received-recovered type={packet.packet_type.name} seq={packet.seq} "
                        f"priority={packet.priority.name} payload={packet.payload!r}"
                    )
                else:
                    print(f"received type={packet.packet_type.name} seq={packet.seq} priority={packet.priority.name}")
                conn.flush_debug_logs()
                if packet.packet_type == PacketType.DATA and packet.payload:
                    print(f"from={addr} seq={packet.seq} priority={packet.priority.name} payload={packet.payload!r}")
                    conn.peer = addr
                    conn.send_data(b"server-echo:" + packet.payload, packet.priority)
                    if recovered:
                        print(f"sent echo for recovered seq={packet.seq}")
                    conn.flush_debug_logs()
    except KeyboardInterrupt:
        print("server closed")
    finally:
        conn.transport.close()


if __name__ == "__main__":
    main()
