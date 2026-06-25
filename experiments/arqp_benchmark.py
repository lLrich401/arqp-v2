"""ARQP-v2 benchmark 뼈대. examples/server.py를 켜둔 상태에서 실행."""

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from arqp import ARQPConnection, Priority
from arqp.transport.udp import UDPTransport


def main(count=100):
    transport = UDPTransport(timeout=0.05)
    conn = ARQPConnection(transport, peer=("127.0.0.1", 9000))

    for i in range(count):
        priority = Priority.R2_PROTECTED if i % 5 == 0 else Priority.R1_FRESH
        conn.send_data(f"bench-{i}".encode(), priority=priority, tick=i)
        for _ in range(2):
            conn.recv_once()
        time.sleep(0.01)

    metrics = conn.metrics.metrics
    print({
        "sent": metrics.sent_packets,
        "received": metrics.received_packets,
        "smoothed_rtt_ms": metrics.smoothed_rtt_ms,
        "jitter_ms": metrics.jitter_ms,
        "loss_rate_estimate": metrics.loss_rate,
        "overhead_ratio": conn.metrics.overhead_ratio(),
        "retransmitted": metrics.retransmitted_packets,
    })
    transport.close()


if __name__ == "__main__":
    main()
