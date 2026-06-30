import time

import pytest

from arqp import ARQPConnection, Packet, PacketType, Priority, SecurityMode, decode_packet, encode_packet
from arqp.connection import (
    FEC_GROUP_K,
    MAX_DATA_SEQ,
    MAX_NACK_EXPANDED_SEQS,
    MAX_SENT_CACHE_SIZE,
    REPLAY_WINDOW_SIZE,
    STATE_TTL_MS,
    NackLimiter,
    NackRange,
    PendingNack,
)
from arqp.constants import DEFAULT_SECRET_KEY, MAX_PACKET_SIZE
from arqp.fec import FECGroupKey, build_xor_repair, decode_repair_payload, encode_repair_payload
from arqp.packet import now_ms_epoch
from arqp.security import CLIENT_TO_SERVER, SERVER_TO_CLIENT


class MemoryTransport:
    def __init__(self) -> None:
        self.incoming: list[tuple[bytes, tuple[str, int]]] = []
        self.sent: list[tuple[bytes, tuple[str, int]]] = []

    def send(self, data: bytes, addr: tuple[str, int]) -> None:
        self.sent.append((data, addr))

    def recv(self, max_size: int = MAX_PACKET_SIZE) -> tuple[bytes, tuple[str, int]]:
        if not self.incoming:
            raise TimeoutError()
        return self.incoming.pop(0)

    def close(self) -> None:
        return


def push_incoming(
    transport: MemoryTransport,
    packet: Packet,
    addr: tuple[str, int] = ("127.0.0.1", 9000),
) -> None:
    transport.incoming.append((encode_packet(packet, DEFAULT_SECRET_KEY), addr))


def decode_sent_packets(conn: ARQPConnection, transport: MemoryTransport) -> list[Packet]:
    return [
        decode_packet(raw, DEFAULT_SECRET_KEY, conn.security_mode, conn.tx_direction_id)
        for raw, _ in transport.sent
    ]


def ack_value(conn: ARQPConnection, packet: Packet) -> int | None:
    return conn._decode_ack_payload(packet.payload)


def nack_values(conn: ARQPConnection, packet: Packet) -> list[int]:
    ranges = conn._decode_nack_ranges(packet.payload)
    if ranges is None:
        return []
    return conn._iter_nack_ranges(ranges)


def test_ack_packet_is_not_echoed():
    transport = MemoryTransport()
    peer = ("127.0.0.1", 9000)
    conn = ARQPConnection(transport, connection_id=123)
    packet = Packet(PacketType.ACK, Priority.R3_CRITICAL, conn.connection_id, 0, b"1")
    transport.incoming.append((encode_packet(packet, DEFAULT_SECRET_KEY), peer))

    received = conn.recv_once()

    assert received is not None
    assert received[0].packet_type == PacketType.ACK
    assert transport.sent == []


def test_first_remote_connection_id_is_accepted_even_when_local_id_differs():
    transport = MemoryTransport()
    peer = ("127.0.0.1", 9000)
    conn = ARQPConnection(transport, connection_id=123)
    packet = Packet(PacketType.DATA, Priority.R1_FRESH, 456, 1, b"hello")
    push_incoming(transport, packet, peer)

    received = conn.recv_once()

    assert received is not None
    assert received[0].connection_id == 456
    assert conn.peer_connection_id == 456


def test_preconfigured_peer_is_rebound_to_first_received_address():
    transport = MemoryTransport()
    conn = ARQPConnection(transport, peer=("localhost", 9000), connection_id=123)
    push_incoming(transport, Packet(PacketType.DATA, Priority.R1_FRESH, 456, 1, b"hello"), ("127.0.0.1", 9000))

    received = conn.recv_once()

    assert received is not None
    assert received[0].payload == b"hello"
    assert conn.peer == ("127.0.0.1", 9000)


def test_unexpected_remote_connection_id_is_dropped_after_peer_is_bound(capsys):
    transport = MemoryTransport()
    peer = ("127.0.0.1", 9000)
    conn = ARQPConnection(transport, connection_id=123, fec_debug_side="test")
    push_incoming(transport, Packet(PacketType.DATA, Priority.R1_FRESH, 456, 1, b"first"), peer)
    push_incoming(transport, Packet(PacketType.DATA, Priority.R1_FRESH, 789, 2, b"wrong-connection"), peer)

    first = conn.recv_once()
    second = conn.recv_once()

    assert first is not None
    assert first[0].payload == b"first"
    assert second is None
    assert conn.metrics.metrics.received_data_packets == 1
    assert "connection-id-mismatch expected=456 got=789 action=drop" in capsys.readouterr().out


def test_unexpected_peer_address_is_dropped_after_peer_is_bound(capsys):
    transport = MemoryTransport()
    conn = ARQPConnection(transport, connection_id=123, fec_debug_side="test")
    push_incoming(transport, Packet(PacketType.DATA, Priority.R1_FRESH, 456, 1, b"first"), ("127.0.0.1", 9000))
    push_incoming(transport, Packet(PacketType.DATA, Priority.R1_FRESH, 456, 2, b"wrong-peer"), ("127.0.0.1", 9001))

    first = conn.recv_once()
    second = conn.recv_once()

    assert first is not None
    assert first[0].payload == b"first"
    assert second is None
    assert conn.metrics.metrics.received_data_packets == 1
    assert "peer-mismatch expected=('127.0.0.1', 9000) got=('127.0.0.1', 9001) action=drop" in capsys.readouterr().out


def test_large_nack_range_is_rejected_without_expansion():
    payload = ARQPConnection._encode_nack_ranges([NackRange(1, MAX_NACK_EXPANDED_SEQS + 1)])

    assert ARQPConnection._decode_nack_ranges(payload) is None


def test_duplicate_data_is_not_delivered_twice(capsys):
    transport = MemoryTransport()
    peer = ("127.0.0.1", 9000)
    conn = ARQPConnection(transport, connection_id=123, fec_debug_side="test")
    packet = Packet(PacketType.DATA, Priority.R1_FRESH, 123, 1, b"once")
    push_incoming(transport, packet, peer)
    push_incoming(transport, packet, peer)

    first = conn.recv_once()
    second = conn.recv_once()

    assert first is not None
    assert first[0].payload == b"once"
    assert second is None
    assert "duplicate-data seq=1 action=drop" in capsys.readouterr().out


def test_stale_data_outside_replay_window_is_dropped(capsys):
    transport = MemoryTransport()
    peer = ("127.0.0.1", 9000)
    conn = ARQPConnection(transport, connection_id=123, fec_debug_side="test")
    push_incoming(transport, Packet(PacketType.DATA, Priority.R1_FRESH, 123, 1, b"first"), peer)
    push_incoming(transport, Packet(PacketType.DATA, Priority.R1_FRESH, 123, REPLAY_WINDOW_SIZE + 2, b"latest"), peer)
    push_incoming(transport, Packet(PacketType.DATA, Priority.R1_FRESH, 123, 2, b"stale"), peer)

    first = conn.recv_once()
    latest = conn.recv_once()
    stale = conn.recv_once()

    assert first is not None
    assert first[0].payload == b"first"
    assert latest is not None
    assert latest[0].payload == b"latest"
    assert stale is None
    assert f"replay-stale type=DATA seq=2 highest={REPLAY_WINDOW_SIZE + 2} action=drop" in capsys.readouterr().out


def test_duplicate_control_packet_does_not_reprocess_nack(capsys):
    transport = MemoryTransport()
    peer = ("127.0.0.1", 9000)
    conn = ARQPConnection(transport, peer=peer, connection_id=123, fec_debug_side="test")
    conn.send_data(b"cached", Priority.R2_PROTECTED)
    transport.sent.clear()
    nack = Packet(
        PacketType.NACK,
        Priority.R3_CRITICAL,
        123,
        99,
        ARQPConnection._encode_nack_ranges([NackRange(1, 1)]),
    )
    push_incoming(transport, nack, peer)
    push_incoming(transport, nack, peer)

    first = conn.recv_once()
    second = conn.recv_once()

    assert first is not None
    assert first[0].packet_type == PacketType.NACK
    assert second is None
    retransmits = [
        packet
        for packet in decode_sent_packets(conn, transport)
        if packet.packet_type == PacketType.DATA and packet.seq == 1
    ]
    assert len(retransmits) == 1
    assert "control-replay type=NACK seq=99 action=drop" in capsys.readouterr().out


def test_expired_cached_data_is_not_retransmitted_after_nack(capsys):
    transport = MemoryTransport()
    peer = ("127.0.0.1", 9000)
    conn = ARQPConnection(transport, peer=peer, connection_id=123, fec_debug_side="test")
    conn.send_data(b"deadline-bound", Priority.R2_PROTECTED)
    transport.sent.clear()
    cached = conn.sent_cache[1]
    cached.sent_at_ms = now_ms_epoch() - 1000
    cached.deadline_ms = 10
    nack = Packet(
        PacketType.NACK,
        Priority.R3_CRITICAL,
        123,
        99,
        ARQPConnection._encode_nack_ranges([NackRange(1, 1)]),
    )
    push_incoming(transport, nack, peer)

    received = conn.recv_once()

    assert received is not None
    assert received[0].packet_type == PacketType.NACK
    assert [
        packet
        for packet in decode_sent_packets(conn, transport)
        if packet.packet_type == PacketType.DATA
    ] == []
    assert conn.metrics.metrics.retransmitted_packets == 0
    assert "retransmit-skip-expired seq=1 action=drop" in capsys.readouterr().out


def test_send_data_rejects_exhausted_data_sequence_space():
    transport = MemoryTransport()
    conn = ARQPConnection(transport, peer=("127.0.0.1", 9000), connection_id=123)
    conn.next_seq = MAX_DATA_SEQ + 1

    with pytest.raises(RuntimeError, match="data sequence space exhausted"):
        conn.send_data(b"too-late", Priority.R1_FRESH)


def test_wire_and_accepted_receive_metrics_are_separate_for_dropped_data(capsys):
    transport = MemoryTransport()
    peer = ("127.0.0.1", 9000)
    conn = ARQPConnection(transport, connection_id=123, fec_debug_side="test")
    packet = Packet(PacketType.DATA, Priority.R1_FRESH, 123, 1, b"once")
    push_incoming(transport, packet, peer)
    push_incoming(transport, packet, peer)

    conn.recv_once()
    conn.recv_once()

    metrics = conn.metrics.metrics
    assert metrics.wire_received_packets == 2
    assert metrics.wire_received_data_packets == 2
    assert metrics.received_packets == 1
    assert metrics.received_data_packets == 1
    assert metrics.dropped_packets == 1
    assert metrics.dropped_data_packets == 1
    assert "duplicate-data seq=1 action=drop" in capsys.readouterr().out


def test_recv_many_batches_deliverable_packets_and_flushes_once():
    transport = MemoryTransport()
    peer = ("127.0.0.1", 9000)
    conn = ARQPConnection(transport, connection_id=123)
    for seq in range(1, 4):
        push_incoming(transport, Packet(PacketType.DATA, Priority.R1_FRESH, 123, seq, f"payload-{seq}".encode()), peer)

    delivered = conn.recv_many(3)

    assert [packet.payload for packet, _addr in delivered] == [b"payload-1", b"payload-2", b"payload-3"]
    assert transport.incoming == []
    assert conn.metrics.metrics.wire_received_data_packets == 3
    assert conn.metrics.metrics.received_data_packets == 3


def test_expired_wire_data_is_dropped_using_serialized_sent_timestamp(capsys):
    transport = MemoryTransport()
    peer = ("127.0.0.1", 9000)
    conn = ARQPConnection(transport, connection_id=123, fec_debug_side="test")
    old_packet = Packet(
        PacketType.DATA,
        Priority.R1_FRESH,
        123,
        1,
        b"expired",
        deadline_ms=1,
        sent_at_ms=now_ms_epoch() - 1000,
    )
    push_incoming(transport, old_packet, peer)

    received = conn.recv_once()

    metrics = conn.metrics.metrics
    assert received is None
    assert metrics.wire_received_data_packets == 1
    assert metrics.received_data_packets == 0
    assert metrics.dropped_data_packets == 1
    assert "expired-data seq=1 action=drop" in capsys.readouterr().out


def test_hello_handshake_roundtrip_validates_peer_metadata():
    client_transport = MemoryTransport()
    server_transport = MemoryTransport()
    server_addr = ("127.0.0.1", 9000)
    client_addr = ("127.0.0.1", 50000)
    client = ARQPConnection(
        client_transport,
        peer=server_addr,
        connection_id=111,
        tx_direction_id=CLIENT_TO_SERVER,
        rx_direction_id=SERVER_TO_CLIENT,
    )
    server = ARQPConnection(
        server_transport,
        connection_id=222,
        tx_direction_id=SERVER_TO_CLIENT,
        rx_direction_id=CLIENT_TO_SERVER,
    )

    client.send_hello()
    server_transport.incoming.append((client_transport.sent[-1][0], client_addr))
    server_item = server.recv_once()
    client_transport.incoming.append((server_transport.sent[-1][0], server_addr))
    client_item = client.recv_once()

    assert server_item is not None
    assert server_item[0].packet_type == PacketType.HELLO
    assert client_item is not None
    assert client_item[0].packet_type == PacketType.HELLO
    assert server.handshake_complete
    assert client.handshake_complete
    assert server.peer_connection_id == 111
    assert client.peer_connection_id == 222
    assert server.peer_hello is not None
    assert server.peer_hello["security_mode"] == SecurityMode.HMAC
    assert server.peer_hello["direction_id"] == CLIENT_TO_SERVER
    assert client.peer_hello is not None
    assert client.peer_hello["direction_id"] == SERVER_TO_CLIENT


def test_require_handshake_blocks_data_until_hello_completes():
    client_transport = MemoryTransport()
    server_transport = MemoryTransport()
    server_addr = ("127.0.0.1", 9000)
    client_addr = ("127.0.0.1", 50000)
    client = ARQPConnection(
        client_transport,
        peer=server_addr,
        connection_id=111,
        tx_direction_id=CLIENT_TO_SERVER,
        rx_direction_id=SERVER_TO_CLIENT,
        require_handshake=True,
    )
    server = ARQPConnection(
        server_transport,
        connection_id=222,
        tx_direction_id=SERVER_TO_CLIENT,
        rx_direction_id=CLIENT_TO_SERVER,
    )

    with pytest.raises(RuntimeError, match="HELLO handshake is not complete"):
        client.send_data(b"blocked", Priority.R1_FRESH)

    client.send_hello()
    server_transport.incoming.append((client_transport.sent[-1][0], client_addr))
    server.recv_once()
    client_transport.incoming.append((server_transport.sent[-1][0], server_addr))
    client.recv_once()
    client_transport.sent.clear()

    seq = client.send_data(b"allowed", Priority.R1_FRESH)

    assert seq == 1
    assert decode_sent_packets(client, client_transport)[0].packet_type == PacketType.DATA


def test_invalid_hello_payload_is_dropped(capsys):
    transport = MemoryTransport()
    peer = ("127.0.0.1", 50000)
    conn = ARQPConnection(
        transport,
        connection_id=123,
        rx_direction_id=CLIENT_TO_SERVER,
        fec_debug_side="test",
    )
    push_incoming(transport, Packet(PacketType.HELLO, Priority.R3_CRITICAL, 456, 10, b"bad"), peer)

    received = conn.recv_once()

    assert received is None
    assert not conn.handshake_complete
    assert conn.metrics.metrics.dropped_control_packets == 1
    assert "hello-invalid action=drop" in capsys.readouterr().out


def test_cleanup_state_removes_expired_cache_and_fec_state():
    transport = MemoryTransport()
    conn = ARQPConnection(transport, peer=("127.0.0.1", 9000), connection_id=123)
    now = now_ms_epoch()
    old = now - STATE_TTL_MS - 1
    key = FECGroupKey(Priority.R2_PROTECTED, 1)
    conn.sent_cache[1] = Packet(PacketType.DATA, Priority.R2_PROTECTED, 123, 1, b"old", sent_at_ms=old)
    conn.pending_nacks[2] = PendingNack(2, Priority.R2_PROTECTED, ("127.0.0.1", 9000), old, old, key)
    conn.received_fec[key].append(
        Packet(PacketType.FEC, Priority.R2_PROTECTED, 123, 100, b"repair", fec_group_id=1, sent_at_ms=old)
    )
    conn.received_fec_data[key].append(
        Packet(PacketType.DATA, Priority.R2_PROTECTED, 123, 3, b"old", fec_group_id=1, sent_at_ms=old)
    )
    conn.pending_fec_missing[key] = [3]
    conn.highest_data_seq = REPLAY_WINDOW_SIZE + 10
    conn.received_data_priorities[1] = Priority.R2_PROTECTED
    conn.recovered_payloads[1] = b"old"
    conn.recovered_data_seqs.add(1)
    conn.acked_data_seqs.add(1)
    conn.nacked_data_seqs.add(1)

    conn._cleanup_state(now)

    assert conn.sent_cache == {}
    assert conn.pending_nacks == {}
    assert key not in conn.received_fec
    assert key not in conn.received_fec_data
    assert key not in conn.pending_fec_missing
    assert conn.received_data_priorities == {}
    assert conn.recovered_payloads == {}
    assert conn.recovered_data_seqs == set()
    assert conn.acked_data_seqs == set()
    assert conn.nacked_data_seqs == set()


def test_cleanup_state_prunes_sent_cache_by_insertion_order():
    transport = MemoryTransport()
    conn = ARQPConnection(transport, peer=("127.0.0.1", 9000), connection_id=123)
    now = now_ms_epoch()
    for seq in range(1, MAX_SENT_CACHE_SIZE + 3):
        conn._cache_sent_packet(
            Packet(
                PacketType.DATA,
                Priority.R2_PROTECTED,
                123,
                seq,
                b"x",
                deadline_ms=STATE_TTL_MS,
                sent_at_ms=now,
            )
        )

    conn._cleanup_state(now)

    assert len(conn.sent_cache) == MAX_SENT_CACHE_SIZE
    assert 1 not in conn.sent_cache
    assert 2 not in conn.sent_cache
    assert MAX_SENT_CACHE_SIZE + 2 in conn.sent_cache


def test_none_security_warns_and_blocks_non_loopback_send():
    import arqp.connection as connection_module

    connection_module._WARNED_NONE_MODE = False
    transport = MemoryTransport()
    with pytest.warns(RuntimeWarning, match="SecurityMode.NONE disables authentication"):
        conn = ARQPConnection(
            transport,
            peer=("203.0.113.10", 9000),
            connection_id=123,
            security_mode=SecurityMode.NONE,
        )

    with pytest.raises(RuntimeError, match="restricted to loopback"):
        conn.send_data(b"insecure", Priority.R1_FRESH)


def test_none_security_allows_explicit_insecure_remote_override():
    transport = MemoryTransport()
    conn = ARQPConnection(
        transport,
        peer=("203.0.113.10", 9000),
        connection_id=123,
        security_mode=SecurityMode.NONE,
        allow_insecure_remote=True,
    )

    conn.send_data(b"insecure-test", Priority.R1_FRESH)

    assert len(transport.sent) == 1


def test_ack_seq_gap_does_not_generate_nack(capsys):
    transport = MemoryTransport()
    conn = ARQPConnection(transport, connection_id=123, fec_debug_side="test")
    peer = ("127.0.0.1", 9000)
    push_incoming(transport, Packet(PacketType.ACK, Priority.R3_CRITICAL, 123, 10, b"1"), peer)

    conn.recv_once()

    assert transport.sent == []
    assert "loss-skip-control type=ACK seq=10" in capsys.readouterr().out


def test_fec_seq_gap_does_not_generate_nack(capsys):
    transport = MemoryTransport()
    conn = ARQPConnection(transport, connection_id=123, fec_debug_side="test")
    peer = ("127.0.0.1", 9000)
    push_incoming(
        transport,
        Packet(PacketType.FEC, Priority.R2_PROTECTED, 123, 20, b"repair", fec_group_id=1, fec_k=4, fec_m=1),
        peer,
    )

    conn.recv_once()

    assert transport.sent == []
    assert "loss-skip-control type=FEC seq=20" in capsys.readouterr().out


def test_server_fec_add_log_uses_received_data_packet_seq(capsys):
    transport = MemoryTransport()
    conn = ARQPConnection(transport, connection_id=123, fec_debug_side="server")
    peer = ("127.0.0.1", 9000)
    push_incoming(
        transport,
        Packet(PacketType.DATA, Priority.R2_PROTECTED, 123, 1, b"r2-1", fec_group_id=1, fec_index=0, fec_k=4, fec_m=1),
        peer,
    )
    push_incoming(
        transport,
        Packet(PacketType.DATA, Priority.R2_PROTECTED, 123, 5, b"r2-5", fec_group_id=1, fec_index=1, fec_k=4, fec_m=1),
        peer,
    )
    push_incoming(
        transport,
        Packet(PacketType.DATA, Priority.R2_PROTECTED, 123, 7, b"r2-7", fec_group_id=1, fec_index=2, fec_k=4, fec_m=1),
        peer,
    )

    conn.recv_once()
    conn.recv_once()
    conn.recv_once()
    conn.flush_debug_logs()

    out = capsys.readouterr().out
    assert "fec-add priority=R2_PROTECTED group=1 count=2/4 seq=5" in out
    assert "fec-add priority=R2_PROTECTED group=1 count=3/4 seq=7" in out


def test_r2_data_gap_generates_nack(capsys):
    transport = MemoryTransport()
    conn = ARQPConnection(transport, connection_id=123, fec_debug_side="test")
    peer = ("127.0.0.1", 9000)
    push_incoming(
        transport,
        Packet(PacketType.DATA, Priority.R2_PROTECTED, 123, 1, b"one", fec_group_id=1, fec_index=0, fec_k=4, fec_m=1),
        peer,
    )
    push_incoming(
        transport,
        Packet(PacketType.DATA, Priority.R2_PROTECTED, 123, 3, b"three", fec_group_id=1, fec_index=2, fec_k=4, fec_m=1),
        peer,
    )

    conn.recv_once()
    conn.recv_once()
    time.sleep((conn._fec_wait_ms() + 5) / 1000)
    conn.recv_once()

    sent_packets = decode_sent_packets(conn, transport)
    nack_packets = [packet for packet in sent_packets if packet.packet_type == PacketType.NACK]
    assert [nack_values(conn, packet) for packet in nack_packets] == [[2]]
    out = capsys.readouterr().out
    assert "loss-detect type=DATA missing=[2]" in out
    assert "pending-nack priority=R2_PROTECTED missing_seq=2" in out
    assert "nack-send missing_seq=2 reason=fec_timeout" in out


def test_r1_fresh_gap_does_not_generate_nack_by_default():
    transport = MemoryTransport()
    conn = ARQPConnection(transport, connection_id=123)
    peer = ("127.0.0.1", 9000)
    push_incoming(transport, Packet(PacketType.DATA, Priority.R1_FRESH, 123, 1, b"one"), peer)
    push_incoming(transport, Packet(PacketType.DATA, Priority.R1_FRESH, 123, 3, b"three"), peer)

    conn.recv_once()
    conn.recv_once()

    sent_packets = decode_sent_packets(conn, transport)
    assert sent_packets == []


def test_r1_fresh_loss_between_r2_packets_does_not_generate_nack():
    transport = MemoryTransport()
    conn = ARQPConnection(transport, connection_id=123)
    peer = ("127.0.0.1", 9000)
    push_incoming(
        transport,
        Packet(PacketType.DATA, Priority.R2_PROTECTED, 123, 1, b"r2-1", fec_group_id=1, fec_index=0, fec_k=4, fec_m=1),
        peer,
    )
    push_incoming(
        transport,
        Packet(PacketType.DATA, Priority.R2_PROTECTED, 123, 3, b"r2-3", fec_group_id=1, fec_index=1, fec_k=4, fec_m=1),
        peer,
    )

    conn.recv_once()
    conn.recv_once()

    sent_packets = decode_sent_packets(conn, transport)
    assert sent_packets == []


def test_r1_between_r2_packets_does_not_create_false_nack():
    transport = MemoryTransport()
    conn = ARQPConnection(transport, connection_id=123)
    peer = ("127.0.0.1", 9000)
    push_incoming(transport, Packet(PacketType.DATA, Priority.R2_PROTECTED, 123, 1, b"r2-1"), peer)
    push_incoming(transport, Packet(PacketType.DATA, Priority.R1_FRESH, 123, 2, b"r1-2"), peer)
    push_incoming(transport, Packet(PacketType.DATA, Priority.R2_PROTECTED, 123, 3, b"r2-3"), peer)

    conn.recv_once()
    conn.recv_once()
    conn.recv_once()

    sent_packets = decode_sent_packets(conn, transport)
    assert sent_packets == []


def test_single_lost_r2_data_recovers_with_fec(capsys):
    transport = MemoryTransport()
    conn = ARQPConnection(transport, connection_id=123, fec_debug_side="test")
    peer = ("127.0.0.1", 9000)
    payloads = {
        1: b"r2-1",
        3: b"r2-3",
        5: b"r2-5",
        7: b"r2-7",
    }
    push_incoming(
        transport,
        Packet(PacketType.DATA, Priority.R2_PROTECTED, 123, 1, payloads[1], fec_group_id=1, fec_index=0, fec_k=4, fec_m=1),
        peer,
    )
    push_incoming(transport, Packet(PacketType.DATA, Priority.R1_FRESH, 123, 2, b"r1-2"), peer)
    push_incoming(transport, Packet(PacketType.DATA, Priority.R1_FRESH, 123, 4, b"r1-4"), peer)
    push_incoming(
        transport,
        Packet(PacketType.DATA, Priority.R2_PROTECTED, 123, 5, payloads[5], fec_group_id=1, fec_index=2, fec_k=4, fec_m=1),
        peer,
    )
    push_incoming(transport, Packet(PacketType.DATA, Priority.R1_FRESH, 123, 6, b"r1-6"), peer)
    push_incoming(
        transport,
        Packet(PacketType.DATA, Priority.R2_PROTECTED, 123, 7, payloads[7], fec_group_id=1, fec_index=3, fec_k=4, fec_m=1),
        peer,
    )
    repair = build_xor_repair([payloads[1], payloads[3], payloads[5], payloads[7]])
    push_incoming(
        transport,
        Packet(PacketType.FEC, Priority.R2_PROTECTED, 123, 100, repair, fec_group_id=1, fec_index=4, fec_k=4, fec_m=1),
        peer,
    )

    while conn.recv_once() is not None:
        pass

    assert conn.recovered_payloads[3] == payloads[3]
    assert conn.metrics.metrics.raw_loss_rate > 0
    assert conn.metrics.metrics.detected_missing_data_count == 1
    assert conn.metrics.metrics.recovered_data_count == 1
    assert conn.metrics.metrics.unrecovered_data_count == 0
    assert conn.metrics.metrics.raw_loss_rate == conn.metrics.metrics.detected_missing_data_count / conn.metrics.metrics.expected_data_packets
    assert conn.metrics.metrics.final_loss_rate == 0.0
    assert conn.metrics.metrics.recovery_success_count == 1
    sent_packets = decode_sent_packets(conn, transport)
    assert [packet for packet in sent_packets if packet.packet_type == PacketType.NACK] == []
    out = capsys.readouterr().out
    assert "recover-success priority=R2_PROTECTED group=1 missing_seq=3" in out
    assert "nack-cancel missing_seq=3 reason=fec_recovered" in out


def test_recovered_r2_data_is_delivered_to_application_and_acked(capsys):
    transport = MemoryTransport()
    conn = ARQPConnection(transport, connection_id=123, fec_debug_side="test")
    peer = ("127.0.0.1", 9000)
    payloads = {1: b"r2-1", 3: b"arqp-random-999", 5: b"r2-5", 7: b"r2-7"}
    push_incoming(
        transport,
        Packet(PacketType.DATA, Priority.R2_PROTECTED, 123, 1, payloads[1], fec_group_id=1, fec_index=0, fec_k=4, fec_m=1),
        peer,
    )
    push_incoming(transport, Packet(PacketType.DATA, Priority.R1_FRESH, 123, 2, b"r1-2"), peer)
    push_incoming(transport, Packet(PacketType.DATA, Priority.R1_FRESH, 123, 4, b"r1-4"), peer)
    push_incoming(
        transport,
        Packet(PacketType.DATA, Priority.R2_PROTECTED, 123, 5, payloads[5], fec_group_id=1, fec_index=2, fec_k=4, fec_m=1),
        peer,
    )
    push_incoming(transport, Packet(PacketType.DATA, Priority.R1_FRESH, 123, 6, b"r1-6"), peer)
    push_incoming(
        transport,
        Packet(PacketType.DATA, Priority.R2_PROTECTED, 123, 7, payloads[7], fec_group_id=1, fec_index=3, fec_k=4, fec_m=1),
        peer,
    )
    repair = build_xor_repair([payloads[1], payloads[3], payloads[5], payloads[7]])
    push_incoming(
        transport,
        Packet(PacketType.FEC, Priority.R2_PROTECTED, 123, 100, repair, fec_group_id=1, fec_index=4, fec_k=4, fec_m=1),
        peer,
    )

    delivered = []
    while True:
        item = conn.recv_once()
        if item is None:
            break
        delivered.append(item[0])

    recovered = [packet for packet in delivered if packet.seq == 3 and packet.packet_type == PacketType.DATA]
    assert len(recovered) == 1
    assert recovered[0].payload == payloads[3]
    assert conn.metrics.metrics.raw_loss_rate > 0
    assert conn.metrics.metrics.final_loss_rate == 0.0
    assert conn.metrics.metrics.recovery_success_count == 1
    sent_packets = decode_sent_packets(conn, transport)
    ack_payloads = [ack_value(conn, packet) for packet in sent_packets if packet.packet_type == PacketType.ACK]
    assert ack_payloads.count(3) == 1
    assert "recover-success priority=R2_PROTECTED group=1 missing_seq=3 payload=b'arqp-random-999'" in capsys.readouterr().out


def test_fec_metadata_recovers_trailing_r2_loss_without_later_sequence_gap(capsys):
    transport = MemoryTransport()
    conn = ARQPConnection(transport, connection_id=123, fec_debug_side="test")
    peer = ("127.0.0.1", 9000)
    packets = [
        Packet(PacketType.DATA, Priority.R2_PROTECTED, 123, 1, b"r2-1", fec_group_id=1, fec_index=0, fec_k=4, fec_m=1),
        Packet(PacketType.DATA, Priority.R2_PROTECTED, 123, 3, b"r2-3", fec_group_id=1, fec_index=1, fec_k=4, fec_m=1),
        Packet(PacketType.DATA, Priority.R2_PROTECTED, 123, 5, b"r2-5", fec_group_id=1, fec_index=2, fec_k=4, fec_m=1),
        Packet(PacketType.DATA, Priority.R2_PROTECTED, 123, 7, b"r2-7", fec_group_id=1, fec_index=3, fec_k=4, fec_m=1),
    ]
    for packet in packets[:3]:
        push_incoming(transport, packet, peer)
    push_incoming(
        transport,
        Packet(
            PacketType.FEC,
            Priority.R2_PROTECTED,
            123,
            100,
            encode_repair_payload(packets),
            fec_group_id=1,
            fec_index=4,
            fec_k=4,
            fec_m=1,
        ),
        peer,
    )

    delivered = []
    while True:
        item = conn.recv_once()
        if item is None:
            break
        delivered.append(item[0])

    recovered = [packet for packet in delivered if packet.seq == 7 and packet.packet_type == PacketType.DATA]
    assert len(recovered) == 1
    assert recovered[0].payload == b"r2-7"
    assert conn.metrics.metrics.recovery_success_count == 1
    sent_packets = decode_sent_packets(conn, transport)
    assert [packet for packet in sent_packets if packet.packet_type == PacketType.NACK] == []
    out = capsys.readouterr().out
    assert "loss-detect type=FEC missing=[7]" in out
    assert "recover-success priority=R2_PROTECTED group=1 missing_seq=7" in out


def test_recovered_r2_data_can_be_echoed_to_client():
    server_transport = MemoryTransport()
    client_transport = MemoryTransport()
    peer = ("127.0.0.1", 50000)
    server = ARQPConnection(
        server_transport,
        connection_id=123,
        security_mode=SecurityMode.HMAC,
        tx_direction_id=SERVER_TO_CLIENT,
        rx_direction_id=CLIENT_TO_SERVER,
    )
    client = ARQPConnection(
        client_transport,
        peer=("127.0.0.1", 9000),
        connection_id=123,
        security_mode=SecurityMode.HMAC,
        tx_direction_id=CLIENT_TO_SERVER,
        rx_direction_id=SERVER_TO_CLIENT,
    )
    payloads = {1: b"r2-1", 3: b"arqp-random-999", 5: b"r2-5", 7: b"r2-7"}
    for packet in [
        Packet(PacketType.DATA, Priority.R2_PROTECTED, 123, 1, payloads[1], fec_group_id=1, fec_index=0, fec_k=4, fec_m=1),
        Packet(PacketType.DATA, Priority.R1_FRESH, 123, 2, b"r1-2"),
        Packet(PacketType.DATA, Priority.R1_FRESH, 123, 4, b"r1-4"),
        Packet(PacketType.DATA, Priority.R2_PROTECTED, 123, 5, payloads[5], fec_group_id=1, fec_index=2, fec_k=4, fec_m=1),
        Packet(PacketType.DATA, Priority.R1_FRESH, 123, 6, b"r1-6"),
        Packet(PacketType.DATA, Priority.R2_PROTECTED, 123, 7, payloads[7], fec_group_id=1, fec_index=3, fec_k=4, fec_m=1),
        Packet(
            PacketType.FEC,
            Priority.R2_PROTECTED,
            123,
            100,
            build_xor_repair([payloads[1], payloads[3], payloads[5], payloads[7]]),
            fec_group_id=1,
            fec_index=4,
            fec_k=4,
            fec_m=1,
        ),
    ]:
        push_incoming(server_transport, packet, peer)

    while True:
        item = server.recv_once()
        if item is None:
            break
        packet, addr = item
        if packet.packet_type == PacketType.DATA and packet.seq in server.recovered_data_seqs:
            server.peer = addr
            server.send_data(b"server-echo:" + packet.payload, packet.priority)

    echo_raw = [
        raw
        for raw, _ in server_transport.sent
        if decode_packet(raw, DEFAULT_SECRET_KEY, server.security_mode, server.tx_direction_id).packet_type == PacketType.DATA
    ][0]
    client_transport.incoming.append((echo_raw, ("127.0.0.1", 9000)))
    received = client.recv_once()

    assert received is not None
    assert received[0].packet_type == PacketType.DATA
    assert received[0].payload == b"server-echo:arqp-random-999"


def test_r2_single_loss_without_fec_sends_nack_after_wait(capsys):
    transport = MemoryTransport()
    conn = ARQPConnection(transport, connection_id=123, fec_debug_side="test")
    peer = ("127.0.0.1", 9000)
    push_incoming(
        transport,
        Packet(PacketType.DATA, Priority.R2_PROTECTED, 123, 1, b"r2-1", fec_group_id=1, fec_index=0, fec_k=4, fec_m=1),
        peer,
    )
    push_incoming(transport, Packet(PacketType.DATA, Priority.R1_FRESH, 123, 2, b"r1-2"), peer)
    push_incoming(
        transport,
        Packet(PacketType.DATA, Priority.R2_PROTECTED, 123, 5, b"r2-5", fec_group_id=1, fec_index=2, fec_k=4, fec_m=1),
        peer,
    )

    while conn.recv_once() is not None:
        pass
    time.sleep((conn._fec_wait_ms() + 5) / 1000)
    conn.recv_once()

    sent_packets = decode_sent_packets(conn, transport)
    nack_packets = [packet for packet in sent_packets if packet.packet_type == PacketType.NACK]
    assert [nack_values(conn, packet) for packet in nack_packets] == [[3]]
    out = capsys.readouterr().out
    assert "pending-nack priority=R2_PROTECTED missing_seq=3" in out
    assert "nack-send missing_seq=3 reason=fec_timeout" in out


def test_recover_success_removes_same_seq_from_pending_nacks(capsys):
    transport = MemoryTransport()
    conn = ARQPConnection(transport, connection_id=123, fec_debug_side="test")
    peer = ("127.0.0.1", 9000)
    payloads = {1: b"r2-1", 3: b"r2-3", 5: b"r2-5", 7: b"r2-7"}
    push_incoming(
        transport,
        Packet(PacketType.DATA, Priority.R2_PROTECTED, 123, 1, payloads[1], fec_group_id=1, fec_index=0, fec_k=4, fec_m=1),
        peer,
    )
    push_incoming(transport, Packet(PacketType.DATA, Priority.R1_FRESH, 123, 2, b"r1-2"), peer)
    push_incoming(
        transport,
        Packet(PacketType.DATA, Priority.R2_PROTECTED, 123, 5, payloads[5], fec_group_id=1, fec_index=2, fec_k=4, fec_m=1),
        peer,
    )
    push_incoming(transport, Packet(PacketType.DATA, Priority.R1_FRESH, 123, 6, b"r1-6"), peer)
    push_incoming(
        transport,
        Packet(PacketType.DATA, Priority.R2_PROTECTED, 123, 7, payloads[7], fec_group_id=1, fec_index=3, fec_k=4, fec_m=1),
        peer,
    )
    repair = build_xor_repair([payloads[1], payloads[3], payloads[5], payloads[7]])
    push_incoming(
        transport,
        Packet(PacketType.FEC, Priority.R2_PROTECTED, 123, 100, repair, fec_group_id=1, fec_index=4, fec_k=4, fec_m=1),
        peer,
    )

    while conn.recv_once() is not None:
        pass
    time.sleep((conn._fec_wait_ms() + 5) / 1000)
    conn.recv_once()

    assert 3 not in conn.pending_nacks
    sent_packets = decode_sent_packets(conn, transport)
    assert [packet for packet in sent_packets if packet.packet_type == PacketType.NACK] == []
    out = capsys.readouterr().out
    assert "nack-cancel missing_seq=3 reason=fec_recovered" in out
    assert "nack-send missing_seq=3 reason=fec_timeout" not in out


def test_two_lost_r2_data_fec_fails_and_nack_targets_missing(capsys):
    transport = MemoryTransport()
    conn = ARQPConnection(transport, connection_id=123, fec_debug_side="test")
    peer = ("127.0.0.1", 9000)
    payloads = {
        1: b"r2-1",
        3: b"r2-3",
        5: b"r2-5",
        7: b"r2-7",
    }
    push_incoming(
        transport,
        Packet(PacketType.DATA, Priority.R2_PROTECTED, 123, 1, payloads[1], fec_group_id=1, fec_index=0, fec_k=4, fec_m=1),
        peer,
    )
    push_incoming(transport, Packet(PacketType.DATA, Priority.R1_FRESH, 123, 2, b"r1-2"), peer)
    push_incoming(transport, Packet(PacketType.DATA, Priority.R1_FRESH, 123, 4, b"r1-4"), peer)
    push_incoming(transport, Packet(PacketType.DATA, Priority.R1_FRESH, 123, 6, b"r1-6"), peer)
    push_incoming(
        transport,
        Packet(PacketType.DATA, Priority.R2_PROTECTED, 123, 7, payloads[7], fec_group_id=1, fec_index=3, fec_k=4, fec_m=1),
        peer,
    )
    repair = build_xor_repair([payloads[1], payloads[3], payloads[5], payloads[7]])
    push_incoming(
        transport,
        Packet(PacketType.FEC, Priority.R2_PROTECTED, 123, 100, repair, fec_group_id=1, fec_index=4, fec_k=4, fec_m=1),
        peer,
    )

    while conn.recv_once() is not None:
        pass
    time.sleep((conn._fec_wait_ms() + 5) / 1000)
    conn.recv_once()

    sent_packets = decode_sent_packets(conn, transport)
    nack_packets = [packet for packet in sent_packets if packet.packet_type == PacketType.NACK]
    assert [nack_values(conn, packet) for packet in nack_packets] == [[3, 5]]
    out = capsys.readouterr().out
    assert "recover-fail priority=R2_PROTECTED group=1 missing_seq=3" in out
    assert "recover-fail priority=R2_PROTECTED group=1 missing_seq=5" in out
    assert "nack-send missing_seq=3 reason=fec_timeout" in out
    assert "nack-send missing_seq=5 reason=fec_timeout" in out


def test_control_packet_gap_is_not_data_loss():
    transport = MemoryTransport()
    conn = ARQPConnection(transport, connection_id=123)
    peer = ("127.0.0.1", 9000)
    push_incoming(
        transport,
        Packet(PacketType.DATA, Priority.R2_PROTECTED, 123, 1, b"r2-1", fec_group_id=1, fec_index=0, fec_k=4, fec_m=1),
        peer,
    )
    push_incoming(
        transport,
        Packet(PacketType.FEC, Priority.R2_PROTECTED, 123, 3, b"repair", fec_group_id=1, fec_index=4, fec_k=4, fec_m=1),
        peer,
    )
    push_incoming(
        transport,
        Packet(PacketType.DATA, Priority.R2_PROTECTED, 123, 5, b"r2-5", fec_group_id=1, fec_index=1, fec_k=4, fec_m=1),
        peer,
    )

    conn.recv_once()
    conn.recv_once()
    conn.recv_once()

    sent_packets = decode_sent_packets(conn, transport)
    assert sent_packets == []


def test_r2_and_r1_use_separate_fec_group_keys_when_r1_fec_is_enabled():
    transport = MemoryTransport()
    peer = ("127.0.0.1", 9000)
    conn = ARQPConnection(transport, peer=peer, connection_id=123)
    conn.metrics.metrics.loss_rate = 0.20

    conn.send_data(b"r2", Priority.R2_PROTECTED)
    conn.send_data(b"r1", Priority.R1_FRESH)

    r2_packet = decode_packet(transport.sent[0][0], DEFAULT_SECRET_KEY)
    r1_packet = decode_packet(transport.sent[1][0], DEFAULT_SECRET_KEY)

    assert r2_packet.fec_group_id > 0
    assert r1_packet.fec_group_id > 0
    assert conn.fec_group_key(r2_packet) != conn.fec_group_key(r1_packet)
    assert len(conn.fec_groups[conn.fec_group_key(r2_packet)]) == 1
    assert len(conn.fec_groups[conn.fec_group_key(r1_packet)]) == 1


def test_r1_low_loss_and_r0_are_not_fec_targets():
    transport = MemoryTransport()
    peer = ("127.0.0.1", 9000)
    conn = ARQPConnection(transport, peer=peer, connection_id=123)
    conn.metrics.metrics.loss_rate = 0.01

    conn.send_data(b"r1", Priority.R1_FRESH)
    conn.send_data(b"r0", Priority.R0_DISPOSABLE)

    r1_packet = decode_packet(transport.sent[0][0], DEFAULT_SECRET_KEY)
    r0_packet = decode_packet(transport.sent[1][0], DEFAULT_SECRET_KEY)

    assert r1_packet.fec_group_id == 0
    assert r0_packet.fec_group_id == 0
    assert conn.fec_groups == {}


def test_nack_limiter_blocks_duplicate_seq_inside_cooldown():
    limiter = NackLimiter()
    seq = 42
    smoothed_rtt_ms = 50.0

    assert limiter.allow(seq, smoothed_rtt_ms)
    assert not limiter.allow(seq, smoothed_rtt_ms)


def test_nack_limiter_uses_jitter_and_exponential_backoff():
    limiter = NackLimiter()
    seq = 42
    smoothed_rtt_ms = 50.0
    jitter_ms = 100.0

    assert limiter.cooldown_ms(smoothed_rtt_ms, jitter_ms) == 50
    assert limiter.allow(seq, smoothed_rtt_ms, jitter_ms)
    limiter.last_sent_ms[seq] -= 99
    assert not limiter.allow(seq, smoothed_rtt_ms, jitter_ms)
    limiter.last_sent_ms[seq] -= 1
    assert limiter.allow(seq, smoothed_rtt_ms, jitter_ms)


def test_r2_fec_packet_payload_is_group_payload_xor_and_not_all_zero():
    transport = MemoryTransport()
    peer = ("127.0.0.1", 9000)
    conn = ARQPConnection(transport, peer=peer, connection_id=123)
    conn.metrics.metrics.loss_rate = 0.2
    payloads = [b"\x01alpha", b"\x02bravo!", b"\x03charlie", b"\x04delta!!"]

    for payload in payloads:
        conn.send_data(payload, Priority.R2_PROTECTED)

    sent_packets = [decode_packet(raw, DEFAULT_SECRET_KEY) for raw, _ in transport.sent]
    fec_packets = [packet for packet in sent_packets if packet.packet_type == PacketType.FEC]
    data_packets = [packet for packet in sent_packets if packet.packet_type == PacketType.DATA]
    expected = build_xor_repair(payloads)

    assert len(fec_packets) == 2
    assert len(data_packets) == FEC_GROUP_K
    lengths, repair_payload = decode_repair_payload(fec_packets[0].payload)
    assert lengths == [len(payload) for payload in payloads]
    assert repair_payload == expected
    assert repair_payload != b"\x00" * len(repair_payload)
    assert fec_packets[0].fec_m == 2
    assert fec_packets[1].payload != fec_packets[0].payload


def test_two_lost_r2_data_recovers_with_two_fec_repairs(capsys):
    transport = MemoryTransport()
    conn = ARQPConnection(transport, connection_id=123, fec_debug_side="test")
    peer = ("127.0.0.1", 9000)
    packets = [
        Packet(PacketType.DATA, Priority.R2_PROTECTED, 123, 1, b"r2-1", fec_group_id=1, fec_index=0, fec_k=4, fec_m=2),
        Packet(PacketType.DATA, Priority.R2_PROTECTED, 123, 3, b"r2-3", fec_group_id=1, fec_index=1, fec_k=4, fec_m=2),
        Packet(PacketType.DATA, Priority.R2_PROTECTED, 123, 5, b"r2-5", fec_group_id=1, fec_index=2, fec_k=4, fec_m=2),
        Packet(PacketType.DATA, Priority.R2_PROTECTED, 123, 7, b"r2-7", fec_group_id=1, fec_index=3, fec_k=4, fec_m=2),
    ]
    for packet in [packets[0], packets[3]]:
        push_incoming(transport, packet, peer)
    for repair_index in range(2):
        push_incoming(
            transport,
            Packet(
                PacketType.FEC,
                Priority.R2_PROTECTED,
                123,
                100 + repair_index,
                encode_repair_payload(packets, repair_index),
                fec_group_id=1,
                fec_index=4 + repair_index,
                fec_k=4,
                fec_m=2,
            ),
            peer,
        )

    delivered = []
    while True:
        item = conn.recv_once()
        if item is None:
            break
        delivered.append(item[0])

    recovered = {
        packet.seq: packet.payload
        for packet in delivered
        if packet.packet_type == PacketType.DATA and packet.seq in {3, 5}
    }
    assert recovered == {3: b"r2-3", 5: b"r2-5"}
    assert conn.metrics.metrics.recovery_success_count == 2
    sent_packets = decode_sent_packets(conn, transport)
    assert [packet for packet in sent_packets if packet.packet_type == PacketType.NACK] == []
    out = capsys.readouterr().out
    assert "nack-cancel missing_seq=2 reason=fec_metadata_refined" in out
    assert "loss-detect type=FEC missing=[5]" in out
    assert "recover-success priority=R2_PROTECTED group=1 missing_seq=3" in out
    assert "recover-success priority=R2_PROTECTED group=1 missing_seq=5" in out


def assert_same_group_id_different_priority_stays_split(conn: ARQPConnection) -> None:
    conn.metrics.metrics.loss_rate = 0.20

    conn.send_data(b"r2", Priority.R2_PROTECTED)
    conn.send_data(b"r1", Priority.R1_FRESH)

    sent_packets = [decode_packet(raw, DEFAULT_SECRET_KEY, conn.security_mode, conn.tx_direction_id) for raw, _ in conn.transport.sent]
    data_packets = [packet for packet in sent_packets if packet.packet_type == PacketType.DATA]
    r2_packet = next(packet for packet in data_packets if packet.priority == Priority.R2_PROTECTED)
    r1_packet = next(packet for packet in data_packets if packet.priority == Priority.R1_FRESH)

    assert r2_packet.fec_group_id == r1_packet.fec_group_id
    assert conn.fec_group_key(r2_packet) != conn.fec_group_key(r1_packet)
    assert [packet.priority for packet in conn.fec_groups[conn.fec_group_key(r2_packet)]] == [Priority.R2_PROTECTED]
    assert [packet.priority for packet in conn.fec_groups[conn.fec_group_key(r1_packet)]] == [Priority.R1_FRESH]


def test_client_side_same_fec_group_id_different_priority_is_split():
    transport = MemoryTransport()
    conn = ARQPConnection(
        transport,
        peer=("127.0.0.1", 9000),
        connection_id=123,
        security_mode=SecurityMode.HMAC,
        tx_direction_id=CLIENT_TO_SERVER,
        rx_direction_id=SERVER_TO_CLIENT,
    )
    conn.metrics.metrics.loss_rate = 0.2
    conn.metrics.metrics.loss_rate = 0.2

    assert_same_group_id_different_priority_stays_split(conn)


def test_server_side_same_fec_group_id_different_priority_is_split():
    transport = MemoryTransport()
    conn = ARQPConnection(
        transport,
        peer=("127.0.0.1", 50000),
        connection_id=123,
        security_mode=SecurityMode.HMAC,
        tx_direction_id=SERVER_TO_CLIENT,
        rx_direction_id=CLIENT_TO_SERVER,
    )

    assert_same_group_id_different_priority_stays_split(conn)


def test_mixed_priority_r2_seq_1_3_5_7_skip_fec_when_loss_zero():
    transport = MemoryTransport()
    conn = ARQPConnection(
        transport,
        peer=("127.0.0.1", 9000),
        connection_id=123,
        security_mode=SecurityMode.HMAC,
        tx_direction_id=CLIENT_TO_SERVER,
        rx_direction_id=SERVER_TO_CLIENT,
    )
    sends = [
        (Priority.R2_PROTECTED, b"r2-1"),
        (Priority.R1_FRESH, b"r1-2"),
        (Priority.R2_PROTECTED, b"r2-3"),
        (Priority.R1_FRESH, b"r1-4"),
        (Priority.R2_PROTECTED, b"r2-5"),
        (Priority.R1_FRESH, b"r1-6"),
        (Priority.R2_PROTECTED, b"r2-7"),
    ]

    for priority, payload in sends:
        conn.send_data(payload, priority)

    sent_packets = [decode_packet(raw, DEFAULT_SECRET_KEY, conn.security_mode, conn.tx_direction_id) for raw, _ in transport.sent]
    data_packets = [packet for packet in sent_packets if packet.packet_type == PacketType.DATA]
    fec_packets = [packet for packet in sent_packets if packet.packet_type == PacketType.FEC]
    r2_packets = [packet for packet in data_packets if packet.priority == Priority.R2_PROTECTED]
    r1_packets = [packet for packet in data_packets if packet.priority == Priority.R1_FRESH]

    assert [packet.seq for packet in r2_packets] == [1, 3, 5, 7]
    assert [packet.fec_group_id for packet in r2_packets] == [0, 0, 0, 0]
    assert [packet.fec_group_id for packet in r1_packets] == [0, 0, 0]
    assert fec_packets == []
    assert conn.metrics.metrics.fec_packets == 0


def test_mixed_priority_r2_seq_1_3_5_7_emit_fec_when_loss_is_observed():
    transport = MemoryTransport()
    conn = ARQPConnection(
        transport,
        peer=("127.0.0.1", 9000),
        connection_id=123,
        security_mode=SecurityMode.HMAC,
        tx_direction_id=CLIENT_TO_SERVER,
        rx_direction_id=SERVER_TO_CLIENT,
    )
    conn.metrics.metrics.loss_rate = 0.03
    sends = [
        (Priority.R2_PROTECTED, b"r2-1"),
        (Priority.R1_FRESH, b"r1-2"),
        (Priority.R2_PROTECTED, b"r2-3"),
        (Priority.R1_FRESH, b"r1-4"),
        (Priority.R2_PROTECTED, b"r2-5"),
        (Priority.R1_FRESH, b"r1-6"),
        (Priority.R2_PROTECTED, b"r2-7"),
    ]

    for priority, payload in sends:
        conn.send_data(payload, priority)

    sent_packets = [decode_packet(raw, DEFAULT_SECRET_KEY, conn.security_mode, conn.tx_direction_id) for raw, _ in transport.sent]
    data_packets = [packet for packet in sent_packets if packet.packet_type == PacketType.DATA]
    fec_packets = [packet for packet in sent_packets if packet.packet_type == PacketType.FEC]
    r2_packets = [packet for packet in data_packets if packet.priority == Priority.R2_PROTECTED]
    r1_packets = [packet for packet in data_packets if packet.priority == Priority.R1_FRESH]

    assert [packet.seq for packet in r2_packets] == [1, 3, 5, 7]
    assert [packet.fec_group_id for packet in r2_packets] == [1, 1, 1, 1]
    assert [packet.fec_group_id for packet in r1_packets] == [0, 0, 0]
    assert len(fec_packets) == 1
    assert fec_packets[0].priority == Priority.R2_PROTECTED
    assert fec_packets[0].fec_group_id == 1
    assert conn.metrics.metrics.fec_packets == 1
