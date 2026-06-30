import pytest

from arqp import Packet, PacketType, Priority, decode_packet, encode_packet


def test_packet_roundtrip():
    key = b"test-key"
    p = Packet(PacketType.DATA, Priority.R2_PROTECTED, 123, 1, b"hello", deadline_ms=300, sent_at_ms=123456789)
    raw = encode_packet(p, key)
    out = decode_packet(raw, key)
    assert out.packet_type == PacketType.DATA
    assert out.priority == Priority.R2_PROTECTED
    assert out.connection_id == 123
    assert out.seq == 1
    assert out.payload == b"hello"
    assert out.deadline_ms == 300
    assert out.sent_at_ms == 123456789


def test_encode_rejects_payload_too_large_for_wire_header():
    key = b"test-key"
    p = Packet(PacketType.DATA, Priority.R2_PROTECTED, 123, 1, b"x" * 65536)

    with pytest.raises(ValueError, match="payload_len"):
        encode_packet(p, key)


def test_encode_rejects_out_of_range_sequence_number():
    key = b"test-key"
    p = Packet(PacketType.DATA, Priority.R2_PROTECTED, 123, -1, b"hello")

    with pytest.raises(ValueError, match="seq"):
        encode_packet(p, key)


def test_encode_rejects_out_of_range_sent_timestamp():
    key = b"test-key"
    p = Packet(PacketType.DATA, Priority.R2_PROTECTED, 123, 1, b"hello", sent_at_ms=-1)

    with pytest.raises(ValueError, match="sent_at_ms"):
        encode_packet(p, key)


def test_encode_rejects_unknown_packet_type():
    key = b"test-key"
    p = Packet(99, Priority.R2_PROTECTED, 123, 1, b"hello")

    with pytest.raises(ValueError, match="packet_type"):
        encode_packet(p, key)


def test_encode_rejects_unknown_priority():
    key = b"test-key"
    p = Packet(PacketType.DATA, 99, 123, 1, b"hello")

    with pytest.raises(ValueError, match="priority"):
        encode_packet(p, key)
