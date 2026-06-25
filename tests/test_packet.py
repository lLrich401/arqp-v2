from arqp import Packet, PacketType, Priority, encode_packet, decode_packet


def test_packet_roundtrip():
    key = b"test-key"
    p = Packet(PacketType.DATA, Priority.R2_PROTECTED, 123, 1, b"hello", deadline_ms=300)
    raw = encode_packet(p, key)
    out = decode_packet(raw, key)
    assert out.packet_type == PacketType.DATA
    assert out.priority == Priority.R2_PROTECTED
    assert out.connection_id == 123
    assert out.seq == 1
    assert out.payload == b"hello"
