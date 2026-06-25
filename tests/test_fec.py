from arqp import Packet, PacketType, Priority
from arqp.fec import (
    build_repair_for_packets,
    build_xor_repair,
    choose_fec_m,
    encode_repair_payload,
    recover_missing_payload,
    recover_one_missing,
)


def test_xor_fec_recover_one_missing():
    a = b"abc"
    b = b"def"
    c = b"ghi"
    repair = build_xor_repair([a, b, c])
    recovered = recover_one_missing([a, c], repair)
    assert recovered == b


def test_choose_fec_m_has_overhead_limit():
    assert choose_fec_m(10, 0.20, max_overhead=0.25) <= 2


def test_xor_fec_uses_zero_padding_for_different_payload_lengths():
    repair = build_xor_repair([b"\x01\x02", b"\x03\x04\x05"])
    assert repair == b"\x02\x06\x05"


def test_recover_missing_payload_from_group_with_one_missing_data_packet():
    packets = [
        Packet(PacketType.DATA, Priority.R2_PROTECTED, 1, 1, b"aa", fec_group_id=7, fec_index=0, fec_k=3),
        Packet(PacketType.DATA, Priority.R2_PROTECTED, 1, 2, b"bbb", fec_group_id=7, fec_index=1, fec_k=3),
        Packet(PacketType.DATA, Priority.R2_PROTECTED, 1, 3, b"cccc", fec_group_id=7, fec_index=2, fec_k=3),
    ]
    repair = encode_repair_payload(packets)

    recovered = recover_missing_payload(
        [packets[0], packets[2]],
        repair,
        missing_fec_index=1,
        fec_k=3,
        missing_payload_len=len(packets[1].payload),
    )

    assert recovered == packets[1].payload


def test_recover_missing_payload_preserves_trailing_null_bytes():
    packets = [
        Packet(PacketType.DATA, Priority.R2_PROTECTED, 1, 1, b"alpha", fec_group_id=7, fec_index=0, fec_k=3),
        Packet(PacketType.DATA, Priority.R2_PROTECTED, 1, 2, b"binary-data\x00\x00", fec_group_id=7, fec_index=1, fec_k=3),
        Packet(PacketType.DATA, Priority.R2_PROTECTED, 1, 3, b"charlie", fec_group_id=7, fec_index=2, fec_k=3),
    ]
    repair = encode_repair_payload(packets)

    recovered = recover_missing_payload([packets[0], packets[2]], repair, missing_fec_index=1, fec_k=3)

    assert recovered == b"binary-data\x00\x00"
