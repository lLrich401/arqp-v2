import pytest

from arqp import Packet, PacketType, Priority
from arqp.fec import FECGroupKey, build_xor_repair, decode_repair_payload, encode_repair_payload
from arqp.fec_manager import FECGroupManager, fec_profile_names
from arqp.types import NetworkMetrics


def make_data(priority: Priority, seq: int, payload: bytes, group_id: int = 0) -> Packet:
    return Packet(PacketType.DATA, priority, 123, seq, payload, fec_group_id=group_id)


def test_r2_and_r1_same_group_id_are_separate_groups():
    manager = FECGroupManager(123, loss_rate=0.05)
    r2 = make_data(Priority.R2_PROTECTED, 1, b"r2", group_id=1)
    r1 = make_data(Priority.R1_FRESH, 2, b"r1", group_id=1)

    r2_key = manager.add_packet(r2)
    r1_key = manager.add_packet(r1)

    assert r2_key == FECGroupKey(Priority.R2_PROTECTED, 1)
    assert r1_key == FECGroupKey(Priority.R1_FRESH, 1)
    assert r2_key != r1_key


def test_r0_is_not_added_to_fec_group():
    manager = FECGroupManager(123)
    packet = make_data(Priority.R0_DISPOSABLE, 1, b"drop-me")

    assert manager.add_packet(packet) is None
    assert manager.groups == {}
    assert packet.fec_group_id == 0


def test_r2_skips_fec_at_zero_loss_to_reduce_overhead():
    manager = FECGroupManager(123, loss_rate=0.0)
    packets = [make_data(Priority.R2_PROTECTED, i + 1, f"r2-{i}".encode()) for i in range(4)]

    keys = [manager.add_packet(packet) for packet in packets]

    assert keys == [None, None, None, None]
    assert manager.build_repair_packets(Priority.R2_PROTECTED, 1) == []


def test_r2_emits_fec_when_loss_is_observed():
    manager = FECGroupManager(123, loss_rate=0.05)
    packets = [make_data(Priority.R2_PROTECTED, i + 1, f"r2-{i}".encode()) for i in range(4)]

    for packet in packets:
        key = manager.add_packet(packet)

    assert key is not None
    assert manager.should_emit_repair(Priority.R2_PROTECTED, key.group_id, NetworkMetrics(loss_rate=0.05))
    repairs = manager.build_repair_packets(Priority.R2_PROTECTED, key.group_id)
    assert len(repairs) == 1
    assert repairs[0].fec_m == 1


def test_r2_adaptive_fec_emits_two_repairs_at_higher_loss():
    manager = FECGroupManager(123, loss_rate=0.2)
    packets = [make_data(Priority.R2_PROTECTED, i + 1, f"r2-{i}".encode()) for i in range(4)]

    for packet in packets:
        key = manager.add_packet(packet)

    assert key is not None
    repairs = manager.build_repair_packets(Priority.R2_PROTECTED, key.group_id)
    assert len(repairs) == 2
    assert repairs[0].fec_m == 2


def test_r1_low_loss_does_not_emit_fec():
    manager = FECGroupManager(123, loss_rate=0.04)
    packets = [make_data(Priority.R1_FRESH, i + 1, f"r1-{i}".encode()) for i in range(3)]

    keys = [manager.add_packet(packet) for packet in packets]

    assert keys == [None, None, None]
    assert manager.groups == {}


def test_r1_high_loss_emits_fec():
    manager = FECGroupManager(123, loss_rate=0.05)
    packets = [make_data(Priority.R1_FRESH, i + 1, f"r1-{i}".encode()) for i in range(3)]

    for packet in packets:
        key = manager.add_packet(packet)

    assert key is not None
    assert manager.should_emit_repair(Priority.R1_FRESH, key.group_id, NetworkMetrics(loss_rate=0.05))
    repair = manager.build_repair_packet(Priority.R1_FRESH, key.group_id)
    assert repair is not None
    assert repair.fec_k == 3
    assert repair.fec_m == 1


def test_repair_payload_matches_xor_result():
    manager = FECGroupManager(123, loss_rate=0.05)
    payloads = [b"net-test-ABC", b"packet-77", b"arqp-random-999", b"loss-check-ZZ"]

    for i, payload in enumerate(payloads):
        key = manager.add_packet(make_data(Priority.R2_PROTECTED, i + 1, payload))

    assert key is not None
    repair = manager.build_repair_packet(Priority.R2_PROTECTED, key.group_id)
    assert repair is not None
    lengths, repair_payload = decode_repair_payload(repair.payload)
    assert lengths == [len(payload) for payload in payloads]
    assert repair_payload == build_xor_repair(payloads)


def test_different_length_payload_can_recover_one_missing_payload():
    manager = FECGroupManager(123, loss_rate=0.05)
    payloads = [b"short", b"packet-77", b"longest-payload-in-group", b"zz"]
    packets = [make_data(Priority.R2_PROTECTED, i + 1, payload) for i, payload in enumerate(payloads)]

    for packet in packets:
        key = manager.add_packet(packet)

    assert key is not None
    repair = manager.build_repair_packet(Priority.R2_PROTECTED, key.group_id)
    assert repair is not None
    missing = packets[2]
    recovered = manager.try_recover_missing(key, [packets[0], packets[1], packets[3]], repair.payload)

    assert recovered == missing.payload


def test_two_missing_payloads_can_recover_with_two_r2_repair_packets():
    manager = FECGroupManager(123, loss_rate=0.2)
    payloads = [b"short", b"packet-77", b"longest-payload-in-group", b"zz"]
    packets = [make_data(Priority.R2_PROTECTED, i + 1, payload) for i, payload in enumerate(payloads)]

    for packet in packets:
        key = manager.add_packet(packet)

    assert key is not None
    repairs = manager.build_repair_packets(Priority.R2_PROTECTED, key.group_id)
    recovered = manager.try_recover_missing_packets(key, [packets[0], packets[3]], repairs)

    assert recovered == {
        1: payloads[1],
        2: payloads[2],
    }


def test_recovery_rejects_repair_payload_with_wrong_length_metadata_count():
    manager = FECGroupManager(123, loss_rate=0.05)
    payloads = [b"one", b"two", b"three", b"four"]
    packets = [make_data(Priority.R2_PROTECTED, i + 1, payload) for i, payload in enumerate(payloads)]

    for packet in packets:
        key = manager.add_packet(packet)

    assert key is not None
    bad_repair_payload = encode_repair_payload(packets[:3])

    assert manager.try_recover_missing(key, [packets[0], packets[1], packets[3]], bad_repair_payload) is None


def test_fec_payload_is_not_all_zero_for_irregular_payloads():
    manager = FECGroupManager(123, loss_rate=0.05)
    payloads = [b"net-test-ABC", b"packet-77", b"arqp-random-999", b"loss-check-ZZ"]

    for i, payload in enumerate(payloads):
        key = manager.add_packet(make_data(Priority.R2_PROTECTED, i + 1, payload))

    assert key is not None
    repair = manager.build_repair_packet(Priority.R2_PROTECTED, key.group_id)
    assert repair is not None
    assert repair.payload != b"\x00" * len(repair.payload)


def test_r2_seq_1_3_5_7_share_same_priority_fec_group():
    manager = FECGroupManager(123, loss_rate=0.05)
    seqs = [1, 3, 5, 7]

    keys = [
        manager.add_packet(make_data(Priority.R2_PROTECTED, seq, f"r2-{seq}".encode()))
        for seq in seqs
    ]

    assert keys == [FECGroupKey(Priority.R2_PROTECTED, 1)] * 4
    assert [packet.seq for packet in manager.groups[FECGroupKey(Priority.R2_PROTECTED, 1)]] == seqs


def test_r1_seq_2_4_6_do_not_mix_with_r2_group_when_enabled():
    manager = FECGroupManager(123, loss_rate=0.05)
    for seq in [1, 3, 5, 7]:
        manager.add_packet(make_data(Priority.R2_PROTECTED, seq, f"r2-{seq}".encode()))
    for seq in [2, 4, 6]:
        manager.add_packet(make_data(Priority.R1_FRESH, seq, f"r1-{seq}".encode()))

    r2_key = FECGroupKey(Priority.R2_PROTECTED, 1)
    r1_key = FECGroupKey(Priority.R1_FRESH, 1)
    assert [packet.seq for packet in manager.groups[r2_key]] == [1, 3, 5, 7]
    assert [packet.seq for packet in manager.groups[r1_key]] == [2, 4, 6]


def test_r1_loss_rate_zero_does_not_create_fec_group():
    manager = FECGroupManager(123, loss_rate=0.0)

    for seq in [2, 4, 6]:
        assert manager.add_packet(make_data(Priority.R1_FRESH, seq, f"r1-{seq}".encode())) is None

    assert FECGroupKey(Priority.R1_FRESH, 1) not in manager.groups


def test_fec_add_debug_log(capsys):
    manager = FECGroupManager(123, loss_rate=0.05, debug=True)

    manager.add_packet(make_data(Priority.R2_PROTECTED, 1, b"r2"))

    assert "fec-add priority=R2_PROTECTED group=1 count=1/4 seq=1" in capsys.readouterr().out


def test_adaptive_fec_uses_raw_loss_to_enable_r1_fec():
    manager = FECGroupManager(123, loss_rate=0.0)
    metrics = NetworkMetrics(loss_rate=0.01, raw_loss_rate=0.08)

    effective = manager.update_from_metrics(metrics)
    key = manager.add_packet(make_data(Priority.R1_FRESH, 1, b"r1"))

    assert effective == 0.08
    assert key == FECGroupKey(Priority.R1_FRESH, 1)


def test_priority_scoped_loss_estimate_does_not_enable_unseen_r1_fec():
    manager = FECGroupManager(123, loss_rate=0.0)
    metrics = NetworkMetrics(loss_rate=0.20, raw_loss_rate=0.20)

    effective = manager.update_from_metrics(metrics, Priority.R2_PROTECTED)
    r2_key = manager.add_packet(make_data(Priority.R2_PROTECTED, 1, b"r2"))
    r1_key = manager.add_packet(make_data(Priority.R1_FRESH, 2, b"r1"))

    assert effective == 0.20
    assert r2_key == FECGroupKey(Priority.R2_PROTECTED, 1)
    assert r1_key is None
    assert manager.effective_loss_rate(Priority.R1_FRESH) == 0.0


def test_adaptive_fec_uses_final_loss_to_raise_r2_repairs():
    manager = FECGroupManager(123, loss_rate=0.0)
    metrics = NetworkMetrics(loss_rate=0.01, raw_loss_rate=0.01, final_loss_rate=0.30)

    effective = manager.update_from_metrics(metrics)

    assert effective == 0.60
    assert manager.repair_count(Priority.R2_PROTECTED, effective) == 2


def test_adaptive_fec_loss_estimate_decays_when_loss_drops():
    manager = FECGroupManager(123, loss_rate=0.50)
    metrics = NetworkMetrics(loss_rate=0.0, raw_loss_rate=0.0, final_loss_rate=0.0)

    effective = manager.update_from_metrics(metrics)

    assert effective == 0.45


def test_strong_fec_profile_emits_three_r2_repairs_at_high_loss():
    manager = FECGroupManager(123, loss_rate=0.70, profile="strong")
    packets = [make_data(Priority.R2_PROTECTED, i + 1, f"r2-{i}".encode()) for i in range(4)]

    for packet in packets:
        key = manager.add_packet(packet)

    assert key is not None
    repairs = manager.build_repair_packets(Priority.R2_PROTECTED, key.group_id)
    assert len(repairs) == 3
    assert repairs[-1].fec_m == 3


def test_strong_fec_profile_recovers_three_missing_r2_packets():
    manager = FECGroupManager(123, loss_rate=0.70, profile="strong")
    payloads = [b"alpha", b"bravo", b"charlie", b"delta"]
    packets = [make_data(Priority.R2_PROTECTED, i + 1, payload) for i, payload in enumerate(payloads)]

    for packet in packets:
        key = manager.add_packet(packet)

    assert key is not None
    repairs = manager.build_repair_packets(Priority.R2_PROTECTED, key.group_id)
    recovered = manager.try_recover_missing_packets(key, [packets[0]], repairs)

    assert recovered == {
        1: payloads[1],
        2: payloads[2],
        3: payloads[3],
    }


def test_invalid_fec_profile_is_rejected():
    assert fec_profile_names() == ("balanced", "strong")
    with pytest.raises(ValueError, match="unknown FEC profile"):
        FECGroupManager(123, profile="unknown")
