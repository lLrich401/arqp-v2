from __future__ import annotations

import random
import socket
import struct
from collections import defaultdict
from dataclasses import dataclass
from typing import Callable

from cryptography.exceptions import InvalidTag

from .constants import DEFAULT_SECRET_KEY, MAX_PACKET_SIZE, PacketType, Priority, CongestionState
from .packet import Packet, encode_packet, decode_packet, now_ms_epoch
from .reliability import ReceiveWindow, default_policy
from .metrics import MetricsTracker
from .congestion import classify_congestion
from .fec import FECGroupKey, decode_repair_payload_metadata
from .fec_manager import FECGroupManager
from .security import CLIENT_TO_SERVER, SERVER_TO_CLIENT, SecurityMode, load_shared_key
from .transport.base import Address, Transport


FEC_GROUP_K = 4
CONTROL_SEQ_START = 0x80000000
ACK_PAYLOAD_FORMAT = "!I"
NACK_RANGE_FORMAT = "!II"


@dataclass(frozen=True, slots=True)
class NackRange:
    start: int
    end: int

    def __post_init__(self) -> None:
        if self.start > self.end:
            raise ValueError("nack range start must be <= end")

    def __str__(self) -> str:
        if self.start == self.end:
            return str(self.start)
        return f"{self.start}-{self.end}"


@dataclass(slots=True)
class PendingNack:
    seq: int
    priority: Priority
    addr: Address
    created_at_ms: int
    due_at_ms: int
    fec_key: FECGroupKey | None = None


class NackLimiter:
    def __init__(self, max_repeats_per_seq: int = 3) -> None:
        self.max_repeats_per_seq = max_repeats_per_seq
        self.last_sent_ms: dict[int, int] = {}
        self.sent_counts: dict[int, int] = {}

    def allow(self, seq: int, smoothed_rtt_ms: float) -> bool:
        now = now_ms_epoch()
        cooldown = self.cooldown_ms(smoothed_rtt_ms)
        last = self.last_sent_ms.get(seq, 0)
        if self.sent_counts.get(seq, 0) >= self.max_repeats_per_seq:
            return False
        if now - last >= cooldown:
            self.last_sent_ms[seq] = now
            self.sent_counts[seq] = self.sent_counts.get(seq, 0) + 1
            return True
        return False

    @staticmethod
    def cooldown_ms(smoothed_rtt_ms: float) -> int:
        return max(20, int(smoothed_rtt_ms * 0.5))

    def clear(self, seq: int) -> None:
        self.last_sent_ms.pop(seq, None)
        self.sent_counts.pop(seq, None)


class ARQPConnection:
    def __init__(
        self,
        transport: Transport,
        peer: Address | None = None,
        connection_id: int | None = None,
        secret_key: bytes = DEFAULT_SECRET_KEY,
        security_mode: SecurityMode | str = SecurityMode.HMAC,
        tx_direction_id: int = CLIENT_TO_SERVER,
        rx_direction_id: int = SERVER_TO_CLIENT,
        fec_debug_side: str | None = None,
    ) -> None:
        self.transport = transport
        self.peer = peer
        self.connection_id = connection_id if connection_id is not None else random.getrandbits(64)
        self.security_mode = SecurityMode.parse(security_mode)
        self.secret_key = load_shared_key() if self.security_mode == SecurityMode.AEAD and secret_key == DEFAULT_SECRET_KEY else secret_key
        self.tx_direction_id = tx_direction_id
        self.rx_direction_id = rx_direction_id
        self.fec_debug_side = fec_debug_side
        self.next_seq = 1
        self._next_control_seq = CONTROL_SEQ_START
        self.recv_window = ReceiveWindow()
        self.data_recv_window = self.recv_window
        self.control_received: set[int] = set()
        self.received_data_priorities: dict[int, Priority] = {}
        self.acked_data_seqs: set[int] = set()
        self.metrics = MetricsTracker()
        self.nack_limiter = NackLimiter()
        self.sent_cache: dict[int, Packet] = {}
        self.fec_manager = FECGroupManager(self.connection_id, debug=fec_debug_side is not None and fec_debug_side != "server")
        self.fec_groups = self.fec_manager.groups
        self.received_fec: dict[FECGroupKey, list[Packet]] = defaultdict(list)
        self.received_fec_data: dict[FECGroupKey, list[Packet]] = defaultdict(list)
        self.pending_fec_missing: dict[FECGroupKey, list[int]] = defaultdict(list)
        self.pending_nacks: dict[int, PendingNack] = {}
        self.nacked_data_seqs: set[int] = set()
        self.recovered_payloads: dict[int, bytes] = {}
        self.recovered_data_seqs: set[int] = set()
        self._app_queue: list[tuple[Packet, Address]] = []
        self._debug_queue: list[str] = []
        self._recv_handlers: dict[PacketType, Callable[[Packet, Address], None]] = {
            PacketType.DATA: self._handle_data,
            PacketType.ACK: self._handle_ack,
            PacketType.NACK: self._handle_nack,
            PacketType.FEC: self._handle_fec,
            PacketType.HELLO: self._handle_hello,
            PacketType.CLOSE: self._handle_close,
        }

    def send_data(self, payload: bytes, priority: Priority = Priority.R1_FRESH, tick: int = 0) -> int:
        if self.peer is None:
            raise RuntimeError("peer address is not set")

        policy = default_policy(priority)
        packet = Packet(
            packet_type=PacketType.DATA,
            priority=priority,
            connection_id=self.connection_id,
            seq=self.next_seq,
            payload=payload,
            tick=tick,
            deadline_ms=policy.deadline_ms,
            sent_at_ms=now_ms_epoch(),
        )
        self.fec_manager.loss_rate = self.metrics.metrics.loss_rate
        fec_key = self.fec_manager.add_packet(packet)

        self.next_seq += 1
        self._send_packet(packet, self.peer)
        if fec_key is not None and self.fec_manager.should_emit_repair(priority, fec_key.group_id, self.metrics.metrics):
            self._emit_fec_repair(fec_key, self.peer)
        if policy.require_ack or policy.allow_nack_repair:
            self.sent_cache[packet.seq] = packet
        return packet.seq

    def _send_packet(self, packet: Packet, addr: Address) -> None:
        raw = encode_packet(packet, self.secret_key, self.security_mode, self.tx_direction_id)
        self.transport.send(raw, addr)
        header_overhead = len(raw) - len(packet.payload)
        self.metrics.on_sent(len(packet.payload), header_overhead, packet.packet_type)

    def recv_once(self) -> tuple[Packet, Address] | None:
        if self._app_queue:
            return self._app_queue.pop(0)

        try:
            raw, addr = self.transport.recv(MAX_PACKET_SIZE)
        except socket.timeout:
            self._flush_pending_nacks()
            if self._app_queue:
                return self._app_queue.pop(0)
            return None

        try:
            packet = self.decode_incoming_packet(raw)
        except (InvalidTag, ValueError):
            self.metrics.on_auth_failed()
            self._debug_loss("auth-fail action=drop")
            self._flush_pending_nacks()
            return None
        self.metrics.on_received(packet.packet_type)
        if self.peer is None:
            self.peer = addr

        handler = self._recv_handlers.get(packet.packet_type)
        if handler is not None:
            handler(packet, addr)

        self._flush_pending_nacks()
        if self._app_queue:
            return self._app_queue.pop(0)
        return packet, addr

    def decode_incoming_packet(self, raw: bytes, sender_direction_id: int | None = None) -> Packet:
        direction_id = self.rx_direction_id if sender_direction_id is None else sender_direction_id
        return decode_packet(raw, self.secret_key, self.security_mode, direction_id)

    def _handle_data(self, packet: Packet, addr: Address) -> None:
        self.received_data_priorities[packet.seq] = packet.priority
        fec_add_count = self._record_received_fec_data(packet, emit_debug=False)
        now = now_ms_epoch()
        if packet.is_expired(now):
            return

        self.nack_limiter.clear(packet.seq)
        if packet.seq in self.nacked_data_seqs:
            self.nacked_data_seqs.remove(packet.seq)
            self.metrics.on_retransmission_recovered()
            self._debug_loss(f"nack-recover missing_seq={packet.seq} reason=retransmit")
        if self._should_ack_data(packet):
            self._send_data_ack(packet.seq, addr)

        if not self._is_nack_recovery_target(packet.priority):
            return

        missing = self.data_recv_window.mark_received(packet.seq)
        missing = self._filter_nackable_missing(missing, packet)
        if missing:
            key = self.fec_group_key(packet) if packet.fec_group_id > 0 else None
            if packet.fec_group_id > 0:
                missing = self._infer_fec_missing_seqs(key, missing)
                self.pending_fec_missing[key].extend(seq for seq in missing if seq not in self.pending_fec_missing[key])
                missing = self.pending_fec_missing[key]
            new_missing = [
                seq
                for seq in missing
                if seq not in self.pending_nacks and seq not in self.recovered_payloads
            ]
            if new_missing:
                self.metrics.on_raw_loss_detected(len(new_missing))
            self._debug_loss(f"loss-detect type=DATA missing={missing}")
            for seq in missing:
                self._queue_pending_nack(seq, packet.priority, addr, key)
        if fec_add_count is not None:
            self._debug_received_fec_add(packet, fec_add_count)
        self._try_fec_recovery(self.fec_group_key(packet))

    def _handle_ack(self, packet: Packet, addr: Address | None = None) -> None:
        self._record_control_packet(packet)
        ack_seq = self._decode_ack_payload(packet.payload)
        if ack_seq is None:
            return
        old = self.sent_cache.pop(ack_seq, None)
        if old:
            self.metrics.on_rtt_sample(now_ms_epoch() - old.sent_at_ms)

    def _handle_nack(self, packet: Packet, addr: Address) -> None:
        self._record_control_packet(packet)
        ranges = self._decode_nack_ranges(packet.payload)
        if ranges is None:
            return
        for seq in self._iter_nack_ranges(ranges):
            old = self.sent_cache.get(seq)
            if old and not old.is_expired():
                self.metrics.metrics.retransmitted_packets += 1
                old.sent_at_ms = now_ms_epoch()
                self._send_packet(old, addr)

    def _handle_fec(self, packet: Packet, addr: Address) -> None:
        self._record_control_packet(packet)
        if packet.fec_group_id <= 0:
            return
        key = self.fec_group_key(packet)
        self.received_fec[key].append(packet)
        self._queue_missing_from_fec_metadata(key, packet, addr)
        self._try_fec_recovery(key)

    def _handle_hello(self, packet: Packet, addr: Address) -> None:
        self._record_control_packet(packet)
        return

    def _handle_close(self, packet: Packet, addr: Address) -> None:
        self._record_control_packet(packet)
        return

    def _send_ack(self, seq: int, addr: Address) -> None:
        payload = self._encode_ack_payload(seq)
        packet = Packet(PacketType.ACK, Priority.R3_CRITICAL, self.connection_id, self._allocate_control_seq(), payload)
        self._send_packet(packet, addr)

    def _send_data_ack(self, seq: int, addr: Address) -> None:
        if seq in self.acked_data_seqs:
            return
        self.acked_data_seqs.add(seq)
        self._send_ack(seq, addr)

    def _send_nack_range(self, missing: list[int], addr: Address) -> None:
        ranges = self._build_nack_ranges(missing)
        payload = self._encode_nack_ranges(ranges)
        packet = Packet(PacketType.NACK, Priority.R3_CRITICAL, self.connection_id, self._allocate_control_seq(), payload)
        self._send_packet(packet, addr)

    def _should_apply_fec(self, priority: Priority) -> bool:
        return self.fec_manager.repair_count(priority, self.metrics.metrics.loss_rate) > 0

    def _should_ack_data(self, packet: Packet) -> bool:
        if packet.seq in self.recovered_data_seqs:
            return True
        return packet.priority == Priority.R3_CRITICAL

    def _is_nack_recovery_target(self, priority: Priority) -> bool:
        return priority in {Priority.R2_PROTECTED, Priority.R3_CRITICAL}

    def _filter_nackable_missing(self, missing: list[int], current_packet: Packet) -> list[int]:
        filtered: list[int] = []
        for seq in missing:
            priority = self.received_data_priorities.get(seq)
            if priority is not None:
                continue
            if current_packet.priority == Priority.R2_PROTECTED and not self._fec_group_has_index_gap(current_packet):
                continue
            filtered.append(seq)
        return filtered

    def _record_received_fec_data(self, packet: Packet, emit_debug: bool = True) -> int | None:
        if packet.packet_type != PacketType.DATA or packet.fec_group_id <= 0 or packet.fec_k <= 0:
            return None
        key = self.fec_group_key(packet)
        group = self.received_fec_data[key]
        if all(item.fec_index != packet.fec_index for item in group):
            group.append(packet)
            count = len(group)
            if emit_debug:
                self._debug_received_fec_add(packet, count)
            return count
        return None

    def _debug_received_fec_add(self, packet: Packet, count: int) -> None:
        if self.fec_debug_side != "server":
            return
        self._emit_debug(
            "fec-add "
            f"priority={packet.priority.name} "
            f"group={packet.fec_group_id} "
            f"count={count}/{packet.fec_k} "
            f"seq={packet.seq}"
        )

    def _fec_group_has_index_gap(self, packet: Packet) -> bool:
        if packet.fec_group_id <= 0 or packet.fec_k <= 0:
            return False
        key = self.fec_group_key(packet)
        indexes = {item.fec_index for item in self.received_fec_data.get(key, [])}
        expected = set(range(max(indexes) + 1)) if indexes else set()
        return bool(expected - indexes)

    def _infer_fec_missing_seqs(self, key: FECGroupKey, missing: list[int]) -> list[int]:
        group = self.received_fec_data.get(key, [])
        if not group:
            return missing
        indexes = {packet.fec_index for packet in group}
        missing_indexes = sorted(set(range(max(indexes) + 1)) - indexes)
        if len(missing_indexes) >= len(missing):
            return list(missing)
        return list(missing[: len(missing_indexes)])

    def _try_fec_recovery(self, key: FECGroupKey) -> None:
        repairs = self.received_fec.get(key, [])
        if not repairs:
            return
        known = self.received_fec_data.get(key, [])
        missing_seqs = self.pending_fec_missing.get(key, [])
        if not missing_seqs:
            return

        recovered_by_index = self.fec_manager.try_recover_missing_packets(key, known, repairs)
        if not recovered_by_index:
            for missing_seq in missing_seqs:
                self._debug_loss(
                    f"recover-fail priority={key.priority.name} group={key.group_id} missing_seq={missing_seq}"
                )
            return

        seqs = self._fec_repair_seqs(key)
        fallback_seqs = iter(missing_seqs)
        for missing_index in sorted(recovered_by_index):
            recovered = recovered_by_index[missing_index]
            missing_seq = seqs[missing_index] if seqs is not None and missing_index < len(seqs) else next(fallback_seqs)
            self.recovered_payloads[missing_seq] = recovered
            self._enqueue_recovered_data(key, missing_seq, recovered, repairs[0], missing_index)
            self.metrics.on_loss_recovered()
            self._debug_loss(
                f"recover-success priority={key.priority.name} group={key.group_id} "
                f"missing_seq={missing_seq} payload={recovered!r}"
            )
            self._cancel_pending_nack(missing_seq, "fec_recovered")
            self.nacked_data_seqs.discard(missing_seq)
            for seq in list(self.nack_limiter.last_sent_ms):
                if seq == missing_seq:
                    self.nack_limiter.clear(seq)
        self.pending_fec_missing.pop(key, None)

    def _fec_repair_seqs(self, key: FECGroupKey) -> list[int] | None:
        for repair in self.received_fec.get(key, []):
            _lengths, seqs, _repair = decode_repair_payload_metadata(repair.payload)
            if seqs is not None:
                return seqs
        return None

    def _queue_missing_from_fec_metadata(self, key: FECGroupKey, repair_packet: Packet, addr: Address) -> None:
        lengths, seqs, _repair = decode_repair_payload_metadata(repair_packet.payload)
        if lengths is None or seqs is None:
            return
        policy = self.fec_manager.policy(key.priority)
        if len(lengths) != policy.group_size or len(seqs) != policy.group_size:
            return

        known_indexes = {packet.fec_index for packet in self.received_fec_data.get(key, [])}
        missing_indexes = sorted(set(range(policy.group_size)) - known_indexes)
        if not missing_indexes:
            return

        metadata_missing = [
            seqs[missing_index]
            for missing_index in missing_indexes
            if seqs[missing_index] not in self.received_data_priorities
            and seqs[missing_index] not in self.recovered_payloads
        ]
        metadata_missing_set = set(metadata_missing)
        for seq in list(self.pending_fec_missing.get(key, [])):
            if seq in metadata_missing_set:
                continue
            self.pending_fec_missing[key].remove(seq)
            pending = self.pending_nacks.get(seq)
            if pending is not None and pending.fec_key == key:
                self._cancel_pending_nack(seq, "fec_metadata_refined")

        new_missing: list[int] = []
        for missing_seq in metadata_missing:
            if missing_seq not in self.pending_fec_missing[key]:
                self.pending_fec_missing[key].append(missing_seq)
            if missing_seq not in self.pending_nacks:
                new_missing.append(missing_seq)

        if new_missing:
            self.metrics.on_raw_loss_detected(len(new_missing))
            self._debug_loss(f"loss-detect type=FEC missing={new_missing}")
            for seq in new_missing:
                self._queue_pending_nack(seq, key.priority, addr, key)

    def _enqueue_recovered_data(
        self,
        key: FECGroupKey,
        seq: int,
        payload: bytes,
        repair_packet: Packet,
        fec_index: int | None = None,
    ) -> None:
        if seq in self.recovered_data_seqs:
            return
        missing_index = self._missing_fec_index(key) if fec_index is None else fec_index
        packet = Packet(
            PacketType.DATA,
            key.priority,
            self.connection_id,
            seq,
            payload,
            fec_group_id=key.group_id,
            fec_index=missing_index,
            fec_k=repair_packet.fec_k,
            fec_m=repair_packet.fec_m,
            sent_at_ms=now_ms_epoch(),
        )
        self.recovered_data_seqs.add(seq)
        self.received_data_priorities[seq] = key.priority
        self.data_recv_window.received.add(seq)
        self._record_received_fec_data(packet)
        self._send_data_ack(seq, self.peer if self.peer is not None else ("0.0.0.0", 0))
        if self.peer is not None:
            self._app_queue.append((packet, self.peer))

    def _missing_fec_index(self, key: FECGroupKey) -> int:
        policy = self.fec_manager.policy(key.priority)
        indexes = {packet.fec_index for packet in self.received_fec_data.get(key, [])}
        missing_indexes = sorted(set(range(policy.group_size)) - indexes)
        return missing_indexes[0] if missing_indexes else policy.group_size

    def _queue_pending_nack(
        self,
        seq: int,
        priority: Priority,
        addr: Address,
        fec_key: FECGroupKey | None,
    ) -> None:
        if seq in self.recovered_payloads:
            return
        if seq in self.pending_nacks:
            return
        now = now_ms_epoch()
        wait_ms = self._fec_wait_ms()
        self.pending_nacks[seq] = PendingNack(
            seq=seq,
            priority=priority,
            addr=addr,
            created_at_ms=now,
            due_at_ms=now + wait_ms,
            fec_key=fec_key,
        )
        self._debug_loss(f"pending-nack priority={priority.name} missing_seq={seq} wait_ms={wait_ms}")

    def _flush_pending_nacks(self) -> None:
        if not self.pending_nacks:
            return
        now = now_ms_epoch()
        due = [pending for pending in self.pending_nacks.values() if pending.due_at_ms <= now]
        for pending in sorted(due, key=lambda item: item.seq):
            if pending.seq in self.recovered_payloads:
                self._cancel_pending_nack(pending.seq, "fec_recovered")
                continue
            if self.nack_limiter.allow(pending.seq, self.metrics.metrics.smoothed_rtt_ms):
                self.metrics.on_final_loss()
                self.nacked_data_seqs.add(pending.seq)
                self._debug_loss(f"nack-send missing_seq={pending.seq} reason=fec_timeout")
                self._send_nack_range([pending.seq], pending.addr)
            self.pending_nacks.pop(pending.seq, None)

    def _cancel_pending_nack(self, seq: int, reason: str) -> None:
        if self.pending_nacks.pop(seq, None) is not None:
            self._debug_loss(f"nack-cancel missing_seq={seq} reason={reason}")

    def _fec_wait_ms(self) -> int:
        return max(20, int(self.metrics.metrics.smoothed_rtt_ms * 0.5))

    def _record_control_packet(self, packet: Packet) -> None:
        self.control_received.add(packet.seq)
        self._debug_loss(f"loss-skip-control type={packet.packet_type.name} seq={packet.seq}")

    def _debug_loss(self, message: str) -> None:
        if self.fec_debug_side is not None:
            self._emit_debug(message)

    def _emit_debug(self, message: str) -> None:
        if self.fec_debug_side == "server":
            self._debug_queue.append(message)
            return
        print(message)

    def pop_debug_logs(self) -> list[str]:
        logs = list(self._debug_queue)
        self._debug_queue.clear()
        return logs

    def flush_debug_logs(self) -> None:
        for message in self.pop_debug_logs():
            print(message)

    def _select_fec_group(self, priority: Priority) -> FECGroupKey:
        group_id = self.fec_manager._next_group_id[priority]
        return FECGroupKey(priority, group_id)

    def _emit_fec_repair(self, key: FECGroupKey, addr: Address) -> None:
        group = list(self.fec_groups.get(key, []))
        fec_packets = self.fec_manager.build_repair_packets(key.priority, key.group_id)
        if not fec_packets:
            return
        for fec_packet in fec_packets:
            fec_packet.seq = self._allocate_control_seq()
            self._debug_fec_packet(fec_packet, group)
            self.metrics.metrics.fec_packets += 1
            self._send_packet(fec_packet, addr)
        self.fec_manager.finish_group(key.priority, key.group_id)

    def _allocate_control_seq(self) -> int:
        if self._next_control_seq > 0xFFFFFFFF:
            raise RuntimeError("control sequence space exhausted")
        seq = self._next_control_seq
        self._next_control_seq += 1
        return seq

    def _debug_fec_packet(self, packet: Packet, group: list[Packet]) -> None:
        if self.fec_debug_side is None:
            return
        repair_index = max(0, packet.fec_index - packet.fec_k)
        expected_packets = self.fec_manager.build_repair_packets(packet.priority, packet.fec_group_id)
        expected = expected_packets[repair_index].payload if repair_index < len(expected_packets) else packet.payload
        data_payloads = [
            {"priority": item.priority.name, "hex": item.payload.hex()}
            for item in group
        ]
        self._emit_debug(
            "fec-debug "
            f"side={self.fec_debug_side} "
            f"priority={packet.priority.name} "
            f"group={packet.fec_group_id} "
            f"k={packet.fec_k} "
            f"m={packet.fec_m} "
            f"payload_hex={packet.payload.hex()} "
            f"expected_hex={expected.hex()} "
            f"match={packet.payload == expected} "
            f"data_payloads={data_payloads} "
            f"data_count={len(group)}"
        )

    @staticmethod
    def fec_group_key(packet: Packet) -> FECGroupKey:
        return FECGroupKey(packet.priority, packet.fec_group_id)

    @staticmethod
    def _build_nack_ranges(seqs: list[int]) -> list[NackRange]:
        if not seqs:
            return []
        sorted_seqs = sorted(set(seqs))
        ranges: list[NackRange] = []
        start = prev = sorted_seqs[0]
        for seq in sorted_seqs[1:]:
            if seq == prev + 1:
                prev = seq
                continue
            ranges.append(NackRange(start, prev))
            start = prev = seq
        ranges.append(NackRange(start, prev))
        return ranges

    @staticmethod
    def _encode_nack_ranges(ranges: list[NackRange]) -> bytes:
        return b"".join(struct.pack(NACK_RANGE_FORMAT, item.start, item.end) for item in ranges)

    @staticmethod
    def _decode_nack_ranges(payload: bytes) -> list[NackRange] | None:
        if len(payload) % struct.calcsize(NACK_RANGE_FORMAT) != 0:
            return None
        ranges: list[NackRange] = []
        try:
            for offset in range(0, len(payload), struct.calcsize(NACK_RANGE_FORMAT)):
                start, end = struct.unpack(NACK_RANGE_FORMAT, payload[offset:offset + struct.calcsize(NACK_RANGE_FORMAT)])
                ranges.append(NackRange(start, end))
        except (ValueError, struct.error):
            return None
        return ranges

    @staticmethod
    def _encode_ack_payload(seq: int) -> bytes:
        return struct.pack(ACK_PAYLOAD_FORMAT, seq)

    @staticmethod
    def _decode_ack_payload(payload: bytes) -> int | None:
        if len(payload) != struct.calcsize(ACK_PAYLOAD_FORMAT):
            return None
        return struct.unpack(ACK_PAYLOAD_FORMAT, payload)[0]

    @staticmethod
    def _iter_nack_ranges(ranges: list[NackRange]) -> list[int]:
        seqs: list[int] = []
        for nack_range in ranges:
            seqs.extend(range(nack_range.start, nack_range.end + 1))
        return seqs

    def congestion_state(self) -> CongestionState:
        return classify_congestion(self.metrics.metrics)
