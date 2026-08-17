from __future__ import annotations

import secrets
import struct
import warnings
from collections import defaultdict, deque
from collections.abc import Callable
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag

from .congestion import CongestionDecision, StableCongestionController, classify_congestion
from .constants import DEFAULT_SECRET_KEY, MAX_PACKET_SIZE, VERSION, CongestionState, PacketType, Priority
from .fec import FECGroupKey, RepairShardMeta, decode_repair_payload_metadata, decode_repair_payload_shards
from .fec_manager import FECGroupManager
from .loss_estimator import LOSS_ESTIMATOR_ONLINE, LossEstimator
from .metrics import MetricsTracker
from .packet import Packet, decode_packet, encode_packet, now_ms_epoch
from .reliability import ReceiveWindow, default_policy
from .security import CLIENT_TO_SERVER, SERVER_TO_CLIENT, SecurityMode, is_loopback_host, load_shared_key
from .transport.base import Address, Transport

FEC_GROUP_K = 4
CONTROL_SEQ_START = 0x80000000
MAX_DATA_SEQ = CONTROL_SEQ_START - 1
ACK_PAYLOAD_FORMAT = "!I"
NACK_RANGE_FORMAT = "!II"
ACK_PAYLOAD_STRUCT = struct.Struct(ACK_PAYLOAD_FORMAT)
NACK_RANGE_STRUCT = struct.Struct(NACK_RANGE_FORMAT)
MAX_NACK_EXPANDED_SEQS = 1024
REPLAY_WINDOW_SIZE = 4096
STATE_TTL_MS = 30_000
MAX_SENT_CACHE_SIZE = 4096
HELLO_MAGIC = b"H1"
HELLO_PAYLOAD_FORMAT = "!2sBBI"
HELLO_PAYLOAD_STRUCT = struct.Struct(HELLO_PAYLOAD_FORMAT)
SECURITY_MODE_IDS = {
    SecurityMode.NONE: 0,
    SecurityMode.HMAC: 1,
    SecurityMode.AEAD: 2,
}
SECURITY_MODES_BY_ID = {value: key for key, value in SECURITY_MODE_IDS.items()}
_WARNED_NONE_MODE = False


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

    def allow(self, seq: int, smoothed_rtt_ms: float, jitter_ms: float = 0.0) -> bool:
        now = now_ms_epoch()
        sent_count = self.sent_counts.get(seq, 0)
        cooldown = self.cooldown_ms(smoothed_rtt_ms, jitter_ms) * (2 ** sent_count)
        last = self.last_sent_ms.get(seq, 0)
        if sent_count >= self.max_repeats_per_seq:
            return False
        if now - last >= cooldown:
            self.last_sent_ms[seq] = now
            self.sent_counts[seq] = sent_count + 1
            return True
        return False

    @staticmethod
    def cooldown_ms(smoothed_rtt_ms: float, jitter_ms: float = 0.0) -> int:
        return max(20, int(smoothed_rtt_ms * 0.5 + jitter_ms * 0.25))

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
        allow_insecure_remote: bool = False,
        require_handshake: bool = False,
        state_ttl_ms: int = STATE_TTL_MS,
        fec_profile: str = "balanced",
        congestion_control: bool = False,
        congestion_controller: StableCongestionController | None = None,
        loss_estimator: LossEstimator | None = None,
        loss_estimator_mode: str = LOSS_ESTIMATOR_ONLINE,
        oracle_loss_rate: float = 0.0,
    ) -> None:
        self.transport = transport
        self.peer = peer
        self.connection_id = connection_id if connection_id is not None else secrets.randbits(64)
        self._peer_addr_bound = False
        self.peer_connection_id: int | None = None
        self.security_mode = SecurityMode.parse(security_mode)
        self.allow_insecure_remote = allow_insecure_remote
        self.require_handshake = require_handshake
        self.state_ttl_ms = state_ttl_ms
        self.secret_key = load_shared_key() if self.security_mode == SecurityMode.AEAD and secret_key == DEFAULT_SECRET_KEY else secret_key
        self.tx_direction_id = tx_direction_id
        self.rx_direction_id = rx_direction_id
        self.fec_debug_side = fec_debug_side
        self.hello_sent = False
        self.handshake_complete = False
        self.peer_hello: dict[str, int | SecurityMode] | None = None
        self.next_seq = 1
        self._next_control_seq = CONTROL_SEQ_START
        self.recv_window = ReceiveWindow()
        self.data_recv_window = self.recv_window
        self.control_received: set[int] = set()
        self._control_seq_order: deque[int] = deque()
        self.seen_data_seqs: set[int] = set()
        self._seen_data_seq_order: deque[int] = deque()
        self.highest_data_seq = 0
        self.received_data_priorities: dict[int, Priority] = {}
        self.acked_data_seqs: set[int] = set()
        self.metrics = MetricsTracker()
        self.loss_estimator = (
            loss_estimator
            if loss_estimator is not None
            else LossEstimator(mode=loss_estimator_mode, oracle_loss_rate=oracle_loss_rate)
        )
        self.nack_limiter = NackLimiter()
        self.sent_cache: dict[int, Packet] = {}
        self._sent_cache_order: deque[int] = deque()
        self.fec_manager = FECGroupManager(
            self.connection_id,
            debug=fec_debug_side is not None and fec_debug_side != "server",
            profile=fec_profile,
        )
        self.congestion_controller: StableCongestionController | None
        if congestion_controller is not None:
            self.congestion_controller = congestion_controller
        elif congestion_control:
            self.congestion_controller = StableCongestionController()
        else:
            self.congestion_controller = None
        self.fec_groups = self.fec_manager.groups
        self.received_fec: dict[FECGroupKey, list[Packet]] = defaultdict(list)
        self.received_fec_data: dict[FECGroupKey, list[Packet]] = defaultdict(list)
        self.pending_fec_missing: dict[FECGroupKey, list[int]] = defaultdict(list)
        self.pending_nacks: dict[int, PendingNack] = {}
        self.nacked_data_seqs: set[int] = set()
        self.recovered_payloads: dict[int, bytes] = {}
        self.recovered_data_seqs: set[int] = set()
        self.recovered_packets_by_seq: dict[int, Packet] = {}
        self.late_recovered_data_seqs: set[int] = set()
        self._app_queue: deque[tuple[Packet, Address]] = deque()
        self._debug_queue: list[str] = []
        self._recv_handlers: dict[PacketType, Callable[[Packet, Address], bool]] = {
            PacketType.DATA: self._handle_data,
            PacketType.ACK: self._handle_ack,
            PacketType.NACK: self._handle_nack,
            PacketType.FEC: self._handle_fec,
            PacketType.HELLO: self._handle_hello,
            PacketType.CLOSE: self._handle_close,
        }
        self._warn_if_none_security()

    def send_data(self, payload: bytes, priority: Priority = Priority.R1_FRESH, tick: int = 0) -> int:
        if self.peer is None:
            raise RuntimeError("peer address is not set")
        self._require_allowed_none_peer(self.peer)
        if self.require_handshake and not self.handshake_complete:
            raise RuntimeError("HELLO handshake is not complete")
        if self.next_seq > MAX_DATA_SEQ:
            raise RuntimeError("data sequence space exhausted")
        self._cleanup_state()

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
        self.metrics.metrics.estimated_loss_rate = self.loss_estimator.estimate
        self.fec_manager.update_from_metrics(self.metrics.metrics, priority)
        fec_key = self.fec_manager.add_packet(packet)
        self.next_seq += 1
        self._send_packet(packet, self.peer)
        if fec_key is not None and self.fec_manager.should_emit_repair(priority, fec_key.group_id, self.metrics.metrics):
            self._emit_fec_repair(fec_key, self.peer)
        if policy.require_ack or policy.allow_nack_repair:
            self._cache_sent_packet(packet)
        self._cleanup_state()
        return packet.seq

    def send_hello(self, addr: Address | None = None) -> int:
        target = addr if addr is not None else self.peer
        if target is None:
            raise RuntimeError("peer address is not set")
        self._require_allowed_none_peer(target)
        packet = Packet(
            PacketType.HELLO,
            Priority.R3_CRITICAL,
            self.connection_id,
            self._allocate_control_seq(),
            self._encode_hello_payload(),
            sent_at_ms=now_ms_epoch(),
        )
        self._send_packet(packet, target)
        self.hello_sent = True
        return packet.seq

    def _send_packet(self, packet: Packet, addr: Address) -> None:
        if packet.sent_at_ms <= 0:
            packet.sent_at_ms = now_ms_epoch()
        raw = encode_packet(packet, self.secret_key, self.security_mode, self.tx_direction_id)
        self.transport.send(raw, addr)
        header_overhead = len(raw) - len(packet.payload)
        self.metrics.on_sent(len(packet.payload), header_overhead, packet.packet_type)

    def recv_once(self) -> tuple[Packet, Address] | None:
        items = self.recv_many(1)
        return items[0] if items else None

    def recv_many(self, max_packets: int = 64) -> list[tuple[Packet, Address]]:
        if max_packets <= 0:
            return []
        delivered: list[tuple[Packet, Address]] = []
        self._drain_app_queue(delivered, max_packets)
        if len(delivered) >= max_packets:
            return delivered

        processed_wire_packets = 0
        while len(delivered) < max_packets and processed_wire_packets < max_packets:
            try:
                raw, addr = self.transport.recv(MAX_PACKET_SIZE)
            except TimeoutError:
                break

            processed_wire_packets += 1
            item = self._process_incoming_raw(raw, addr)
            self._drain_app_queue(delivered, max_packets)
            if item is None:
                continue
            if len(delivered) < max_packets:
                delivered.append(item)
            else:
                self._app_queue.append(item)

        self._flush_pending_nacks()
        self._cleanup_state()
        return delivered

    def _drain_app_queue(self, delivered: list[tuple[Packet, Address]], max_packets: int) -> None:
        while self._app_queue and len(delivered) < max_packets:
            delivered.append(self._app_queue.popleft())

    def _process_incoming_raw(self, raw: bytes, addr: Address) -> tuple[Packet, Address] | None:
        try:
            packet = self.decode_incoming_packet(raw)
        except (InvalidTag, ValueError):
            self.metrics.on_wire_received()
            self.metrics.on_auth_failed()
            self.metrics.on_dropped()
            self._debug_loss("auth-fail action=drop")
            return None

        self.metrics.on_wire_received(packet.packet_type)
        if not self._accept_incoming_packet(packet, addr):
            self.metrics.on_dropped(packet.packet_type)
            return None

        deliver_packet = True
        handler = self._recv_handlers.get(packet.packet_type)
        if handler is not None:
            deliver_packet = handler(packet, addr)

        if deliver_packet:
            self.metrics.on_received(packet.packet_type)
            return packet, addr
        self.metrics.on_dropped(packet.packet_type)
        return None

    def decode_incoming_packet(self, raw: bytes, sender_direction_id: int | None = None) -> Packet:
        direction_id = self.rx_direction_id if sender_direction_id is None else sender_direction_id
        return decode_packet(raw, self.secret_key, self.security_mode, direction_id)

    def _encode_hello_payload(self) -> bytes:
        return HELLO_PAYLOAD_STRUCT.pack(
            HELLO_MAGIC,
            VERSION,
            SECURITY_MODE_IDS[self.security_mode],
            self.tx_direction_id,
        )

    def _decode_hello_payload(self, payload: bytes) -> tuple[int, SecurityMode, int] | None:
        if len(payload) != HELLO_PAYLOAD_STRUCT.size:
            return None
        try:
            magic, version, mode_id, direction_id = HELLO_PAYLOAD_STRUCT.unpack(payload)
        except struct.error:
            return None
        if magic != HELLO_MAGIC:
            return None
        mode = SECURITY_MODES_BY_ID.get(mode_id)
        if mode is None:
            return None
        return version, mode, direction_id

    def _warn_if_none_security(self) -> None:
        if self.security_mode != SecurityMode.NONE:
            return
        global _WARNED_NONE_MODE
        if _WARNED_NONE_MODE:
            return
        warnings.warn(
            "SecurityMode.NONE disables authentication and encryption; use only on loopback or in controlled tests",
            RuntimeWarning,
            stacklevel=3,
        )
        _WARNED_NONE_MODE = True

    def _require_allowed_none_peer(self, addr: Address) -> None:
        if not self._is_allowed_none_peer(addr):
            raise RuntimeError("SecurityMode.NONE is restricted to loopback unless allow_insecure_remote=True")

    def _is_allowed_none_peer(self, addr: Address) -> bool:
        if self.security_mode != SecurityMode.NONE or self.allow_insecure_remote:
            return True
        host, _port = addr
        return is_loopback_host(host)

    def _accept_incoming_packet(self, packet: Packet, addr: Address) -> bool:
        if not self._is_allowed_none_peer(addr):
            self._debug_loss(f"insecure-peer-blocked addr={addr} action=drop")
            return False
        if not self._peer_addr_bound:
            self.peer = addr
            self._peer_addr_bound = True
        elif addr != self.peer:
            self._debug_loss(f"peer-mismatch expected={self.peer} got={addr} action=drop")
            return False

        if self.peer_connection_id is None:
            self.peer_connection_id = packet.connection_id
            return True

        if packet.connection_id != self.peer_connection_id:
            self._debug_loss(
                "connection-id-mismatch "
                f"expected={self.peer_connection_id} "
                f"got={packet.connection_id} "
                "action=drop"
            )
            return False
        return True

    def _handle_data(self, packet: Packet, addr: Address) -> bool:
        if not self._accept_data_sequence(packet, addr):
            return False

        self.received_data_priorities[packet.seq] = packet.priority
        fec_add_count = self._record_received_fec_data(packet, emit_debug=False)
        now = now_ms_epoch()
        if packet.is_expired(now):
            self._debug_loss(f"expired-data seq={packet.seq} action=drop")
            self.metrics.on_delivery_outcome(on_time=False)
            return False

        self.metrics.on_delivery_outcome(on_time=True)
        self.loss_estimator.observe_delivered()
        self.nack_limiter.clear(packet.seq)
        if packet.seq in self.nacked_data_seqs:
            self.nacked_data_seqs.remove(packet.seq)
            self.metrics.on_retransmission_recovered()
            self._debug_loss(f"nack-recover missing_seq={packet.seq} reason=retransmit")
        if self._should_ack_data(packet):
            self._send_data_ack(packet.seq, addr)

        if not self._is_gap_detection_target(packet.priority):
            return True

        missing = self.data_recv_window.mark_received(packet.seq)
        missing = self._filter_nackable_missing(missing, packet)
        if packet.fec_group_id > 0 and self._is_nack_recovery_target(packet.priority):
            missing = self._merge_ungrouped_pending_nacks(missing, packet)
        if missing:
            key: FECGroupKey | None = None
            if packet.fec_group_id > 0:
                fec_key = self.fec_group_key(packet)
                missing = self._infer_fec_missing_seqs(fec_key, missing)
                self.pending_fec_missing[fec_key].extend(
                    seq for seq in missing if seq not in self.pending_fec_missing[fec_key]
                )
                missing = self.pending_fec_missing[fec_key]
                key = fec_key
            new_missing = [
                seq
                for seq in missing
                if seq not in self.pending_nacks and seq not in self.recovered_payloads
            ]
            if new_missing:
                self.metrics.on_raw_loss_detected(len(new_missing))
                self.loss_estimator.observe_sequence_gap(len(new_missing))
            self._debug_loss(f"loss-detect type=DATA missing={missing}")
            for seq in missing:
                self._queue_pending_nack(seq, packet.priority, addr, key)
        if fec_add_count is not None:
            self._debug_received_fec_add(packet, fec_add_count)
        self._try_fec_recovery(self.fec_group_key(packet))
        return True

    def _accept_data_sequence(self, packet: Packet, addr: Address) -> bool:
        if packet.seq in self.seen_data_seqs or packet.seq in self.recovered_data_seqs:
            self._debug_loss(f"duplicate-data seq={packet.seq} action=drop")
            if packet.priority == Priority.R3_CRITICAL or packet.seq in self.recovered_data_seqs:
                self._send_data_ack(packet.seq, addr, force=True)
            return False
        if self.highest_data_seq > REPLAY_WINDOW_SIZE and packet.seq <= self.highest_data_seq - REPLAY_WINDOW_SIZE:
            self._debug_loss(
                f"replay-stale type=DATA seq={packet.seq} highest={self.highest_data_seq} action=drop"
            )
            return False
        self._remember_data_seq(packet.seq)
        if packet.seq > self.highest_data_seq:
            self.highest_data_seq = packet.seq
        return True

    def _remember_data_seq(self, seq: int) -> None:
        self.seen_data_seqs.add(seq)
        self._seen_data_seq_order.append(seq)
        while len(self._seen_data_seq_order) > REPLAY_WINDOW_SIZE:
            old_seq = self._seen_data_seq_order.popleft()
            self.seen_data_seqs.discard(old_seq)

    def _handle_ack(self, packet: Packet, addr: Address | None = None) -> bool:
        if not self._record_control_packet(packet):
            return False
        ack_seq = self._decode_ack_payload(packet.payload)
        if ack_seq is None:
            return True
        old = self.sent_cache.pop(ack_seq, None)
        if old:
            self.metrics.on_rtt_sample(now_ms_epoch() - old.sent_at_ms)
            self.loss_estimator.observe_delivered()
        return True

    def _handle_nack(self, packet: Packet, addr: Address) -> bool:
        if not self._record_control_packet(packet):
            return False
        ranges = self._decode_nack_ranges(packet.payload)
        if ranges is None:
            return True
        now = now_ms_epoch()
        nacked_seqs = self._iter_nack_ranges(ranges)
        if nacked_seqs:
            self.loss_estimator.observe_nack(len(nacked_seqs))
        for seq in nacked_seqs:
            old = self.sent_cache.get(seq)
            if old and self._can_retransmit_before_deadline(old, now):
                self.metrics.metrics.retransmitted_packets += 1
                self._send_packet(old, addr)
            elif old:
                self._debug_loss(f"retransmit-skip-expired seq={seq} action=drop")
        return True

    def _handle_fec(self, packet: Packet, addr: Address) -> bool:
        if not self._record_control_packet(packet):
            return False
        if packet.fec_group_id <= 0:
            return True
        key = self.fec_group_key(packet)
        self.received_fec[key].append(packet)
        self._queue_missing_from_fec_metadata(key, packet, addr)
        self._try_fec_recovery(key)
        return True

    def _handle_hello(self, packet: Packet, addr: Address) -> bool:
        if not self._record_control_packet(packet):
            return False
        hello = self._decode_hello_payload(packet.payload)
        if hello is None:
            self._debug_loss("hello-invalid action=drop")
            return False
        version, mode, direction_id = hello
        if version != VERSION:
            self._debug_loss(f"hello-version-mismatch expected={VERSION} got={version} action=drop")
            return False
        if mode != self.security_mode:
            self._debug_loss(f"hello-security-mismatch expected={self.security_mode.name} got={mode.name} action=drop")
            return False
        if direction_id != self.rx_direction_id:
            self._debug_loss(
                f"hello-direction-mismatch expected={self.rx_direction_id} got={direction_id} action=drop"
            )
            return False
        self.peer_hello = {
            "version": version,
            "security_mode": mode,
            "direction_id": direction_id,
        }
        self.handshake_complete = True
        if not self.hello_sent:
            self.send_hello(addr)
        return True

    def _handle_close(self, packet: Packet, addr: Address) -> bool:
        return self._record_control_packet(packet)

    def _send_ack(self, seq: int, addr: Address) -> None:
        payload = self._encode_ack_payload(seq)
        packet = Packet(PacketType.ACK, Priority.R3_CRITICAL, self.connection_id, self._allocate_control_seq(), payload)
        self._send_packet(packet, addr)

    def _send_data_ack(self, seq: int, addr: Address, force: bool = False) -> None:
        if not force and seq in self.acked_data_seqs:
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

    def _is_gap_detection_target(self, priority: Priority) -> bool:
        """Whether an arriving packet may reveal a repairable sequence gap.

        Gap detection is priority-agnostic above R0 because the receiver cannot
        know the priority of a packet it never saw. Repair eligibility is
        enforced by the sender, which only retransmits cached (R2/R3) packets.
        """
        return priority != Priority.R0_DISPOSABLE

    def _filter_nackable_missing(self, missing: list[int], current_packet: Packet) -> list[int]:
        filtered: list[int] = []
        for seq in missing:
            priority = self.received_data_priorities.get(seq)
            if priority is not None:
                continue
            # FEC index gaps are only meaningful when the packet carries group
            # metadata. Without it (FEC currently inactive) fall back to plain
            # sequence-gap detection so loss can still bootstrap NACK recovery.
            if (
                current_packet.priority == Priority.R2_PROTECTED
                and current_packet.fec_group_id > 0
                and not self._fec_group_has_index_gap(current_packet)
            ):
                continue
            filtered.append(seq)
        return filtered

    def _merge_ungrouped_pending_nacks(self, missing: list[int], current_packet: Packet) -> list[int]:
        """Re-attach earlier gaps that were detected before FEC metadata arrived.

        A gap can be observed while a non-FEC packet is being processed. When a
        later packet reveals the FEC group, those pending sequences must be
        offered to the group so FEC recovery can still claim them.
        """
        candidates = [
            seq
            for seq, pending in self.pending_nacks.items()
            if pending.fec_key is None and seq < current_packet.seq and seq not in missing
        ]
        if not candidates:
            return missing
        return sorted(set(missing) | set(candidates))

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
        shards = self._fec_repair_shards(key)
        fallback_seqs = iter(missing_seqs)
        now = now_ms_epoch()
        for missing_index in sorted(recovered_by_index):
            recovered = recovered_by_index[missing_index]
            missing_seq = seqs[missing_index] if seqs is not None and missing_index < len(seqs) else next(fallback_seqs)
            shard = shards[missing_index] if shards is not None and missing_index < len(shards) else None
            self.recovered_payloads[missing_seq] = recovered
            late = shard is not None and shard.is_expired(now)
            self._enqueue_recovered_data(key, missing_seq, recovered, repairs[0], missing_index, shard, late)
            if late:
                self.late_recovered_data_seqs.add(missing_seq)
                self.metrics.on_late_recovery()
                self._debug_loss(
                    f"recover-late priority={key.priority.name} group={key.group_id} "
                    f"missing_seq={missing_seq} sent_at_ms={shard.sent_at_ms if shard else 0} "
                    f"deadline_ms={shard.deadline_ms if shard else 0}"
                )
            else:
                self.metrics.on_loss_recovered()
                self.loss_estimator.observe_fec_recovery()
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

    def _fec_repair_shards(self, key: FECGroupKey) -> list[RepairShardMeta] | None:
        """Return the richest available shard metadata for a FEC group."""
        best: list[RepairShardMeta] | None = None
        for repair in self.received_fec.get(key, []):
            shards, _repair = decode_repair_payload_shards(repair.payload)
            if shards is None:
                continue
            if any(shard.has_timing_metadata for shard in shards):
                return shards
            if best is None:
                best = shards
        return best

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
            self.loss_estimator.observe_sequence_gap(len(new_missing))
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
        shard: RepairShardMeta | None = None,
        late: bool = False,
    ) -> None:
        if seq in self.recovered_data_seqs:
            return
        missing_index = self._missing_fec_index(key) if fec_index is None else fec_index
        priority = key.priority
        if shard is not None:
            try:
                priority = Priority(shard.priority)
            except ValueError:
                priority = key.priority
        packet = Packet(
            PacketType.DATA,
            priority,
            self.connection_id,
            seq,
            payload,
            fec_group_id=key.group_id,
            fec_index=missing_index,
            fec_k=repair_packet.fec_k,
            fec_m=repair_packet.fec_m,
            deadline_ms=shard.deadline_ms if shard is not None else 0,
            sent_at_ms=shard.sent_at_ms if shard is not None and shard.has_timing_metadata else now_ms_epoch(),
        )
        self.recovered_data_seqs.add(seq)
        self.received_data_priorities[seq] = priority
        self._remember_data_seq(seq)
        if seq > self.highest_data_seq:
            self.highest_data_seq = seq
        self.data_recv_window.received.add(seq)
        self._record_received_fec_data(packet)
        if late:
            # A recovery that completes after the original deadline is not a
            # realtime success, so it is never handed to the application.
            self.recovered_packets_by_seq[seq] = packet
            return
        self._send_data_ack(seq, self.peer if self.peer is not None else ("0.0.0.0", 0))
        self.recovered_packets_by_seq[seq] = packet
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
        existing = self.pending_nacks.get(seq)
        if existing is not None:
            # A gap may be detected before the FEC repair packet arrives; when
            # the group metadata shows up later, upgrade the pending entry so
            # FEC recovery stays associated with the right group/priority.
            if existing.fec_key is None and fec_key is not None:
                existing.fec_key = fec_key
                existing.priority = priority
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

    def _cache_sent_packet(self, packet: Packet) -> None:
        self.sent_cache[packet.seq] = packet
        self._sent_cache_order.append(packet.seq)

    def _flush_pending_nacks(self) -> None:
        if not self.pending_nacks:
            return
        now = now_ms_epoch()
        due = [pending for pending in self.pending_nacks.values() if pending.due_at_ms <= now]
        send_by_addr: dict[Address, list[int]] = defaultdict(list)
        for pending in sorted(due, key=lambda item: item.seq):
            if pending.seq in self.recovered_payloads:
                self._cancel_pending_nack(pending.seq, "fec_recovered")
                continue
            if self.nack_limiter.allow(
                pending.seq,
                self.metrics.metrics.smoothed_rtt_ms,
                self.metrics.metrics.jitter_ms,
            ):
                self.metrics.on_final_loss()
                self.nacked_data_seqs.add(pending.seq)
                self._debug_loss(f"nack-send missing_seq={pending.seq} reason=fec_timeout")
                send_by_addr[pending.addr].append(pending.seq)
            self.pending_nacks.pop(pending.seq, None)
        for addr, seqs in send_by_addr.items():
            self._send_nack_range(seqs, addr)

    def _cancel_pending_nack(self, seq: int, reason: str) -> None:
        if self.pending_nacks.pop(seq, None) is not None:
            self._debug_loss(f"nack-cancel missing_seq={seq} reason={reason}")

    def _cleanup_state(self, now_ms: int | None = None) -> None:
        now = now_ms if now_ms is not None else now_ms_epoch()
        ttl = self.state_ttl_ms

        expired_sent = [
            seq
            for seq, packet in self.sent_cache.items()
            if packet.is_expired(now) or self._is_state_entry_stale(packet.sent_at_ms, now, ttl)
        ]
        for seq in expired_sent:
            self.sent_cache.pop(seq, None)
        if len(self.sent_cache) > MAX_SENT_CACHE_SIZE:
            while self._sent_cache_order and len(self.sent_cache) > MAX_SENT_CACHE_SIZE:
                old_seq = self._sent_cache_order.popleft()
                self.sent_cache.pop(old_seq, None)
            while len(self.sent_cache) > MAX_SENT_CACHE_SIZE:
                oldest_seq = min(self.sent_cache, key=lambda seq: (self.sent_cache[seq].sent_at_ms, seq))
                self.sent_cache.pop(oldest_seq, None)

        while self._sent_cache_order and self._sent_cache_order[0] not in self.sent_cache:
            self._sent_cache_order.popleft()

        for seq, pending in list(self.pending_nacks.items()):
            if now - pending.created_at_ms > ttl:
                self.pending_nacks.pop(seq, None)

        self._cleanup_packet_groups(self.received_fec, now, ttl)
        self._cleanup_packet_groups(self.received_fec_data, now, ttl)
        live_fec_keys = set(self.received_fec) | set(self.received_fec_data)
        for key in list(self.pending_fec_missing):
            if key not in live_fec_keys:
                self.pending_fec_missing.pop(key, None)

        stale_cutoff = self.highest_data_seq - REPLAY_WINDOW_SIZE
        if stale_cutoff > 0:
            self.received_data_priorities = {
                seq: priority
                for seq, priority in self.received_data_priorities.items()
                if seq > stale_cutoff
            }
            self.acked_data_seqs = {seq for seq in self.acked_data_seqs if seq > stale_cutoff}
            self.nacked_data_seqs = {seq for seq in self.nacked_data_seqs if seq > stale_cutoff}
            self.recovered_data_seqs = {seq for seq in self.recovered_data_seqs if seq > stale_cutoff}
            self.late_recovered_data_seqs = {seq for seq in self.late_recovered_data_seqs if seq > stale_cutoff}
            self.recovered_packets_by_seq = {
                seq: packet
                for seq, packet in self.recovered_packets_by_seq.items()
                if seq > stale_cutoff
            }
            self.recovered_payloads = {
                seq: payload
                for seq, payload in self.recovered_payloads.items()
                if seq > stale_cutoff
            }

    def _cleanup_packet_groups(
        self,
        groups: dict[FECGroupKey, list[Packet]],
        now_ms: int,
        ttl_ms: int,
    ) -> None:
        for key, packets in list(groups.items()):
            if not packets:
                groups.pop(key, None)
                continue
            newest_sent_at = max((packet.sent_at_ms for packet in packets), default=0)
            if self._is_state_entry_stale(newest_sent_at, now_ms, ttl_ms):
                groups.pop(key, None)

    @staticmethod
    def _is_state_entry_stale(sent_at_ms: int, now_ms: int, ttl_ms: int) -> bool:
        return sent_at_ms > 0 and now_ms - sent_at_ms > ttl_ms

    def _fec_wait_ms(self) -> int:
        metrics = self.metrics.metrics
        return max(20, int(metrics.smoothed_rtt_ms * 0.5 + metrics.jitter_ms * 0.25))

    def _can_retransmit_before_deadline(self, packet: Packet, now_ms: int) -> bool:
        if packet.deadline_ms <= 0 or packet.sent_at_ms <= 0:
            return True
        estimated_arrival_ms = now_ms - packet.sent_at_ms + self._estimated_one_way_delay_ms()
        return estimated_arrival_ms <= packet.deadline_ms

    def _estimated_one_way_delay_ms(self) -> int:
        metrics = self.metrics.metrics
        return max(1, int(metrics.smoothed_rtt_ms * 0.5 + metrics.jitter_ms))

    def _record_control_packet(self, packet: Packet) -> bool:
        if packet.seq in self.control_received:
            self._debug_loss(f"control-replay type={packet.packet_type.name} seq={packet.seq} action=drop")
            return False
        self.control_received.add(packet.seq)
        self._control_seq_order.append(packet.seq)
        while len(self._control_seq_order) > REPLAY_WINDOW_SIZE:
            old_seq = self._control_seq_order.popleft()
            self.control_received.discard(old_seq)
        self._debug_loss(f"loss-skip-control type={packet.packet_type.name} seq={packet.seq}")
        return True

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
        return b"".join(NACK_RANGE_STRUCT.pack(item.start, item.end) for item in ranges)

    @staticmethod
    def _decode_nack_ranges(payload: bytes) -> list[NackRange] | None:
        if len(payload) % NACK_RANGE_STRUCT.size != 0:
            return None
        ranges: list[NackRange] = []
        expanded_count = 0
        try:
            for offset in range(0, len(payload), NACK_RANGE_STRUCT.size):
                start, end = NACK_RANGE_STRUCT.unpack(payload[offset:offset + NACK_RANGE_STRUCT.size])
                expanded_count += end - start + 1
                if expanded_count > MAX_NACK_EXPANDED_SEQS:
                    return None
                ranges.append(NackRange(start, end))
        except (ValueError, struct.error):
            return None
        return ranges

    @staticmethod
    def _encode_ack_payload(seq: int) -> bytes:
        return ACK_PAYLOAD_STRUCT.pack(seq)

    @staticmethod
    def _decode_ack_payload(payload: bytes) -> int | None:
        if len(payload) != ACK_PAYLOAD_STRUCT.size:
            return None
        return ACK_PAYLOAD_STRUCT.unpack(payload)[0]

    @staticmethod
    def _iter_nack_ranges(ranges: list[NackRange]) -> list[int]:
        seqs: list[int] = []
        for nack_range in ranges:
            seqs.extend(range(nack_range.start, nack_range.end + 1))
        return seqs

    def congestion_state(self) -> CongestionState:
        return classify_congestion(self.metrics.metrics)

    def congestion_decision(self, priority: Priority, now_ms: int | None = None) -> CongestionDecision:
        if self.congestion_controller is None:
            return CongestionDecision(self.congestion_state(), True, 0, "disabled")
        return self.congestion_controller.decide(priority, self.metrics.metrics, now_ms)
