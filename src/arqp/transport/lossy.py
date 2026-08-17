"""Loss-injecting transport wrapper with independent forward/reverse paths.

Legacy behaviour (``loss_all_types=False``) only subjects DATA packets to the
random drop rate, which biases experiments in favour of the protocol under
test: ACK, NACK, FEC and HELLO packets never disappear. Setting
``loss_all_types=True`` makes every packet type droppable, and
``reverse_loss_rate`` adds an independent loss process for the receive path.
"""

from __future__ import annotations

import random
from collections import Counter

from ..constants import DEFAULT_SECRET_KEY, PacketType
from ..packet import Packet, decode_packet
from ..security import CLIENT_TO_SERVER, SecurityMode
from .base import Address, Transport

REVERSE_SEED_OFFSET = 0x9E3779B9
LOSSY_PACKET_TYPES = frozenset(
    {
        PacketType.DATA,
        PacketType.ACK,
        PacketType.NACK,
        PacketType.FEC,
        PacketType.HELLO,
        PacketType.CLOSE,
        PacketType.METRIC,
    }
)


class LossyTransport(Transport):
    def __init__(
        self,
        inner: Transport,
        drop_rate: float = 0.0,
        drop_data_seqs: set[int] | None = None,
        drop_fec: bool = False,
        drop_control: bool = False,
        secret_key: bytes = DEFAULT_SECRET_KEY,
        security_mode: SecurityMode | str = SecurityMode.HMAC,
        direction_id: int = CLIENT_TO_SERVER,
        forward_loss_rate: float | None = None,
        reverse_loss_rate: float = 0.0,
        loss_all_types: bool = False,
        seed: int | None = None,
        forward_seed: int | None = None,
        reverse_seed: int | None = None,
        peer_direction_id: int | None = None,
        verbose: bool = True,
    ) -> None:
        self.inner = inner
        self.drop_rate = drop_rate
        self.drop_data_seqs = drop_data_seqs or set()
        self.drop_fec = drop_fec
        self.drop_control = drop_control
        self.secret_key = secret_key
        self.security_mode = SecurityMode.parse(security_mode)
        self.direction_id = direction_id
        self.peer_direction_id = peer_direction_id
        self.forward_loss_rate = drop_rate if forward_loss_rate is None else forward_loss_rate
        self.reverse_loss_rate = reverse_loss_rate
        self.loss_all_types = loss_all_types
        self.verbose = verbose
        self.forward_rng = random.Random(forward_seed if forward_seed is not None else seed)
        self.reverse_rng = random.Random(
            reverse_seed
            if reverse_seed is not None
            else (None if seed is None else seed + REVERSE_SEED_OFFSET)
        )
        self.forward_sent = 0
        self.forward_dropped = 0
        self.reverse_received = 0
        self.reverse_dropped = 0
        self.dropped_by_type: Counter[str] = Counter()

    def send(self, data: bytes, addr: Address) -> None:
        self.forward_sent += 1
        packet = self._safe_decode(data, self.direction_id)
        if packet is not None:
            if packet.packet_type == PacketType.DATA and packet.seq in self.drop_data_seqs:
                self._record_drop("forward", packet.packet_type, packet.seq, "manual")
                return
            if packet.packet_type == PacketType.FEC and self.drop_fec:
                self._record_drop("forward", packet.packet_type, packet.seq, "manual")
                return
            if (
                self.forward_loss_rate > 0.0
                and self._loss_applies(packet.packet_type)
                and self.forward_rng.random() < self.forward_loss_rate
            ):
                self._record_drop("forward", packet.packet_type, packet.seq, "random")
                return
        self.inner.send(data, addr)

    def recv(self, max_size: int = 2048) -> tuple[bytes, Address]:
        while True:
            data, addr = self.inner.recv(max_size)
            self.reverse_received += 1
            if self.reverse_loss_rate <= 0.0:
                return data, addr
            packet = self._safe_decode(data, self._reverse_direction_id())
            packet_type = packet.packet_type if packet is not None else PacketType.DATA
            if not self._loss_applies(packet_type):
                return data, addr
            if self.reverse_rng.random() >= self.reverse_loss_rate:
                return data, addr
            self._record_drop("reverse", packet_type, packet.seq if packet is not None else -1, "random")

    def close(self) -> None:
        self.inner.close()

    def drop_stats(self) -> dict[str, float]:
        stats = {
            "forward_sent": float(self.forward_sent),
            "forward_dropped": float(self.forward_dropped),
            "reverse_received": float(self.reverse_received),
            "reverse_dropped": float(self.reverse_dropped),
        }
        for name, count in self.dropped_by_type.items():
            stats[f"dropped_{name}"] = float(count)
        return stats

    def _reverse_direction_id(self) -> int:
        if self.peer_direction_id is not None:
            return self.peer_direction_id
        return self.direction_id

    def _safe_decode(self, data: bytes, direction_id: int) -> Packet | None:
        try:
            return decode_packet(data, self.secret_key, self.security_mode, direction_id)
        except Exception:
            return None

    def _record_drop(self, path: str, packet_type: PacketType, seq: int, reason: str) -> None:
        if path == "forward":
            self.forward_dropped += 1
        else:
            self.reverse_dropped += 1
        self.dropped_by_type[packet_type.name] += 1
        if self.verbose:
            print(f"drop-test type={packet_type.name} seq={seq} reason={reason} path={path}")

    def _loss_applies(self, packet_type: PacketType) -> bool:
        if self.loss_all_types:
            return packet_type in LOSSY_PACKET_TYPES
        return self._drop_rate_applies(packet_type)

    def _drop_rate_applies(self, packet_type: PacketType) -> bool:
        if packet_type == PacketType.DATA:
            return True
        if packet_type in {PacketType.ACK, PacketType.NACK, PacketType.FEC, PacketType.HELLO, PacketType.CLOSE}:
            return self.drop_control
        return False
