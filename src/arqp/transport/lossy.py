from __future__ import annotations

import random

from ..constants import DEFAULT_SECRET_KEY, PacketType
from ..packet import decode_packet
from ..security import CLIENT_TO_SERVER, SecurityMode
from .base import Address, Transport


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
    ) -> None:
        self.inner = inner
        self.drop_rate = drop_rate
        self.drop_data_seqs = drop_data_seqs or set()
        self.drop_fec = drop_fec
        self.drop_control = drop_control
        self.secret_key = secret_key
        self.security_mode = SecurityMode.parse(security_mode)
        self.direction_id = direction_id

    def send(self, data: bytes, addr: Address) -> None:
        packet = decode_packet(data, self.secret_key, self.security_mode, self.direction_id)
        if packet.packet_type == PacketType.DATA and packet.seq in self.drop_data_seqs:
            print(f"drop-test type=DATA seq={packet.seq} reason=manual")
            return
        if packet.packet_type == PacketType.FEC and self.drop_fec:
            print(f"drop-test type=FEC seq={packet.seq} reason=manual")
            return
        if self.drop_rate > 0.0 and self._drop_rate_applies(packet.packet_type) and random.random() < self.drop_rate:
            print(f"drop-test type={packet.packet_type.name} seq={packet.seq} reason=random")
            return
        self.inner.send(data, addr)

    def recv(self, max_size: int = 2048) -> tuple[bytes, Address]:
        return self.inner.recv(max_size)

    def close(self) -> None:
        self.inner.close()

    def _drop_rate_applies(self, packet_type: PacketType) -> bool:
        if packet_type == PacketType.DATA:
            return True
        if packet_type in {PacketType.ACK, PacketType.NACK, PacketType.FEC, PacketType.HELLO, PacketType.CLOSE}:
            return self.drop_control
        return False
