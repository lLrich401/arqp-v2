from __future__ import annotations

import socket

from ..constants import MAX_PACKET_SIZE
from .base import Address, Transport


class UDPTransport(Transport):
    def __init__(self, bind_addr: Address | None = None, timeout: float | None = 0.1) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.settimeout(timeout)
        self._recv_buffer = bytearray(MAX_PACKET_SIZE)
        if bind_addr is not None:
            self.sock.bind(bind_addr)

    def send(self, data: bytes, addr: Address) -> None:
        self.sock.sendto(data, addr)

    def recv(self, max_size: int = 2048) -> tuple[bytes, Address]:
        if max_size > len(self._recv_buffer):
            self._recv_buffer = bytearray(max_size)
        size, addr = self.sock.recvfrom_into(self._recv_buffer, max_size)
        return bytes(memoryview(self._recv_buffer)[:size]), addr

    def close(self) -> None:
        self.sock.close()
