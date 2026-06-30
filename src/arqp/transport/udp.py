from __future__ import annotations

import socket

from .base import Address, Transport


class UDPTransport(Transport):
    def __init__(self, bind_addr: Address | None = None, timeout: float | None = 0.1) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.settimeout(timeout)
        if bind_addr is not None:
            self.sock.bind(bind_addr)

    def send(self, data: bytes, addr: Address) -> None:
        self.sock.sendto(data, addr)

    def recv(self, max_size: int = 2048) -> tuple[bytes, Address]:
        return self.sock.recvfrom(max_size)

    def close(self) -> None:
        self.sock.close()
