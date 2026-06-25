from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Tuple

Address = Tuple[str, int]


class Transport(ABC):
    @abstractmethod
    def send(self, data: bytes, addr: Address) -> None:
        raise NotImplementedError

    @abstractmethod
    def recv(self, max_size: int = 2048) -> tuple[bytes, Address]:
        raise NotImplementedError

    @abstractmethod
    def close(self) -> None:
        raise NotImplementedError
