from __future__ import annotations

from .constants import Priority
from .types import SendPolicy


def default_policy(priority: Priority) -> SendPolicy:
    if priority == Priority.R3_CRITICAL:
        return SendPolicy(priority, True, True, True, 0)
    if priority == Priority.R2_PROTECTED:
        return SendPolicy(priority, False, True, True, 300)
    if priority == Priority.R1_FRESH:
        return SendPolicy(priority, False, False, False, 150)
    return SendPolicy(priority, False, False, False, 80)


class ReceiveWindow:
    def __init__(self) -> None:
        self.received: set[int] = set()
        self.highest_seq = 0

    def mark_received(self, seq: int) -> list[int]:
        self.received.add(seq)
        if seq > self.highest_seq:
            missing = [i for i in range(self.highest_seq + 1, seq) if i not in self.received]
            self.highest_seq = seq
            return missing
        return []
