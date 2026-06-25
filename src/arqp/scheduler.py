from __future__ import annotations

import heapq
from dataclasses import dataclass, field

from .constants import Priority, CongestionState
from .congestion import should_drop
from .packet import Packet, now_ms_epoch


@dataclass(order=True)
class ScheduledItem:
    sort_key: tuple[int, int, int]
    packet: Packet = field(compare=False)


class PriorityDeadlineScheduler:
    def __init__(self) -> None:
        self._queue: list[ScheduledItem] = []

    def push(self, packet: Packet) -> None:
        deadline = packet.deadline_ms if packet.deadline_ms > 0 else 999_999
        priority_score = -int(packet.priority)
        self._queue.append(ScheduledItem((priority_score, deadline, packet.seq), packet))
        heapq.heapify(self._queue)

    def pop_next(self, state: CongestionState) -> Packet | None:
        now = now_ms_epoch()
        while self._queue:
            item = heapq.heappop(self._queue)
            packet = item.packet
            if packet.is_expired(now):
                continue
            if should_drop(packet.priority, state):
                continue
            return packet
        return None
