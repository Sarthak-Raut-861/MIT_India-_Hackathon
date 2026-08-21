"""In-memory pub/sub used in place of Redis for the zero-ops demo.

The contract matches a Redis channel: publish(type, data) fans out to every
subscriber queue. SSE handlers hold a queue for the life of the connection.
"""

from __future__ import annotations

import asyncio
from typing import Any


class EventBus:
    def __init__(self, maxsize: int = 256) -> None:
        self._subs: list[asyncio.Queue] = []
        self._maxsize = maxsize
        self._lock = asyncio.Lock()

    def subscribe(self) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=self._maxsize)
        self._subs.append(q)
        return q

    def unsubscribe(self, q: asyncio.Queue) -> None:
        self._subs = [s for s in self._subs if s is not q]

    def publish_nowait(self, event_type: str, data: Any) -> None:
        packet = {"type": event_type, "data": data}
        alive: list[asyncio.Queue] = []
        for q in self._subs:
            try:
                q.put_nowait(packet)
                alive.append(q)
            except asyncio.QueueFull:
                try:
                    _ = q.get_nowait()
                    q.put_nowait(packet)
                    alive.append(q)
                except Exception:
                    continue
        self._subs = alive

    async def publish(self, event_type: str, data: Any) -> None:
        self.publish_nowait(event_type, data)
