"""
M3 — Bounded in-memory event store.

DESIGN:
  - Bounded ring-buffer: when capacity is reached the oldest event is evicted.
  - Protected by asyncio.Lock so it is safe for concurrent coroutines inside
    a single-process ASGI server (uvicorn default).
  - list_all() returns a shallow copy so callers cannot mutate internal state.
  - clear() is provided for test teardown only and must not be called in
    production paths.

SECURITY: Only masked events may be passed to append().
          The store never inspects or alters event contents.
"""
from __future__ import annotations

import asyncio
import uuid
from collections import deque
from typing import Any

from app.config import settings


class EventStore:
    """Thread-safe (asyncio) bounded event store."""

    def __init__(self, capacity: int | None = None) -> None:
        self._capacity: int = capacity if capacity is not None else settings.event_store_capacity
        # deque with maxlen provides O(1) bounded append with automatic eviction.
        self._events: deque[dict[str, Any]] = deque(maxlen=self._capacity)
        self._lock: asyncio.Lock = asyncio.Lock()

    async def append(self, event: dict[str, Any]) -> str:
        """
        Store *event* and return a unique event_id string.

        If the store is at capacity the oldest event is silently evicted.
        The caller is responsible for ensuring *event* contains no raw PII.
        """
        event_id = str(uuid.uuid4())
        async with self._lock:
            # Attach the event_id so consumers can correlate events.
            stored = {**event, "_event_id": event_id}
            self._events.append(stored)
        return event_id

    async def list_all(self) -> list[dict[str, Any]]:
        """Return a shallow copy of all stored events (oldest first)."""
        async with self._lock:
            return list(self._events)

    async def clear(self) -> None:
        """Remove all events.  FOR TEST USE ONLY — do not call in production."""
        async with self._lock:
            self._events.clear()

    @property
    def capacity(self) -> int:
        return self._capacity


# Module-level singleton; import this in routers and tests.
store = EventStore()
