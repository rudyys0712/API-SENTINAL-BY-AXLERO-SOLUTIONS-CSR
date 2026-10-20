"""
M3 — WebSocket Connection Manager.

Manages the lifecycle of WebSocket clients for the /ws/events endpoint.
Broadcasts masked events to all currently connected clients.

SECURITY:
  - Only pre-masked event dicts may be passed to broadcast().
  - Disconnected or errored clients are silently removed so that a stale
    client never breaks an active ingestion request.
"""
from __future__ import annotations

import logging
from typing import Any

from fastapi import WebSocket, WebSocketDisconnect

logger = logging.getLogger(__name__)


class ConnectionManager:
    """Registry of active WebSocket connections with safe broadcast."""

    def __init__(self) -> None:
        self._active: list[WebSocket] = []

    async def connect(self, websocket: WebSocket) -> None:
        """Accept *websocket* and register it."""
        await websocket.accept()
        self._active.append(websocket)
        logger.info("WebSocket client connected. total_clients=%d", len(self._active))

    def disconnect(self, websocket: WebSocket) -> None:
        """Remove *websocket* from the registry (idempotent)."""
        try:
            self._active.remove(websocket)
        except ValueError:
            pass  # Already removed — safe to ignore.
        logger.info("WebSocket client disconnected. total_clients=%d", len(self._active))

    async def broadcast(self, data: dict[str, Any]) -> None:
        """
        Send *data* as JSON to every active WebSocket client.

        Clients that have disconnected or raise during send are silently
        removed.  Ingestion is never blocked by a failed broadcast.

        SECURITY: *data* must be a fully PII-masked dict before calling this.
        """
        dead: list[WebSocket] = []
        for ws in list(self._active):
            try:
                await ws.send_json(data)
            except (WebSocketDisconnect, RuntimeError, Exception):
                # Log only the fact of disconnection, never the payload.
                logger.warning("Broadcast failed for a client; marking for removal.")
                dead.append(ws)

        for ws in dead:
            self.disconnect(ws)


# Module-level singleton — import this in routers and tests.
manager = ConnectionManager()
