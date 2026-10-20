"""
M3 — FastAPI application factory.

Endpoints registered here:
  GET  /health        — Health check (no auth required).
  GET  /ws/events     — WebSocket stream of masked events.
  POST /ingest        — (via ingest router) Accept and process an API event.
  GET  /events        — (via ingest router) List all stored masked events.

SECURITY: A ContentSizeLimitMiddleware enforces the 1 MB request body limit
before any route handler receives data.  This is done in ASGI middleware so it
applies uniformly to every endpoint — documenting the limit is insufficient.
"""
from __future__ import annotations

import json
import logging

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from starlette.types import ASGIApp, Receive, Scope, Send

from app.config import settings
from app.routers.ingest import router as ingest_router
from app.ws.broadcaster import manager

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=settings.log_level.upper(),
    format="%(asctime)s %(levelname)s %(name)s — %(message)s",
)
logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Request body size limit middleware
# ---------------------------------------------------------------------------


class ContentSizeLimitMiddleware:
    """
    Pure ASGI middleware that enforces a maximum request body size.

    Why pure ASGI (not BaseHTTPMiddleware):
      BaseHTTPMiddleware.call_next constructs a fresh Request from the raw ASGI
      scope + the *original* receive callable, so any monkey-patching of
      request._receive is silently ignored.  A body consumed in dispatch() is
      therefore lost before the route handler runs, producing 422 responses.

      This class wraps the ASGI receive callable itself.  Every downstream
      layer — FastAPI, Starlette internals, Pydantic body parsing — that calls
      receive() gets the real body bytes, regardless of how many times a
      Request object is re-created internally.

    Scope handling:
      Non-HTTP scopes (websocket, lifespan) are forwarded to the inner app
      without inspection.

    Memory ceiling:
      At most max_bytes are buffered.  An oversized body triggers HTTP 413
      immediately, without reading further chunks.
    """

    def __init__(self, app: ASGIApp, max_bytes: int) -> None:
        self._app = app
        self._max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        # WebSocket, lifespan, and any future scope types pass through unchanged.
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return

        # Fast path: Content-Length header is present and within limits.
        headers: dict[bytes, bytes] = dict(scope.get("headers", []))
        raw_cl = headers.get(b"content-length")
        if raw_cl is not None:
            try:
                if int(raw_cl) > self._max_bytes:
                    await self._send_413(send)
                    return
            except ValueError:
                pass  # Malformed header — fall through to the streaming check.

        # Streaming path: pull ASGI chunks one at a time, bounded by max_bytes.
        # Memory use is capped at max_bytes; we stop reading on the first excess.
        chunks: list[bytes] = []
        total = 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                # Client disconnected before completing the body.
                # Forward the disconnect signal and skip running the app.
                async def _disconnected(msg: dict = message) -> dict:
                    return msg
                await self._app(scope, _disconnected, send)
                return
            chunk = message.get("body", b"")
            total += len(chunk)
            if total > self._max_bytes:
                await self._send_413(send)
                return
            chunks.append(chunk)
            if not message.get("more_body", False):
                break

        # Body is within the limit.  Expose it through a wrapped receive
        # callable so the downstream app reads it normally on its own schedule.
        # _consumed guards against the closure being called more than once for
        # the body frame; subsequent calls (e.g. http.disconnect polling) are
        # forwarded to the original receive so the app stays responsive.
        full_body = b"".join(chunks)
        _consumed = False

        async def _receive() -> dict:
            nonlocal _consumed
            if not _consumed:
                _consumed = True
                return {"type": "http.request", "body": full_body, "more_body": False}
            return await receive()

        await self._app(scope, _receive, send)

    async def _send_413(self, send: Send) -> None:
        """Emit a raw ASGI HTTP 413 response without involving any Starlette layer."""
        body = json.dumps(
            {
                "detail": (
                    f"Request body too large. "
                    f"Maximum allowed: {self._max_bytes} bytes."
                )
            }
        ).encode()
        await send(
            {
                "type": "http.response.start",
                "status": 413,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode()),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body, "more_body": False})


# ---------------------------------------------------------------------------
# App factory
# ---------------------------------------------------------------------------


def create_app() -> FastAPI:
    app = FastAPI(
        title="API-SENTINEL M3 Backend",
        version="0.1.0",
        description=(
            "Core ingestion, PII masking, event storage, and WebSocket broadcasting "
            "layer for the API-SENTINEL platform."
        ),
    )

    # Enforce body size limit in middleware (not just documentation).
    app.add_middleware(
        ContentSizeLimitMiddleware,
        max_bytes=settings.max_request_body_bytes,
    )

    # Mount M3-owned routers.
    app.include_router(ingest_router)

    # ── Health check ──────────────────────────────────────────────────────────
    @app.get("/health", tags=["meta"], summary="Health check")
    async def health() -> dict:
        return {"status": "ok", "version": "0.1.0"}

    # ── WebSocket endpoint ────────────────────────────────────────────────────
    @app.websocket("/ws/events")
    async def ws_events(websocket: WebSocket) -> None:
        """
        Live stream of PII-masked API events.

        Clients connect and receive a JSON message for every ingested event.
        No raw payloads or credentials are ever broadcast.
        """
        await manager.connect(websocket)
        try:
            # Keep the connection alive until the client disconnects.
            while True:
                # We don't act on messages from the client; drain them silently.
                await websocket.receive_text()
        except WebSocketDisconnect:
            manager.disconnect(websocket)
        except Exception:  # noqa: BLE001
            manager.disconnect(websocket)

    return app


# Module-level app instance used by uvicorn.
app = create_app()
