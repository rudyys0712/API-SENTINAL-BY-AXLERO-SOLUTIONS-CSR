"""
Tests for the WebSocket /ws/events endpoint (app/ws/broadcaster.py + app/main.py).

Uses FastAPI TestClient's built-in WebSocket context manager.
"""
from __future__ import annotations

import pytest
import pytest_asyncio
from fastapi.testclient import TestClient

from app.main import app
from app.services.event_store import store
from app.ws.broadcaster import manager

client = TestClient(app, raise_server_exceptions=True)


@pytest_asyncio.fixture(autouse=True)
async def reset_state():
    await store.clear()
    yield
    await store.clear()


# ---------------------------------------------------------------------------
# Connection lifecycle
# ---------------------------------------------------------------------------


def test_websocket_connects_successfully():
    """A client must be able to connect and disconnect cleanly."""
    with client.websocket_connect("/ws/events") as ws:
        assert ws is not None
    # After disconnect, the manager should have removed the socket.
    assert len(manager._active) == 0


# ---------------------------------------------------------------------------
# Broadcast on ingest
# ---------------------------------------------------------------------------


def test_ingest_triggers_websocket_broadcast():
    """
    When a valid event is ingested, the connected WebSocket client must
    receive a JSON message containing the masked event.
    """
    with client.websocket_connect("/ws/events") as ws:
        # POST an event while the WebSocket is connected.
        response = client.post(
            "/ingest",
            json={"method": "GET", "endpoint": "/api/v1/products"},
        )
        assert response.status_code == 200

        # The broadcast is dispatched as a background task; TestClient runs
        # background tasks before returning, so we can receive immediately.
        data = ws.receive_json()
        assert "method" in data
        assert data["method"] == "GET"


def test_broadcast_contains_no_raw_pii():
    """The broadcast payload must not contain raw IP or email values."""
    with client.websocket_connect("/ws/events") as ws:
        client.post(
            "/ingest",
            json={
                "method": "POST",
                "endpoint": "/api/v1/users",
                "src_ip": "192.0.2.100",
                "payload_masked": {"email": "ws_test@private.com"},
            },
        )
        data = ws.receive_json()
        data_str = str(data)
        assert "192.0.2.100" not in data_str, "Raw IP must not appear in broadcast"
        assert "ws_test@private.com" not in data_str, "Raw email must not appear in broadcast"
        assert "[IP REDACTED]" in data_str or data.get("src_ip") == "[IP REDACTED]"


# ---------------------------------------------------------------------------
# Disconnected clients do not break ingestion
# ---------------------------------------------------------------------------


def test_disconnected_client_does_not_crash_ingestion():
    """
    Ingestion must succeed even when no WebSocket clients are connected.
    The broadcaster must handle an empty connection list gracefully.
    """
    # Ensure no clients are connected.
    assert len(manager._active) == 0

    response = client.post(
        "/ingest",
        json={"method": "GET", "endpoint": "/api/v1/products"},
    )
    assert response.status_code == 200


def test_stale_client_removed_after_disconnect():
    """After a client disconnects, the manager's active list must be empty."""
    with client.websocket_connect("/ws/events"):
        pass  # Connect and immediately disconnect (context manager exit).
    assert len(manager._active) == 0
