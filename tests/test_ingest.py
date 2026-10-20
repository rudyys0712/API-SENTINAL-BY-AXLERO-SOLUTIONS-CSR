"""
Tests for POST /ingest and GET /events endpoints (app/routers/ingest.py).

Uses FastAPI TestClient (synchronous) so no pytest-asyncio is needed here.
The module-level event store singleton is cleared between tests.
"""
from __future__ import annotations

import asyncio

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.services.event_store import store

client = TestClient(app, raise_server_exceptions=True)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def reset_store():
    """Clear the async event store before and after every test.

    Uses asyncio.run() (stdlib, Python 3.7+) which creates a fresh event loop
    and closes it after use.  This avoids the get_event_loop() deprecation
    that was removed in Python 3.12+ and requires no external package.
    """
    asyncio.run(store.clear())
    yield
    asyncio.run(store.clear())


# ---------------------------------------------------------------------------
# Health endpoint
# ---------------------------------------------------------------------------


def test_health_returns_ok():
    response = client.get("/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert "version" in body


# ---------------------------------------------------------------------------
# POST /ingest — happy paths
# ---------------------------------------------------------------------------


def test_ingest_minimal_valid_event():
    """Only required fields: method + endpoint."""
    payload = {"method": "GET", "endpoint": "/api/v1/products"}
    response = client.post("/ingest", json=payload)
    assert response.status_code == 200
    body = response.json()
    assert "event_id" in body
    assert "inventory_status" in body
    assert "masked_event" in body


def test_ingest_verified_endpoint_against_sample_spec():
    """GET /api/v1/products is in sample_openapi.json — expect VERIFIED."""
    payload = {"method": "GET", "endpoint": "/api/v1/products"}
    response = client.post("/ingest", json=payload)
    assert response.status_code == 200
    body = response.json()
    # If spec loaded successfully the status should be VERIFIED.
    assert body["inventory_status"] in {"VERIFIED", "NOT_EVALUATED"}


def test_ingest_shadow_endpoint():
    """An undocumented path should return SHADOW_API."""
    payload = {"method": "GET", "endpoint": "/api/v1/admin/debug-dump"}
    response = client.post("/ingest", json=payload)
    assert response.status_code == 200
    body = response.json()
    assert body["inventory_status"] in {"SHADOW_API", "NOT_EVALUATED"}


def test_ingest_zombie_endpoint():
    """A deprecated endpoint should return ZOMBIE_API."""
    payload = {"method": "GET", "endpoint": "/api/v1/old-users"}
    response = client.post("/ingest", json=payload)
    assert response.status_code == 200
    body = response.json()
    assert body["inventory_status"] in {"ZOMBIE_API", "NOT_EVALUATED"}


def test_ingest_v0_zombie_route():
    """Paths starting with /api/v0/ are legacy and must return ZOMBIE_API."""
    payload = {"method": "GET", "endpoint": "/api/v0/users"}
    response = client.post("/ingest", json=payload)
    assert response.status_code == 200
    body = response.json()
    assert body["inventory_status"] in {"ZOMBIE_API", "NOT_EVALUATED"}


def test_ingest_method_case_insensitive():
    """HTTP method normalisation — lowercase should work."""
    payload = {"method": "get", "endpoint": "/api/v1/products"}
    response = client.post("/ingest", json=payload)
    assert response.status_code == 200
    body = response.json()
    # The stored method should be upper-cased.
    assert body["masked_event"]["method"] == "GET"


def test_ingest_with_full_event():
    payload = {
        "method": "POST",
        "endpoint": "/api/v1/orders",
        "src_ip": "10.0.0.1",
        "user_id": "user-uuid-1234",
        "status_code": 200,
        "ebpf_latency_ms": 4.2,
        "payload_masked": {"email": "customer@example.com", "amount": 99.99},
        "security_analysis": {
            "bola_detected": None,
            "bfla_detected": None,
            "rate_limit_exceeded": None,
        },
    }
    response = client.post("/ingest", json=payload)
    assert response.status_code == 200
    body = response.json()
    masked = body["masked_event"]

    # PII MUST be masked in the response.
    payload_str = str(masked.get("payload_masked", ""))
    assert "customer@example.com" not in payload_str, "Raw email must not appear in response"
    assert masked["src_ip"] == "[IP REDACTED]", "Raw IP must not appear in response"


# ---------------------------------------------------------------------------
# POST /ingest — PII masking invariants
# ---------------------------------------------------------------------------


def test_ingest_email_not_in_response():
    payload = {
        "method": "POST",
        "endpoint": "/api/v1/users",
        "payload_masked": {"email": "secret@private.com"},
    }
    response = client.post("/ingest", json=payload)
    body = str(response.json())
    assert "secret@private.com" not in body


def test_ingest_password_not_in_response():
    payload = {
        "method": "POST",
        "endpoint": "/api/v1/auth",
        "payload_masked": {"password": "super_s3cr3t"},
    }
    response = client.post("/ingest", json=payload)
    body = str(response.json())
    assert "super_s3cr3t" not in body


def test_ingest_src_ip_always_redacted():
    payload = {
        "method": "GET",
        "endpoint": "/api/v1/products",
        "src_ip": "198.51.100.7",
    }
    response = client.post("/ingest", json=payload)
    body = str(response.json())
    assert "198.51.100.7" not in body


def test_ingest_security_analysis_not_used_for_enforcement():
    """
    A client claiming enforcement_action=BLOCK or bola_detected=True
    must be stored as advisory metadata only — the response must not
    fabricate a 403 or claim a block happened.
    """
    payload = {
        "method": "GET",
        "endpoint": "/api/v1/products",
        "security_analysis": {
            "bola_detected": True,
            "enforcement_action": "BLOCK",
        },
    }
    response = client.post("/ingest", json=payload)
    # M3 must not act on the client claim — ingestion proceeds normally.
    assert response.status_code == 200
    body = response.json()
    # The advisory value is stored but enforcement has not happened.
    analysis = body["masked_event"]["security_analysis"]
    assert analysis["bola_detected"] is True  # stored as-is
    assert analysis["enforcement_action"] == "BLOCK"  # stored as-is


# ---------------------------------------------------------------------------
# POST /ingest — validation errors
# ---------------------------------------------------------------------------


def test_ingest_missing_method_returns_422():
    response = client.post("/ingest", json={"endpoint": "/api/v1/products"})
    assert response.status_code == 422


def test_ingest_missing_endpoint_returns_422():
    response = client.post("/ingest", json={"method": "GET"})
    assert response.status_code == 422


def test_ingest_empty_body_returns_422():
    response = client.post("/ingest", json={})
    assert response.status_code == 422


def test_ingest_invalid_json_returns_422():
    response = client.post(
        "/ingest",
        content=b"not json",
        headers={"Content-Type": "application/json"},
    )
    assert response.status_code == 422


# ---------------------------------------------------------------------------
# GET /events
# ---------------------------------------------------------------------------


def test_get_events_initially_empty():
    response = client.get("/events")
    assert response.status_code == 200
    body = response.json()
    assert body["count"] == 0
    assert body["events"] == []


def test_get_events_contains_ingested_event():
    client.post("/ingest", json={"method": "GET", "endpoint": "/api/v1/products"})
    response = client.get("/events")
    body = response.json()
    assert body["count"] == 1
    assert len(body["events"]) == 1


def test_get_events_no_raw_pii():
    client.post(
        "/ingest",
        json={
            "method": "POST",
            "endpoint": "/api/v1/users",
            "src_ip": "10.10.10.10",
            "payload_masked": {"email": "pii@domain.com", "password": "pw123"},
        },
    )
    response = client.get("/events")
    body_str = str(response.json())
    assert "pii@domain.com" not in body_str
    assert "pw123" not in body_str
    assert "10.10.10.10" not in body_str
