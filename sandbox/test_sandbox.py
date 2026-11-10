"""
M7 — Automated Pytest Suite for Target E-Commerce Sandbox
"""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from sandbox.main import app

client = TestClient(app)

def test_health_check() -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"

def test_list_products() -> None:
    response = client.get("/api/v1/products")
    assert response.status_code == 200
    data = response.json()
    assert data["count"] > 0
    assert len(data["products"]) > 0

def test_get_invoice_authorized() -> None:
    response = client.get("/api/v1/billing/inv_101", headers={"X-User-ID": "user_101"})
    assert response.status_code == 200
    assert response.json()["invoice"]["invoice_id"] == "inv_101"

def test_get_invoice_unauthorized_bola() -> None:
    response = client.get("/api/v1/billing/inv_102", headers={"X-User-ID": "user_101"})
    assert response.status_code == 403
    assert "BOLA violation" in response.json()["detail"]

def test_shadow_api_probe_unauthorized() -> None:
    response = client.get("/api/v1/admin/debug-dump", headers={"X-User-ID": "user_101"})
    assert response.status_code == 403

def test_legacy_endpoint_gone() -> None:
    response = client.post("/api/v0/legacy-checkout", headers={"X-User-ID": "user_101"})
    assert response.status_code == 410
    assert response.json()["error"] == "DEPRECATED_ENDPOINT_GONE"
