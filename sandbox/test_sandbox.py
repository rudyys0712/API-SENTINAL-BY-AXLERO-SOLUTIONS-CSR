"""M7 - Automated Pytest Suite for Target E-Commerce Sandbox"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from fastapi.testclient import TestClient
from sandbox.main import app

client = TestClient(app)


def test_health_check() -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_product_listing() -> None:
    response = client.get("/api/v1/products")
    assert response.status_code == 200
    data = response.json()
    assert data["count"] == 3
    assert all(k in data["products"][0] for k in ("id", "name", "price", "stock"))


def test_authorized_invoice_access() -> None:
    response = client.get("/api/v1/billing/inv_101", headers={"X-User-ID": "user_101"})
    assert response.status_code == 200
    assert response.json()["invoice"]["owner_id"] == "user_101"


def test_unauthorized_invoice_rejection_bola() -> None:
    response = client.get("/api/v1/billing/inv_102", headers={"X-User-ID": "user_101"})
    assert response.status_code == 403
    assert "BOLA violation" in response.json()["detail"]


def test_missing_invoice_returns_404() -> None:
    response = client.get("/api/v1/billing/inv_999", headers={"X-User-ID": "user_101"})
    assert response.status_code == 404


def test_undocumented_route_availability() -> None:
    forbidden = client.get("/api/v1/admin/debug-dump", headers={"X-User-ID": "user_101"})
    assert forbidden.status_code == 403
    allowed = client.get("/api/v1/admin/debug-dump", headers={"X-User-ID": "admin_01"})
    assert allowed.status_code == 200
    assert allowed.json()["warning"] == "UNDOCUMENTED_DIAGNOSTIC_ENDPOINT"


def test_legacy_endpoint_response() -> None:
    response = client.post("/api/v0/legacy-checkout", headers={"X-User-ID": "user_101"})
    assert response.status_code == 410
    assert response.json()["status_code"] == 410


def test_openapi_documentation_exclusions() -> None:
    spec_path = ROOT_DIR / "sandbox" / "openapi.json"
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    paths = spec.get("paths", {})
    assert "/api/v1/products" in paths
    assert "/api/v1/billing/{invoice_id}" in paths
    assert "/api/v1/admin/debug-dump" not in paths
    assert "/api/v0/legacy-checkout" not in paths
