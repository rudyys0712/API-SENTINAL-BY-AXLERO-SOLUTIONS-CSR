"""M7 - Target E-Commerce Sandbox API (FastAPI) on http://127.0.0.1:5000"""
from __future__ import annotations

import datetime
import logging
import time
from collections import defaultdict
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Request, status
from fastapi.responses import JSONResponse

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [M7-SANDBOX] [%(levelname)s] %(message)s",
)
logger = logging.getLogger("m7_sandbox")

app = FastAPI(
    title="API-Sentinel Target E-Commerce Sandbox",
    version="1.0.0",
    description="Official OpenAPI specification for M7 Target E-Commerce API.",
)

FAKE_PRODUCTS: list[dict[str, Any]] = [
    {"id": "prod_01", "name": "Zero-Trust Hardware Security Key", "price": 49.99, "stock": 120},
    {"id": "prod_02", "name": "Enterprise Firewall Appliance", "price": 299.00, "stock": 15},
    {"id": "prod_03", "name": "Encrypted NVMe SSD 1TB", "price": 119.50, "stock": 42},
]

FAKE_USERS: dict[str, dict[str, str]] = {
    "user_101": {"user_id": "user_101", "role": "customer", "email": "alice.fake@example.test"},
    "user_102": {"user_id": "user_102", "role": "customer", "email": "bob.fake@example.test"},
    "admin_01": {"user_id": "admin_01", "role": "admin", "email": "admin.fake@example.test"},
}

FAKE_INVOICES: dict[str, dict[str, Any]] = {
    "inv_101": {
        "invoice_id": "inv_101",
        "owner_id": "user_101",
        "amount": 149.99,
        "currency": "USD",
        "status": "PAID",
        "items": ["Zero-Trust Hardware Security Key"],
    },
    "inv_102": {
        "invoice_id": "inv_102",
        "owner_id": "user_102",
        "amount": 299.00,
        "currency": "USD",
        "status": "PENDING",
        "items": ["Enterprise Firewall Appliance"],
    },
    "inv_103": {
        "invoice_id": "inv_103",
        "owner_id": "admin_01",
        "amount": 999.00,
        "currency": "USD",
        "status": "PAID",
        "items": ["Internal Audit License"],
    },
}

SECURITY_AUDIT_LOG: list[dict[str, Any]] = []
RATE_LIMIT_TRACKER: dict[str, list[float]] = defaultdict(list)


def record_security_event(
    event_type: str,
    user_id: str,
    endpoint: str,
    status_code: int,
    details: str,
) -> dict[str, Any]:
    event = {
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "event_type": event_type,
        "user_id": user_id,
        "endpoint": endpoint,
        "status_code": status_code,
        "details": details,
    }
    SECURITY_AUDIT_LOG.append(event)
    logger.warning(
        "Event=%s | User=%s | Endpoint=%s | Status=%d | %s",
        event_type,
        user_id,
        endpoint,
        status_code,
        details,
    )
    return event


@app.get("/health", include_in_schema=False)
async def health_check() -> dict[str, Any]:
    return {
        "status": "healthy",
        "module": "M7_Target_Sandbox",
        "logged_security_events": len(SECURITY_AUDIT_LOG),
    }


@app.get("/api/v1/products", summary="List products")
async def list_products(
    x_user_id: str | None = Header(default="user_101", alias="X-User-ID"),
    x_sim_burst: str | None = Header(default=None, alias="X-Sim-Burst"),
) -> dict[str, Any]:
    if x_sim_burst == "true":
        now = time.time()
        key = x_user_id or "anon"
        RATE_LIMIT_TRACKER[key] = [t for t in RATE_LIMIT_TRACKER[key] if now - t < 5.0]
        RATE_LIMIT_TRACKER[key].append(now)
        if len(RATE_LIMIT_TRACKER[key]) > 5:
            record_security_event(
                "RATE_LIMIT_EXCEEDED",
                key,
                "/api/v1/products",
                429,
                "Controlled rate-limit threshold exceeded",
            )
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Rate limit exceeded",
            )
    return {"count": len(FAKE_PRODUCTS), "products": FAKE_PRODUCTS}


@app.get("/api/v1/billing/{invoice_id}", summary="Get billing record")
async def get_invoice(
    invoice_id: str,
    request: Request,
    x_user_id: str | None = Header(default="user_101", alias="X-User-ID"),
) -> dict[str, Any]:
    requester_id = x_user_id or "anonymous"
    invoice = FAKE_INVOICES.get(invoice_id)
    if invoice is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Invoice {invoice_id} not found",
        )
    requester_role = FAKE_USERS.get(requester_id, {}).get("role", "customer")
    if invoice["owner_id"] != requester_id and requester_role != "admin":
        record_security_event(
            event_type="BOLA_UNAUTHORIZED_INVOICE_ACCESS",
            user_id=requester_id,
            endpoint=f"/api/v1/billing/{invoice_id}",
            status_code=status.HTTP_403_FORBIDDEN,
            details=f"User {requester_id} attempted unauthorized access to {invoice_id}",
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied: You do not own this invoice (BOLA violation logged)",
        )
    return {"status": "authorized", "requester": requester_id, "invoice": invoice}


@app.get("/api/v1/admin/debug-dump", include_in_schema=False)
async def undocumented_debug_dump(
    x_user_id: str | None = Header(default="user_101", alias="X-User-ID"),
) -> dict[str, Any]:
    requester_id = x_user_id or "anonymous"
    user_info = FAKE_USERS.get(requester_id)
    if not user_info or user_info.get("role") != "admin":
        record_security_event(
            event_type="SHADOW_API_UNAUTHORIZED_ACCESS",
            user_id=requester_id,
            endpoint="/api/v1/admin/debug-dump",
            status_code=status.HTTP_403_FORBIDDEN,
            details=f"Non-admin user {requester_id} probed undocumented admin endpoint",
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Restricted: Demo administrator account required",
        )
    record_security_event(
        "SHADOW_API_ADMIN_ACCESS",
        requester_id,
        "/api/v1/admin/debug-dump",
        200,
        "Undocumented debug-dump accessed by demo admin",
    )
    return {
        "warning": "UNDOCUMENTED_DIAGNOSTIC_ENDPOINT",
        "environment": "sandbox-local-only",
        "synthetic_diagnostics": {
            "worker_pid": 9999,
            "cache_mode": "in-memory-fake",
            "registered_test_users": list(FAKE_USERS.keys()),
        },
    }


@app.post("/api/v0/legacy-checkout", include_in_schema=False)
async def legacy_checkout(
    x_user_id: str | None = Header(default="user_101", alias="X-User-ID"),
) -> JSONResponse:
    requester_id = x_user_id or "anonymous"
    record_security_event(
        "LEGACY_ZOMBIE_ENDPOINT_HIT",
        requester_id,
        "/api/v0/legacy-checkout",
        410,
        f"Retired v0 checkout endpoint invoked by {requester_id}",
    )
    return JSONResponse(
        status_code=status.HTTP_410_GONE,
        content={
            "error": "DEPRECATED_ENDPOINT_GONE",
            "message": "POST /api/v0/legacy-checkout has been permanently retired",
            "status_code": 410,
        },
    )


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("sandbox.main:app", host="127.0.0.1", port=5000, reload=False)
