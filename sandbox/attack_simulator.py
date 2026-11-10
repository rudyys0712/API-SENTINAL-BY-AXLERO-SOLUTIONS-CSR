"""
M7 — Automated Attack Simulator & Red Team Test Suite
Sends controlled requests to http://127.0.0.1:5000
"""
from __future__ import annotations

import httpx

BASE_URL = "http://127.0.0.1:5000"

def run_simulation() -> None:
    print("=================================================================")
    print("?? API-SENTINEL M7: TARGET SANDBOX ATTACK SIMULATOR")
    print("=================================================================")

    with httpx.Client(base_url=BASE_URL, timeout=5.0) as client:
        # Test 1: Normal Product Listing
        print("\n[TEST 1] GET /api/v1/products (Normal Traffic)")
        resp = client.get("/api/v1/products")
        print(f"Status: {resp.status_code} | Body: {resp.json()}")

        # Test 2: Authorized Invoice Access
        print("\n[TEST 2] GET /api/v1/billing/inv_101 (Authorized User 101)")
        resp = client.get("/api/v1/billing/inv_101", headers={"X-User-ID": "user_101"})
        print(f"Status: {resp.status_code} | Body: {resp.json()}")

        # Test 3: Unauthorized Invoice Access (BOLA Attack)
        print("\n[TEST 3] GET /api/v1/billing/inv_102 (BOLA: User 101 stealing User 102 invoice)")
        resp = client.get("/api/v1/billing/inv_102", headers={"X-User-ID": "user_101"})
        print(f"Status: {resp.status_code} | Body: {resp.json()}")

        # Test 4: Undocumented Admin Endpoint (Shadow API Probe)
        print("\n[TEST 4] GET /api/v1/admin/debug-dump (Shadow API Probe by regular user)")
        resp = client.get("/api/v1/admin/debug-dump", headers={"X-User-ID": "user_101"})
        print(f"Status: {resp.status_code} | Body: {resp.json()}")

        # Test 5: Legacy Endpoint (Zombie API / HTTP 410 Gone)
        print("\n[TEST 5] POST /api/v0/legacy-checkout (Zombie / Retired Endpoint)")
        resp = client.post("/api/v0/legacy-checkout", headers={"X-User-ID": "user_101"})
        print(f"Status: {resp.status_code} | Body: {resp.json()}")

    print("\n=================================================================")
    print("? Attack simulation completed successfully!")
    print("=================================================================")

if __name__ == "__main__":
    run_simulation()
