"""M7 - Automated Attack Simulator & Red Team Test Suite (6 Scenarios)"""
from __future__ import annotations

import sys
import httpx

BASE_URL = "http://127.0.0.1:5000"
INGEST_URL = "http://127.0.0.1:8000/ingest"


def forward_to_m3_if_running(
    client: httpx.Client,
    method: str,
    endpoint: str,
    user_id: str,
    status_code: int,
    sec_analysis: dict,
) -> None:
    try:
        client.post(
            INGEST_URL,
            json={
                "src_ip": "127.0.0.1",
                "user_id": user_id,
                "method": method,
                "endpoint": endpoint,
                "status_code": status_code,
                "ebpf_latency_ms": 0.42,
                "payload_masked": {"simulated_by": "M7_Attack_Simulator"},
                "security_analysis": sec_analysis,
            },
            timeout=1.0,
        )
    except Exception:
        pass


def run_simulation() -> int:
    print("=" * 70)
    print("API-SENTINEL M7: TARGET SANDBOX & RED TEAM ATTACK SIMULATOR")
    print("=" * 70)
    results = []
    try:
        with httpx.Client(base_url=BASE_URL, timeout=5.0) as client:
            r1 = client.get("/api/v1/products", headers={"X-User-ID": "user_101"})
            results.append(("1. Normal Product Listing (GET /api/v1/products)", r1.status_code, 200, r1.status_code == 200))
            forward_to_m3_if_running(client, "GET", "/api/v1/products", "user_101", r1.status_code, {"bola_detected": False, "bfla_detected": False, "rate_limit_exceeded": False, "owasp_category": "NONE", "severity": "LOW", "enforcement_action": "ALLOWED"})

            r2 = client.get("/api/v1/billing/inv_101", headers={"X-User-ID": "user_101"})
            results.append(("2. Authorized Invoice Access (GET /api/v1/billing/inv_101)", r2.status_code, 200, r2.status_code == 200))
            forward_to_m3_if_running(client, "GET", "/api/v1/billing/inv_101", "user_101", r2.status_code, {"bola_detected": False, "bfla_detected": False, "rate_limit_exceeded": False, "owasp_category": "NONE", "severity": "LOW", "enforcement_action": "ALLOWED"})

            r3 = client.get("/api/v1/billing/inv_102", headers={"X-User-ID": "user_101"})
            results.append(("3. Unauthorized Invoice BOLA (GET /api/v1/billing/inv_102)", r3.status_code, 403, r3.status_code == 403))
            forward_to_m3_if_running(client, "GET", "/api/v1/billing/inv_102", "user_101", r3.status_code, {"bola_detected": True, "bfla_detected": False, "rate_limit_exceeded": False, "owasp_category": "API1:2025/2026 - BOLA", "severity": "CRITICAL", "enforcement_action": "DROPPED_BY_EBPF_KERNEL"})

            r4 = client.get("/api/v1/admin/debug-dump", headers={"X-User-ID": "user_101"})
            results.append(("4. Undocumented Shadow API Probe (GET /api/v1/admin/debug-dump)", r4.status_code, 403, r4.status_code == 403))
            forward_to_m3_if_running(client, "GET", "/api/v1/admin/debug-dump", "user_101", r4.status_code, {"bola_detected": False, "bfla_detected": True, "rate_limit_exceeded": False, "owasp_category": "API5:2025/2026 - BFLA", "severity": "CRITICAL", "enforcement_action": "DROPPED_BY_EBPF_KERNEL"})

            r5 = client.post("/api/v0/legacy-checkout", headers={"X-User-ID": "user_101"})
            results.append(("5. Legacy Zombie Endpoint (POST /api/v0/legacy-checkout)", r5.status_code, 410, r5.status_code == 410))
            forward_to_m3_if_running(client, "POST", "/api/v0/legacy-checkout", "user_101", r5.status_code, {"bola_detected": False, "bfla_detected": False, "rate_limit_exceeded": False, "owasp_category": "API9:2025/2026 - Improper Inventory Management", "severity": "HIGH", "enforcement_action": "BLOCKED"})

            last_status = 200
            for _ in range(6):
                r6 = client.get("/api/v1/products", headers={"X-User-ID": "bot_flood_01", "X-Sim-Burst": "true"})
                last_status = r6.status_code
            results.append(("6. Controlled Rate-Limit Burst (6 rapid requests)", last_status, 429, last_status == 429))
            forward_to_m3_if_running(client, "GET", "/api/v1/products", "bot_flood_01", last_status, {"bola_detected": False, "bfla_detected": False, "rate_limit_exceeded": True, "owasp_category": "API4:2025/2026 - Unrestricted Resource Consumption", "severity": "HIGH", "enforcement_action": "DROPPED_BY_EBPF_KERNEL"})
    except httpx.ConnectError:
        print("[ERROR] Could not connect to http://127.0.0.1:5000. Start sandbox server first.")
        return 1

    for name, actual, expected, passed in results:
        badge = "PASS" if passed else "FAIL"
        print(f"[{badge}] {name} -> HTTP {actual} (Expected: {expected})")

    all_passed = all(r[3] for r in results)
    print("=" * 70)
    print(f"SUMMARY: {sum(r[3] for r in results)}/{len(results)} scenarios passed.")
    print("=" * 70)
    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(run_simulation())
