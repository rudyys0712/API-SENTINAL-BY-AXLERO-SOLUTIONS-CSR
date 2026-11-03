# Module M5: Behavioral Authorization & Rate Limiting Engine

## Overview
Implements runtime detection for OWASP API Security risks:
- **API1 (BOLA):** Object ownership validation (inv_101, order_501).
- **API5 (BFLA):** Role-based endpoint and HTTP method authorization.
- **API4 (Rate Limiting):** Sliding-window IP flood protection with eBPF block triggers.

## Running Demo Tests
Run: python test_m5_demo.py
