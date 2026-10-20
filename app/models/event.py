"""
M3 — Pydantic models for the shared API-SENTINEL event contract.

Field names are frozen by the team-wide agreement.  Types and required/optional
status are documented below; assumptions are called out explicitly.

SECURITY NOTE: This module defines the *shape* of data.  It does NOT validate
that security_analysis fields are authoritative — that trust decision belongs to
the security layer and must never be made solely on client-supplied values.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator


# ---------------------------------------------------------------------------
# SecurityAnalysis sub-model
# ---------------------------------------------------------------------------


class SecurityAnalysis(BaseModel):
    """
    Upstream security assessment carried in each event.

    ASSUMPTION: All fields are optional because M5 (BOLA/BFLA engine) may not
    have evaluated an event yet.  Absent fields default to ``None`` (not False /
    not 0) to distinguish "not evaluated" from "evaluated and clean".

    TRUST BOUNDARY: Fields in this model are *descriptive* — they record what
    upstream components reported.  M3 never uses them to take enforcement action.
    """

    # M4 endpoint comparator result — populated by M3 after calling analyze_endpoint.
    inventory_status: Literal["VERIFIED", "SHADOW_API", "ZOMBIE_API"] | None = None

    # M5 analysis results — None = not yet evaluated; do NOT default to False.
    bola_detected: bool | None = None
    bfla_detected: bool | None = None
    rate_limit_exceeded: bool | None = None

    # Advisory classification fields — free-form strings from upstream.
    # ASSUMPTION: no enum is enforced here; the team has not finalised values.
    owasp_category: str | None = None
    severity: str | None = None

    # ASSUMPTION: enforcement_action is a human-readable label supplied by an
    # upstream component (e.g. eBPF probe).  M3 treats this as untrusted
    # metadata and never acts on it.
    enforcement_action: str | None = None


# ---------------------------------------------------------------------------
# Core event model
# ---------------------------------------------------------------------------


class APIEvent(BaseModel):
    """
    Canonical representation of one API call observed by the sentinel.

    Required fields:  ``method``, ``endpoint``
    Optional fields:  everything else — senders may not have all context.

    SECURITY NOTE: ``src_ip`` and ``payload_masked`` are PII-sensitive.
    The PII masker MUST process them before this model is persisted, returned
    in an HTTP response, or broadcast over WebSocket.
    """

    # Timestamps
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="UTC timestamp of the observed API call.",
    )

    # Network identity — MUST be masked before storage/broadcast.
    # ASSUMPTION: raw IPv4/IPv6 string; M3 will replace the full value.
    src_ip: str | None = None

    # Application identity
    # ASSUMPTION: opaque string (UUID, username, or token subject).
    user_id: str | None = None

    # Request details — required for M4 classification.
    method: str = Field(..., description="HTTP method, e.g. GET or POST.")
    endpoint: str = Field(..., description="Request path, e.g. /api/v1/products.")
    status_code: int | None = None

    # eBPF observability — float to allow sub-millisecond precision.
    # ASSUMPTION: supplied by the eBPF probe upstream; optional.
    ebpf_latency_ms: float | None = None

    # Payload representation — arrives partially or fully masked from M2.
    # M3 applies a second-pass PII mask regardless.
    payload_masked: dict[str, Any] | None = None

    # Security assessment — populated by upstream modules; all None by default.
    security_analysis: SecurityAnalysis = Field(
        default_factory=SecurityAnalysis,
        description="Upstream security assessment (untrusted for enforcement).",
    )

    @field_validator("method", mode="before")
    @classmethod
    def normalise_method(cls, v: str) -> str:
        return v.upper().strip()

    @field_validator("endpoint", mode="before")
    @classmethod
    def normalise_endpoint(cls, v: str) -> str:
        # Strip query string before validation so path_matches works correctly.
        return v.split("?", 1)[0].rstrip("/") or "/"


# ---------------------------------------------------------------------------
# Request model (what M2 sends to POST /ingest)
# ---------------------------------------------------------------------------


class IngestRequest(BaseModel):
    """
    Body accepted by ``POST /ingest``.

    Deliberately mirrors APIEvent but is kept separate so the two can diverge
    independently as the API evolves.
    """

    timestamp: datetime | None = None
    src_ip: str | None = None
    user_id: str | None = None
    method: str = Field(..., description="HTTP method.")
    endpoint: str = Field(..., description="Request path.")
    status_code: int | None = None
    ebpf_latency_ms: float | None = None
    # Raw payload from M2 — M3 will mask it before storage.
    payload_masked: dict[str, Any] | None = None
    # Upstream analysis — treated as untrusted advisory data.
    security_analysis: SecurityAnalysis = Field(default_factory=SecurityAnalysis)

    @field_validator("method", mode="before")
    @classmethod
    def normalise_method(cls, v: str) -> str:
        return v.upper().strip()

    @field_validator("endpoint", mode="before")
    @classmethod
    def normalise_endpoint(cls, v: str) -> str:
        return v.split("?", 1)[0].rstrip("/") or "/"


# ---------------------------------------------------------------------------
# Response model
# ---------------------------------------------------------------------------


class IngestResponse(BaseModel):
    """Response returned by ``POST /ingest``."""

    event_id: str
    inventory_status: str
    masked_event: APIEvent
