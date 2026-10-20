"""
M3 — Ingest router.

Endpoints:
  POST /ingest  — Accept an API event, PII-mask it, classify via M4, store,
                  and broadcast to WebSocket subscribers.
  GET  /events  — Return all stored (masked) events.

M4 INTEGRATION:
  ``endpoint_comparator.analyze_endpoint(method, endpoint, spec)`` is called
  with the actual public signature from endpoint_comparator.py.  The spec dict
  is loaded once at router initialisation from the path in settings.
  If spec loading fails the router starts but returns "NOT_EVALUATED" for the
  inventory_status rather than crashing the whole app.

SECURITY INVARIANTS (enforced here):
  1. PII masking runs BEFORE storage, response serialisation, and broadcast.
  2. Raw src_ip is never stored — only the masked sentinel is persisted.
  3. Incoming security_analysis is stored as advisory metadata only.
     M3 never uses it to claim a request was blocked or to grant access.
  4. Broadcast is dispatched as a background task so it cannot block the
     HTTP response or raise into the request handler.
"""
from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, BackgroundTasks, HTTPException, status

from app.models.event import APIEvent, IngestRequest, IngestResponse, SecurityAnalysis
from app.services.event_store import store
from app.services.pii_masker import mask_ip, mask_payload
from app.ws.broadcaster import manager
from app.config import settings

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# M4 spec loading — attempted once at import time.
# ---------------------------------------------------------------------------
_spec: dict[str, Any] | None = None
_spec_load_error: str | None = None

try:
    # Use M4's public function exactly as defined in endpoint_comparator.py:
    #   load_openapi_spec(spec_path: str) -> dict
    from endpoint_comparator import load_openapi_spec as _load_openapi_spec  # type: ignore[import]

    _spec = _load_openapi_spec(settings.openapi_spec_path)
    logger.info("M4 OpenAPI spec loaded from %s", settings.openapi_spec_path)
except FileNotFoundError:
    _spec_load_error = f"Spec file not found: {settings.openapi_spec_path}"
    logger.error(_spec_load_error)
except ValueError as exc:
    _spec_load_error = f"Invalid spec: {exc}"
    logger.error(_spec_load_error)
except Exception as exc:  # noqa: BLE001
    _spec_load_error = f"Unexpected error loading spec: {exc}"
    logger.error(_spec_load_error)

# ---------------------------------------------------------------------------
# M4 classification helper
# ---------------------------------------------------------------------------

_INVENTORY_NOT_EVALUATED = "NOT_EVALUATED"


def _classify_endpoint(method: str, endpoint: str) -> str:
    """
    Call M4's ``analyze_endpoint`` with the loaded spec.

    Returns one of "VERIFIED", "SHADOW_API", "ZOMBIE_API", or the sentinel
    "NOT_EVALUATED" when the spec could not be loaded.

    M4's public signature (from endpoint_comparator.py):
      analyze_endpoint(method: str, endpoint: str, spec: dict) -> str
    """
    if _spec is None:
        logger.warning(
            "M4 spec unavailable (%s) — returning NOT_EVALUATED for %s %s",
            _spec_load_error,
            method,
            endpoint,
        )
        return _INVENTORY_NOT_EVALUATED

    try:
        from endpoint_comparator import analyze_endpoint  # type: ignore[import]

        return analyze_endpoint(method, endpoint, _spec)
    except ValueError as exc:
        # analyze_endpoint raises ValueError for unsupported HTTP methods.
        logger.warning("M4 classification error for %s %s: %s", method, endpoint, exc)
        return _INVENTORY_NOT_EVALUATED
    except Exception as exc:  # noqa: BLE001
        logger.error("Unexpected M4 error: %s", exc)
        return _INVENTORY_NOT_EVALUATED


# ---------------------------------------------------------------------------
# Router
# ---------------------------------------------------------------------------

router = APIRouter(tags=["ingest"])


@router.post(
    "/ingest",
    response_model=IngestResponse,
    status_code=status.HTTP_200_OK,
    summary="Ingest a single API event",
    description=(
        "Accepts a raw API event from M2, PII-masks src_ip and payload_masked, "
        "classifies the endpoint via M4, stores the masked event, and broadcasts "
        "it to all /ws/events subscribers."
    ),
)
async def ingest_event(
    request: IngestRequest,
    background_tasks: BackgroundTasks,
) -> IngestResponse:
    """
    Ingest pipeline (order is intentional — do not rearrange):

    1. PII-mask payload_masked and src_ip.
    2. Classify endpoint via M4.
    3. Build the masked APIEvent (security_analysis treated as advisory only).
    4. Store the masked event.
    5. Schedule WebSocket broadcast as a background task.
    6. Return IngestResponse with masked_event.
    """
    # ── Step 1: PII masking ──────────────────────────────────────────────────
    masked_payload = mask_payload(request.payload_masked)
    masked_src_ip = mask_ip(request.src_ip)
    # user_id is not masked at this stage — it is an opaque identifier, not PII
    # by default.  If the team decides otherwise, add mask_user_id() here.

    # ── Step 2: M4 classification ────────────────────────────────────────────
    inventory_status = _classify_endpoint(request.method, request.endpoint)

    # ── Step 3: Build masked event ───────────────────────────────────────────
    # Merge the client-supplied security_analysis with the M4 result.
    # The client fields are stored as advisory metadata — they MUST NOT be
    # used to grant enforcement authority.
    merged_analysis = SecurityAnalysis(
        inventory_status=inventory_status,
        # Carry through upstream values without trusting them for enforcement.
        bola_detected=request.security_analysis.bola_detected,
        bfla_detected=request.security_analysis.bfla_detected,
        rate_limit_exceeded=request.security_analysis.rate_limit_exceeded,
        owasp_category=request.security_analysis.owasp_category,
        severity=request.security_analysis.severity,
        # enforcement_action is stored as-is for observability only.
        enforcement_action=request.security_analysis.enforcement_action,
    )

    masked_event = APIEvent(
        # Pass the caller's timestamp only when it is not None.
        # Omitting the kwarg entirely lets APIEvent's default_factory produce
        # the UTC-now value.  Passing timestamp=None would bypass the factory
        # and raise a Pydantic ValidationError.
        **({"timestamp": request.timestamp} if request.timestamp is not None else {}),
        src_ip=masked_src_ip,
        user_id=request.user_id,
        method=request.method,
        endpoint=request.endpoint,
        status_code=request.status_code,
        ebpf_latency_ms=request.ebpf_latency_ms,
        payload_masked=masked_payload,
        security_analysis=merged_analysis,
    )

    # ── Step 4: Store ────────────────────────────────────────────────────────
    event_dict = masked_event.model_dump(mode="json")
    event_id = await store.append(event_dict)

    # ── Step 5: Broadcast (background — must not block response) ─────────────
    broadcast_payload = {**event_dict, "_event_id": event_id}
    background_tasks.add_task(manager.broadcast, broadcast_payload)

    # ── Step 6: Return ───────────────────────────────────────────────────────
    return IngestResponse(
        event_id=event_id,
        inventory_status=inventory_status,
        masked_event=masked_event,
    )


@router.get(
    "/events",
    summary="List all stored masked events",
    description="Returns a paginated list of PII-masked events from the in-memory store.",
)
async def list_events() -> dict[str, Any]:
    events = await store.list_all()
    return {"count": len(events), "events": events}
