"""
M3 — PII Masking Service.

Applies regex-based PII masking to arbitrary nested dicts (API payloads, headers).
Uses only the Python standard library (``re`` + ``copy``).

SECURITY INVARIANTS:
  - This function must be called BEFORE any event is stored, returned in an HTTP
    response, logged at any level, or broadcast over WebSocket.
  - The original input dict is NEVER mutated.
  - raw src_ip values are masked by a dedicated helper and must not appear in
    stored or broadcast payloads.

TODO (future sprint): replace regex patterns with presidio-analyzer for
higher-recall NLP-based detection.  The public interface (mask_payload,
mask_ip) is designed to be a drop-in swap.
"""
from __future__ import annotations

import copy
import re
from typing import Any

# ---------------------------------------------------------------------------
# Compiled regex patterns
# ---------------------------------------------------------------------------

# RFC 5321 simplified email pattern — intentionally broad to avoid false negatives.
_EMAIL_RE = re.compile(
    r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}",
    re.IGNORECASE,
)

# Credit-card-like: 13–19 consecutive digits (may be space- or dash-separated).
# Matches Visa/MC/Amex/Discover shapes.
_CARD_RE = re.compile(
    r"\b(?:\d[ \-]?){12,18}\d\b",
)

# Sensitive key names (case-insensitive substring match).
_SENSITIVE_KEYS = frozenset(
    {
        "authorization",
        "x-api-key",
        "api_key",
        "apikey",
        "token",
        "secret",
        "password",
        "passwd",
        "pwd",
        "credential",
        "credentials",
        "private_key",
        "access_token",
        "refresh_token",
        "client_secret",
        "ssn",
        "credit_card",
        "card_number",
        "cvv",
        "cvc",
    }
)

# Replacement sentinels
_REDACTED_EMAIL = "[EMAIL REDACTED]"
_REDACTED_CARD = "[CARD REDACTED]"
_REDACTED_CRED = "[CREDENTIAL REDACTED]"
_REDACTED_IP = "[IP REDACTED]"


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _is_sensitive_key(key: str) -> bool:
    """Return True if *key* matches any known sensitive key name."""
    normalised = key.lower().replace("-", "_").replace(" ", "_")
    # Exact match first, then substring match against the set.
    if normalised in _SENSITIVE_KEYS:
        return True
    return any(sk in normalised for sk in _SENSITIVE_KEYS)


def _mask_string(value: str) -> str:
    """Apply all string-level PII patterns to *value*."""
    # Credit-card pattern before email to avoid partial overlap.
    value = _CARD_RE.sub(_REDACTED_CARD, value)
    value = _EMAIL_RE.sub(_REDACTED_EMAIL, value)
    return value


def _mask_value(key: str, value: Any) -> Any:
    """Mask *value* based on its *key* and content patterns.

    Order of checks is intentional:
      1. Lists are always walked element-by-element first so that items under a
         sensitive parent key are each individually redacted.  Checking the
         sensitive-key guard before the list check would collapse the whole list
         into the single string "[CREDENTIAL REDACTED]", breaking iteration.
      2. Dicts are recursed into regardless of the parent key name.
      3. Sensitive scalar values (str, int, …) are fully redacted.
      4. Plain strings are pattern-scanned for emails and card numbers.
      5. Numbers, booleans, None pass through unchanged.
    """
    # Walk lists before the scalar sensitive-key check so each element gets
    # individually redacted.  _mask_list inherits the parent key for context.
    if isinstance(value, list):
        return _mask_list(key, value)

    if isinstance(value, dict):
        return _mask_dict(value)

    # Sensitive key → redact the whole scalar value regardless of content.
    if _is_sensitive_key(key):
        return _REDACTED_CRED

    if isinstance(value, str):
        return _mask_string(value)

    # Numbers, booleans, None — no PII expected; pass through.
    return value


def _mask_dict(d: dict[str, Any]) -> dict[str, Any]:
    """Return a new dict with PII-masked values; does not mutate *d*."""
    return {k: _mask_value(k, v) for k, v in d.items()}


def _mask_list(parent_key: str, lst: list[Any]) -> list[Any]:
    """Mask PII in list elements using the parent key for context."""
    result: list[Any] = []
    for item in lst:
        if isinstance(item, dict):
            result.append(_mask_dict(item))
        elif isinstance(item, str):
            # Inherit sensitive-key status from the parent key.
            if _is_sensitive_key(parent_key):
                result.append(_REDACTED_CRED)
            else:
                result.append(_mask_string(item))
        else:
            result.append(item)
    return result


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def mask_payload(payload: dict[str, Any] | None) -> dict[str, Any] | None:
    """
    Return a deep-masked copy of *payload*.

    - Email addresses are replaced with ``[EMAIL REDACTED]``.
    - Credit-card-like digit sequences are replaced with ``[CARD REDACTED]``.
    - Values whose key matches a sensitive name are replaced with
      ``[CREDENTIAL REDACTED]``.
    - Nested dicts and lists are walked recursively.
    - The original *payload* is never mutated.
    - Returns ``None`` if *payload* is ``None``.
    """
    if payload is None:
        return None
    # Deep-copy first so any structural sharing with the caller is broken.
    safe_copy: dict[str, Any] = copy.deepcopy(payload)
    return _mask_dict(safe_copy)


def mask_ip(ip: str | None) -> str | None:
    """
    Replace *ip* with the sentinel ``[IP REDACTED]``.

    The raw IP address must never be stored, logged, or broadcast.
    Returns ``None`` if *ip* is ``None``.
    """
    if ip is None:
        return None
    return _REDACTED_IP
