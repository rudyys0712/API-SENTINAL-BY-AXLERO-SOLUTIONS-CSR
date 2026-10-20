"""
Tests for M3's PII masking service (app/services/pii_masker.py).

All tests use stdlib only — no network, no FastAPI, no filesystem access.
"""
from __future__ import annotations

import copy

import pytest

from app.services.pii_masker import mask_ip, mask_payload


# ---------------------------------------------------------------------------
# mask_ip
# ---------------------------------------------------------------------------


class TestMaskIp:
    def test_ipv4_is_redacted(self):
        assert mask_ip("203.0.113.42") == "[IP REDACTED]"

    def test_ipv6_is_redacted(self):
        assert mask_ip("2001:db8::1") == "[IP REDACTED]"

    def test_none_returns_none(self):
        assert mask_ip(None) is None

    def test_localhost_is_redacted(self):
        assert mask_ip("127.0.0.1") == "[IP REDACTED]"


# ---------------------------------------------------------------------------
# mask_payload — email masking
# ---------------------------------------------------------------------------


class TestEmailMasking:
    def test_email_in_string_value(self):
        result = mask_payload({"email": "alice@example.com"})
        assert result is not None
        assert "alice@example.com" not in result["email"]
        assert "[EMAIL REDACTED]" in result["email"]

    def test_email_embedded_in_longer_string(self):
        result = mask_payload({"message": "Contact us at support@axlero.io for help"})
        assert result is not None
        assert "support@axlero.io" not in result["message"]
        assert "[EMAIL REDACTED]" in result["message"]

    def test_no_email_passes_through(self):
        result = mask_payload({"name": "Alice Smith"})
        assert result is not None
        assert result["name"] == "Alice Smith"

    def test_multiple_emails_in_one_string(self):
        result = mask_payload({"cc": "a@x.com and b@y.org"})
        assert result is not None
        assert "a@x.com" not in result["cc"]
        assert "b@y.org" not in result["cc"]


# ---------------------------------------------------------------------------
# mask_payload — credential key masking
# ---------------------------------------------------------------------------


class TestCredentialKeyMasking:
    def test_authorization_header(self):
        result = mask_payload({"Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9..."})
        assert result is not None
        assert result["Authorization"] == "[CREDENTIAL REDACTED]"

    def test_password_key(self):
        result = mask_payload({"password": "s3cr3t!"})
        assert result is not None
        assert result["password"] == "[CREDENTIAL REDACTED]"

    def test_api_key(self):
        result = mask_payload({"api_key": "key_abc123"})
        assert result is not None
        assert result["api_key"] == "[CREDENTIAL REDACTED]"

    def test_token_key(self):
        result = mask_payload({"token": "tok_live_xyz"})
        assert result is not None
        assert result["token"] == "[CREDENTIAL REDACTED]"

    def test_x_api_key_header(self):
        result = mask_payload({"x-api-key": "sk-live-secret"})
        assert result is not None
        assert result["x-api-key"] == "[CREDENTIAL REDACTED]"

    def test_non_sensitive_key_not_redacted(self):
        result = mask_payload({"product_name": "Widget"})
        assert result is not None
        assert result["product_name"] == "Widget"


# ---------------------------------------------------------------------------
# mask_payload — credit-card masking
# ---------------------------------------------------------------------------


class TestCardMasking:
    def test_16_digit_card_number(self):
        result = mask_payload({"card": "4111111111111111"})
        assert result is not None
        assert "4111111111111111" not in str(result)
        assert "[CARD REDACTED]" in result["card"]

    def test_card_with_dashes(self):
        result = mask_payload({"card": "4111-1111-1111-1111"})
        assert result is not None
        assert "4111" not in result["card"] or "[CARD REDACTED]" in result["card"]


# ---------------------------------------------------------------------------
# mask_payload — nested structures
# ---------------------------------------------------------------------------


class TestNestedMasking:
    def test_nested_dict(self):
        payload = {"user": {"email": "b@c.com", "name": "Bob"}}
        result = mask_payload(payload)
        assert result is not None
        assert "b@c.com" not in str(result)
        assert result["user"]["name"] == "Bob"

    def test_list_of_dicts(self):
        payload = {"contacts": [{"email": "x@y.com"}, {"email": "z@w.com"}]}
        result = mask_payload(payload)
        assert result is not None
        assert "x@y.com" not in str(result)
        assert "z@w.com" not in str(result)

    def test_list_of_strings_with_sensitive_parent_key(self):
        payload = {"passwords": ["abc123", "hunter2"]}
        result = mask_payload(payload)
        assert result is not None
        for item in result["passwords"]:
            assert item == "[CREDENTIAL REDACTED]"


# ---------------------------------------------------------------------------
# mask_payload — immutability guarantee
# ---------------------------------------------------------------------------


class TestImmutability:
    def test_original_not_mutated(self):
        original = {"email": "alice@example.com", "password": "secret"}
        original_copy = copy.deepcopy(original)
        mask_payload(original)
        assert original == original_copy

    def test_none_payload_returns_none(self):
        assert mask_payload(None) is None

    def test_empty_dict_returns_empty_dict(self):
        result = mask_payload({})
        assert result == {}
