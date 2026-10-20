"""
M3 — Application configuration.

Values are read from environment variables or a .env file.
No secrets are hard-coded; sensitive values must be supplied via the environment.
"""
from __future__ import annotations

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # ── Event store ───────────────────────────────────────────────────────────
    # Maximum number of events held in memory.  When the limit is reached the
    # oldest event is evicted (ring-buffer semantics).
    event_store_capacity: int = 1000

    # ── Logging ───────────────────────────────────────────────────────────────
    log_level: str = "INFO"

    # ── M4 integration ────────────────────────────────────────────────────────
    # Path to the OpenAPI specification used by M4's endpoint comparator.
    # Must point to a valid OpenAPI 3.x JSON file.
    openapi_spec_path: str = "sample_openapi.json"

    # ── HTTP safety ───────────────────────────────────────────────────────────
    # Maximum request body size in bytes enforced by middleware (1 MB default).
    max_request_body_bytes: int = 1_048_576  # 1 MB


settings = Settings()
