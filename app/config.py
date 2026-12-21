"""Runtime configuration. Secret values are loaded separately and never logged."""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_env: str = "local"
    log_level: str = "INFO"
    token_audience: str = "zero-trust-agent-security"
    token_ttl_seconds: int = 300
    max_input_chars: int = 8000
    sanitization_block_threshold: float = 0.7
    secret_provider: Literal["local", "gcp"] = "local"
    gcp_project_id: str | None = None
    service_signing_key_secret: str = "ztas-service-signing-key"
    local_signing_key_env: str = Field(default="SERVICE_SIGNING_KEY")


@lru_cache
def get_settings() -> Settings:
    return Settings()
