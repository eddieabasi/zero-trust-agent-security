"""Shared fixtures for sanitization, auth, and API tests."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator, Iterator
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

FIXTURES = Path(__file__).parent / "fixtures"
TEST_SIGNING_KEY = "11" * 32


@pytest.fixture
def benign_inputs() -> list[dict[str, str]]:
    return json.loads((FIXTURES / "benign_inputs.json").read_text(encoding="utf-8"))


@pytest.fixture
def malicious_inputs() -> list[dict[str, str]]:
    return json.loads((FIXTURES / "malicious_inputs.json").read_text(encoding="utf-8"))


@pytest.fixture
def signing_key() -> str:
    return TEST_SIGNING_KEY


@pytest.fixture
def app_env(monkeypatch: pytest.MonkeyPatch, signing_key: str) -> Iterator[None]:
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("SECRET_PROVIDER", "local")
    monkeypatch.setenv("SERVICE_SIGNING_KEY", signing_key)
    monkeypatch.setenv("TOKEN_AUDIENCE", "zero-trust-agent-security")
    monkeypatch.setenv("TOKEN_TTL_SECONDS", "300")
    monkeypatch.setenv("MAX_INPUT_CHARS", "8000")
    monkeypatch.setenv("SANITIZATION_BLOCK_THRESHOLD", "0.7")
    yield


@pytest.fixture
async def client(app_env: None) -> AsyncIterator[AsyncClient]:
    from app.config import get_settings
    from app.main import create_app

    get_settings.cache_clear()
    application = create_app()
    transport = ASGITransport(app=application)
    async with AsyncClient(transport=transport, base_url="http://test") as async_client:
        async_client.app = application  # type: ignore[attr-defined]
        yield async_client
    get_settings.cache_clear()
