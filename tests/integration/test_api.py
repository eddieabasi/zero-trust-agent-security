"""API contract tests for health, auth, and sanitization."""

from __future__ import annotations

import pytest
from httpx import AsyncClient


async def _token(client: AsyncClient, scopes: list[str]) -> str:
    auth = client.app.state.auth  # type: ignore[attr-defined]
    return auth.issue_token(subject="agent-demo", scopes=scopes)


@pytest.mark.asyncio
async def test_health_does_not_require_auth(client: AsyncClient) -> None:
    response = await client.get("/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert "signing" not in str(body).lower()
    assert "SERVICE_SIGNING_KEY" not in str(body)


@pytest.mark.asyncio
async def test_secure_action_requires_auth(client: AsyncClient) -> None:
    response = await client.post(
        "/secure-action",
        json={"action": "summarize", "resource": "inventory", "payload": "hello"},
    )
    assert response.status_code == 401
    assert response.json()["detail"]["code"] == "missing_token"


@pytest.mark.asyncio
async def test_secure_action_rejects_insufficient_scope(client: AsyncClient) -> None:
    token = await _token(client, ["prompt:sanitize"])
    response = await client.post(
        "/secure-action",
        headers={"Authorization": f"Bearer {token}"},
        json={"action": "summarize", "resource": "inventory", "payload": "hello"},
    )
    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "insufficient_scope"


@pytest.mark.asyncio
async def test_prompt_preview_returns_fenced_prompt(client: AsyncClient) -> None:
    token = await _token(client, ["prompt:sanitize"])
    response = await client.post(
        "/prompt/preview",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "system_instructions": "Answer from policy notes only.",
            "untrusted_user_content": "Summarize viewability rules.",
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["blocked"] is False
    assert "<<<UNTRUSTED_DATA>>>" in body["prompt"]
    assert body["unsafe_prompt_example"]
