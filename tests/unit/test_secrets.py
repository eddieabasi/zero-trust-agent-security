"""Secret provider tests. No live GCP calls."""

from __future__ import annotations

import pytest

from app.security.secrets import (
    GcpSecretManagerProvider,
    LocalSecretProvider,
    SecretNotFoundError,
    build_secret_provider,
)


@pytest.mark.asyncio
async def test_local_provider_reads_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SERVICE_SIGNING_KEY", "ab" * 32)
    provider = LocalSecretProvider()
    value = await provider.get_secret("SERVICE_SIGNING_KEY")
    assert value == "ab" * 32


@pytest.mark.asyncio
async def test_local_provider_fails_when_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SERVICE_SIGNING_KEY", raising=False)
    provider = LocalSecretProvider()
    with pytest.raises(SecretNotFoundError):
        await provider.get_secret("SERVICE_SIGNING_KEY")


@pytest.mark.asyncio
async def test_gcp_provider_uses_injected_client() -> None:
    class FakeResponse:
        def __init__(self) -> None:
            self.payload = type("Payload", (), {"data": b"gcp-secret-value"})()

    class FakeClient:
        def __init__(self) -> None:
            self.requested: str | None = None

        def access_secret_version(self, request: dict[str, str]) -> FakeResponse:
            self.requested = request["name"]
            return FakeResponse()

    client = FakeClient()
    provider = GcpSecretManagerProvider(project_id="demo-project", client=client)
    value = await provider.get_secret("ztas-service-signing-key")
    assert value == "gcp-secret-value"
    assert client.requested == (
        "projects/demo-project/secrets/ztas-service-signing-key/versions/latest"
    )


def test_build_secret_provider_selects_local() -> None:
    provider = build_secret_provider(provider_name="local", project_id=None)
    assert isinstance(provider, LocalSecretProvider)


def test_gcp_provider_requires_project_id() -> None:
    with pytest.raises(ValueError):
        build_secret_provider(provider_name="gcp", project_id=None)
