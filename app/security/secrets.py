"""Secret loading.

Local development reads named environment variables. GCP deployments read
Secret Manager. Callers receive secret values; they do not log them.
"""

from __future__ import annotations

import asyncio
import os
from typing import Any, Protocol


class SecretNotFoundError(LookupError):
    """Raised when a required secret is missing."""


class SecretProvider(Protocol):
    async def get_secret(self, name: str) -> str: ...

    def get_secret_sync(self, name: str) -> str: ...


class LocalSecretProvider:
    """Reads secrets from process environment variables. Development only."""

    async def get_secret(self, name: str) -> str:
        return self.get_secret_sync(name)

    def get_secret_sync(self, name: str) -> str:
        value = os.environ.get(name, "").strip()
        if not value:
            raise SecretNotFoundError(f"Secret {name} is not set")
        return value


class GcpSecretManagerProvider:
    """Reads the latest enabled version of a Secret Manager secret."""

    def __init__(self, project_id: str, client: Any | None = None) -> None:
        if not project_id:
            raise ValueError("GCP project id is required")
        self._project_id = project_id
        self._client = client

    def _get_client(self) -> Any:
        if self._client is None:
            from google.cloud import secretmanager

            self._client = secretmanager.SecretManagerServiceClient()
        return self._client

    def _resource_name(self, name: str) -> str:
        return f"projects/{self._project_id}/secrets/{name}/versions/latest"

    def get_secret_sync(self, name: str) -> str:
        response = self._get_client().access_secret_version(
            request={"name": self._resource_name(name)}
        )
        value = response.payload.data.decode("utf-8").strip()
        if not value:
            raise SecretNotFoundError(f"Secret {name} is empty")
        return value

    async def get_secret(self, name: str) -> str:
        return await asyncio.to_thread(self.get_secret_sync, name)


def build_secret_provider(provider_name: str, project_id: str | None) -> SecretProvider:
    normalized = provider_name.strip().lower()
    if normalized == "local":
        return LocalSecretProvider()
    if normalized == "gcp":
        if not project_id:
            raise ValueError("GCP_PROJECT_ID is required when SECRET_PROVIDER=gcp")
        return GcpSecretManagerProvider(project_id=project_id)
    raise ValueError(f"Unsupported secret provider: {provider_name}")
