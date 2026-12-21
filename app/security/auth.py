"""Service-to-service identity checks.

Tokens are compact, audience-bound, and verified through CryptoService.
Authentication fails closed: missing, malformed, expired, or under-scoped
credentials are rejected.
"""

from __future__ import annotations

import base64
import json
import secrets
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from app.security.crypto import CryptoService


class AuthError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class Identity:
    subject: str
    scopes: tuple[str, ...]
    token_id: str
    audience: str


def _b64encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64decode(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value + padding)


class AuthService:
    def __init__(
        self,
        crypto: CryptoService,
        audience: str,
        ttl_seconds: int = 300,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._crypto = crypto
        self._audience = audience
        self._ttl_seconds = ttl_seconds
        self._clock = clock or time.time

    def issue_token(self, subject: str, scopes: Sequence[str]) -> str:
        now = int(self._clock())
        payload = {
            "aud": self._audience,
            "exp": now + self._ttl_seconds,
            "iat": now,
            "jti": secrets.token_hex(8),
            "scp": list(scopes),
            "sub": subject,
        }
        encoded = _b64encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
        signature = self._crypto.sign(encoded.encode("ascii"))
        return f"v1.{encoded}.{signature}"

    def authenticate_header(self, authorization: str | None, required_scope: str) -> Identity:
        if authorization is None or not authorization.strip():
            raise AuthError("missing_token", "Authorization header is required")
        scheme, _, remainder = authorization.partition(" ")
        if scheme.lower() != "bearer" or not remainder.strip():
            raise AuthError("invalid_scheme", "Authorization scheme must be Bearer")
        return self.authenticate(remainder.strip(), required_scope=required_scope)

    def authenticate(self, token: str, required_scope: str) -> Identity:
        if not token:
            raise AuthError("missing_token", "Bearer token is required")
        parts = token.split(".")
        if len(parts) != 3 or parts[0] != "v1":
            raise AuthError("invalid_token", "Token format is invalid")
        _, encoded, signature = parts
        if not self._crypto.verify(encoded.encode("ascii"), signature):
            raise AuthError("invalid_token", "Token signature is invalid")
        try:
            payload = json.loads(_b64decode(encoded).decode("utf-8"))
        except (ValueError, json.JSONDecodeError) as exc:
            raise AuthError("invalid_token", "Token payload is invalid") from exc

        if payload.get("aud") != self._audience:
            raise AuthError("invalid_audience", "Token audience does not match this service")

        try:
            expires_at = int(payload["exp"])
            subject = str(payload["sub"])
            token_id = str(payload["jti"])
            scopes = tuple(str(scope) for scope in payload["scp"])
        except (KeyError, TypeError, ValueError) as exc:
            raise AuthError("invalid_token", "Token claims are incomplete") from exc

        if int(self._clock()) >= expires_at:
            raise AuthError("expired_token", "Token has expired")
        if required_scope not in scopes:
            raise AuthError("insufficient_scope", "Token does not grant the required scope")
        if not subject or not token_id:
            raise AuthError("invalid_token", "Token identity is incomplete")
        return Identity(
            subject=subject,
            scopes=scopes,
            token_id=token_id,
            audience=self._audience,
        )
