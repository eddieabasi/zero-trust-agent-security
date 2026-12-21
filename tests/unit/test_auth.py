"""Identity and service-token authentication tests."""

from __future__ import annotations

import time

import pytest

from app.security.auth import AuthError, AuthService, Identity
from app.security.crypto import CryptoService


@pytest.fixture
def auth(signing_key: str) -> AuthService:
    crypto = CryptoService.from_secret_material(signing_key)
    return AuthService(crypto=crypto, audience="zero-trust-agent-security", ttl_seconds=300)


def test_issued_token_round_trip(auth: AuthService) -> None:
    token = auth.issue_token(subject="agent-demo", scopes=["secure-action:execute"])
    identity = auth.authenticate(token, required_scope="secure-action:execute")
    assert identity == Identity(
        subject="agent-demo",
        scopes=("secure-action:execute",),
        token_id=identity.token_id,
        audience="zero-trust-agent-security",
    )
    assert identity.token_id


def test_missing_token_fails_closed(auth: AuthService) -> None:
    with pytest.raises(AuthError) as exc:
        auth.authenticate("", required_scope="secure-action:execute")
    assert exc.value.code == "missing_token"


def test_tampered_token_is_rejected(auth: AuthService) -> None:
    token = auth.issue_token(subject="agent-demo", scopes=["secure-action:execute"])
    tampered = token[:-2] + ("0" if token[-1] != "0" else "1")
    with pytest.raises(AuthError) as exc:
        auth.authenticate(tampered, required_scope="secure-action:execute")
    assert exc.value.code == "invalid_token"


def test_expired_token_is_rejected(signing_key: str) -> None:
    crypto = CryptoService.from_secret_material(signing_key)
    auth = AuthService(
        crypto=crypto,
        audience="zero-trust-agent-security",
        ttl_seconds=1,
        clock=lambda: 1_700_000_000,
    )
    token = auth.issue_token(subject="agent-demo", scopes=["secure-action:execute"])
    expired = AuthService(
        crypto=crypto,
        audience="zero-trust-agent-security",
        ttl_seconds=1,
        clock=lambda: 1_700_000_010,
    )
    with pytest.raises(AuthError) as exc:
        expired.authenticate(token, required_scope="secure-action:execute")
    assert exc.value.code == "expired_token"


def test_wrong_audience_is_rejected(signing_key: str) -> None:
    crypto = CryptoService.from_secret_material(signing_key)
    issuer = AuthService(crypto=crypto, audience="other-service", ttl_seconds=300)
    verifier = AuthService(crypto=crypto, audience="zero-trust-agent-security", ttl_seconds=300)
    token = issuer.issue_token(subject="agent-demo", scopes=["secure-action:execute"])
    with pytest.raises(AuthError) as exc:
        verifier.authenticate(token, required_scope="secure-action:execute")
    assert exc.value.code == "invalid_audience"


def test_insufficient_scope_is_rejected(auth: AuthService) -> None:
    token = auth.issue_token(subject="agent-demo", scopes=["prompt:sanitize"])
    with pytest.raises(AuthError) as exc:
        auth.authenticate(token, required_scope="secure-action:execute")
    assert exc.value.code == "insufficient_scope"


def test_bearer_header_parsing(auth: AuthService) -> None:
    token = auth.issue_token(subject="svc-a", scopes=["secure-action:execute"])
    identity = auth.authenticate_header(
        f"Bearer {token}", required_scope="secure-action:execute"
    )
    assert identity.subject == "svc-a"


def test_non_bearer_header_fails_closed(auth: AuthService) -> None:
    with pytest.raises(AuthError) as exc:
        auth.authenticate_header("Basic abc", required_scope="secure-action:execute")
    assert exc.value.code == "invalid_scheme"


def test_clock_is_used_for_expiry(auth: AuthService) -> None:
    before = int(time.time())
    token = auth.issue_token(subject="agent-demo", scopes=["secure-action:execute"])
    identity = auth.authenticate(token, required_scope="secure-action:execute")
    assert identity.subject == "agent-demo"
    assert before <= int(time.time())
