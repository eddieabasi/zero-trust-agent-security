"""FastAPI application factory."""

from __future__ import annotations

import logging

from fastapi import FastAPI

from app.api.secure import router
from app.config import Settings, get_settings
from app.middleware.request_context import RequestContextMiddleware
from app.security.audit import AuditLogger, FanoutAuditSink, LoggingAuditSink, MemoryAuditSink
from app.security.auth import AuthService
from app.security.crypto import CryptoService
from app.security.sanitization import Sanitizer
from app.security.secrets import build_secret_provider


def _load_signing_key(settings: Settings) -> str:
    provider = build_secret_provider(settings.secret_provider, settings.gcp_project_id)
    secret_name = (
        settings.local_signing_key_env
        if settings.secret_provider == "local"
        else settings.service_signing_key_secret
    )
    return provider.get_secret_sync(secret_name)


def create_app(settings: Settings | None = None) -> FastAPI:
    resolved = settings or get_settings()
    logging.basicConfig(level=resolved.log_level)
    crypto = CryptoService.from_secret_material(_load_signing_key(resolved))
    memory_sink = MemoryAuditSink()
    audit = AuditLogger(sink=FanoutAuditSink([memory_sink, LoggingAuditSink()]))

    application = FastAPI(
        title="Zero-Trust Agent Security Framework",
        version="0.1.0",
        docs_url="/docs",
        redoc_url=None,
    )
    application.add_middleware(RequestContextMiddleware)
    application.include_router(router)
    application.state.settings = resolved
    application.state.crypto = crypto
    application.state.auth = AuthService(
        crypto=crypto,
        audience=resolved.token_audience,
        ttl_seconds=resolved.token_ttl_seconds,
    )
    application.state.sanitizer = Sanitizer(
        max_input_chars=resolved.max_input_chars,
        block_threshold=resolved.sanitization_block_threshold,
    )
    application.state.audit = audit
    application.state.audit_sink = memory_sink
    application.state.key_fingerprint = crypto.key_fingerprint()
    return application


# Load with the factory so startup fails closed if the signing secret is missing:
# uvicorn app.main:create_app --factory
