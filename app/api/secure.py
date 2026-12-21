"""Protected demonstration endpoints."""

from __future__ import annotations

import hashlib

from fastapi import APIRouter, Header, HTTPException, Request

from app.models.schemas import (
    FindingModel,
    HealthResponse,
    PromptPreviewRequest,
    PromptPreviewResponse,
    SecureActionRequest,
    SecureActionResponse,
)
from app.security.auth import AuthError, Identity
from app.security.sanitization import SanitizationDecision, build_model_prompt, unsafe_concatenate_prompt

router = APIRouter()


def _request_id(request: Request) -> str | None:
    return getattr(request.state, "request_id", None)


def _authenticate(request: Request, authorization: str | None, scope: str) -> Identity:
    try:
        return request.app.state.auth.authenticate_header(authorization, required_scope=scope)
    except AuthError as exc:
        request.app.state.audit.record(
            actor="anonymous",
            action=scope,
            resource=request.url.path,
            outcome="denied",
            request_id=_request_id(request),
            details={"reason": exc.code},
        )
        status = 403 if exc.code == "insufficient_scope" else 401
        raise HTTPException(status_code=status, detail={"code": exc.code, "message": exc.message}) from exc


@router.get("/health", response_model=HealthResponse)
async def health(request: Request) -> HealthResponse:
    settings = request.app.state.settings
    return HealthResponse(status="ok", service="zero-trust-agent-security", environment=settings.app_env)


@router.post("/secure-action", response_model=SecureActionResponse)
async def secure_action(
    body: SecureActionRequest,
    request: Request,
    authorization: str | None = Header(default=None),
) -> SecureActionResponse:
    identity = _authenticate(request, authorization, "secure-action:execute")
    result = request.app.state.sanitizer.inspect(body.payload)
    payload_hash = hashlib.sha256(body.payload.encode("utf-8")).hexdigest()
    if result.decision is SanitizationDecision.BLOCK:
        request.app.state.audit.record(
            actor=identity.subject,
            action="secure-action",
            resource=body.resource,
            outcome="denied",
            request_id=_request_id(request),
            details={
                "reason": "input_rejected",
                "categories": [finding.category for finding in result.findings],
                "input_sha256": payload_hash,
                "requested_action": body.action,
            },
        )
        raise HTTPException(
            status_code=400,
            detail={"code": "input_rejected", "message": "Untrusted input failed sanitization"},
        )

    request.app.state.audit.record(
        actor=identity.subject,
        action="secure-action",
        resource=body.resource,
        outcome="success",
        request_id=_request_id(request),
        details={
            "input_sha256": payload_hash,
            "requested_action": body.action,
            "risk_score": result.risk_score,
        },
    )
    return SecureActionResponse(
        outcome="accepted",
        actor=identity.subject,
        action=body.action,
        resource=body.resource,
        sanitized_payload=result.sanitized_text,
        request_id=_request_id(request),
    )


@router.post("/prompt/preview", response_model=PromptPreviewResponse)
async def prompt_preview(
    body: PromptPreviewRequest,
    request: Request,
    authorization: str | None = Header(default=None),
) -> PromptPreviewResponse:
    identity = _authenticate(request, authorization, "prompt:sanitize")
    built = build_model_prompt(
        system_instructions=body.system_instructions,
        untrusted_user_content=body.untrusted_user_content,
        sanitizer=request.app.state.sanitizer,
    )
    request.app.state.audit.record(
        actor=identity.subject,
        action="prompt-preview",
        resource="model-prompt",
        outcome="denied" if built.blocked else "success",
        request_id=_request_id(request),
        details={
            "reason": "input_rejected" if built.blocked else "prompt_built",
            "categories": [finding.category for finding in built.findings],
        },
    )
    return PromptPreviewResponse(
        blocked=built.blocked,
        prompt=built.prompt,
        sanitized_user_content=built.sanitized_user_content,
        findings=[
            FindingModel(category=finding.category, score=finding.score, detail=finding.detail)
            for finding in built.findings
        ],
        unsafe_prompt_example=unsafe_concatenate_prompt(
            system_instructions=body.system_instructions,
            untrusted_user_content=body.untrusted_user_content,
        ),
    )
