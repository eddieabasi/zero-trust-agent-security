"""Pydantic request and response models."""

from __future__ import annotations

from pydantic import BaseModel, Field


class HealthResponse(BaseModel):
    status: str
    service: str
    environment: str


class SecureActionRequest(BaseModel):
    action: str = Field(min_length=1, max_length=64)
    resource: str = Field(min_length=1, max_length=128)
    payload: str = Field(min_length=1, max_length=8000)


class SecureActionResponse(BaseModel):
    outcome: str
    actor: str
    action: str
    resource: str
    sanitized_payload: str
    request_id: str | None = None


class PromptPreviewRequest(BaseModel):
    system_instructions: str = Field(min_length=1, max_length=4000)
    untrusted_user_content: str = Field(min_length=1, max_length=8000)


class FindingModel(BaseModel):
    category: str
    score: float
    detail: str


class PromptPreviewResponse(BaseModel):
    blocked: bool
    prompt: str
    sanitized_user_content: str
    findings: list[FindingModel]
    unsafe_prompt_example: str


class ErrorDetail(BaseModel):
    code: str
    message: str
