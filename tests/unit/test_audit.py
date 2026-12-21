"""Structured audit logging tests."""

from __future__ import annotations

import json

from app.security.audit import REDACTED, AuditLogger, MemoryAuditSink


def test_audit_event_is_structured_and_redacts_secrets() -> None:
    sink = MemoryAuditSink()
    logger = AuditLogger(sink=sink)
    event = logger.record(
        actor="agent-demo",
        action="secure-action",
        resource="inventory-summary",
        outcome="success",
        request_id="req-1",
        details={
            "token": "super-secret-token",
            "authorization": "Bearer abc",
            "signing_key": "should-not-appear",
            "input_sha256": "abc123",
        },
    )
    assert event.event_id
    assert event.timestamp.endswith("Z")
    assert event.actor == "agent-demo"
    assert event.outcome == "success"
    assert event.details["token"] == REDACTED
    assert event.details["authorization"] == REDACTED
    assert event.details["signing_key"] == REDACTED
    assert event.details["input_sha256"] == "abc123"

    stored = sink.events[-1]
    payload = json.loads(stored.to_json())
    assert payload["action"] == "secure-action"
    assert "super-secret-token" not in stored.to_json()
    assert "should-not-appear" not in stored.to_json()


def test_denied_actions_are_recorded() -> None:
    sink = MemoryAuditSink()
    logger = AuditLogger(sink=sink)
    logger.record(
        actor="anonymous",
        action="secure-action",
        resource="inventory-summary",
        outcome="denied",
        request_id="req-2",
        details={"reason": "missing_token"},
    )
    assert sink.events[-1].outcome == "denied"
    assert sink.events[-1].actor == "anonymous"
