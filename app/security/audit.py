"""Structured audit logging for sensitive actions.

Events are JSON objects written to a sink. Secret-bearing fields are redacted
before the event is stored or emitted.
"""

from __future__ import annotations

import json
import logging
import uuid
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any, Protocol


REDACTED = "[REDACTED]"
_SENSITIVE_MARKERS = (
    "authorization",
    "password",
    "secret",
    "signing_key",
    "token",
    "api_key",
    "credential",
)


def _is_sensitive(key: str) -> bool:
    lowered = key.lower()
    return any(marker in lowered for marker in _SENSITIVE_MARKERS)


def redact(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            key: REDACTED if _is_sensitive(str(key)) else redact(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [redact(item) for item in value]
    return value


@dataclass(frozen=True)
class AuditEvent:
    event_id: str
    timestamp: str
    actor: str
    action: str
    resource: str
    outcome: str
    request_id: str | None
    details: dict[str, Any] = field(default_factory=dict)

    def to_json(self) -> str:
        return json.dumps(asdict(self), separators=(",", ":"), sort_keys=True)


class AuditSink(Protocol):
    def write(self, event: AuditEvent) -> None: ...


class MemoryAuditSink:
    def __init__(self) -> None:
        self.events: list[AuditEvent] = []

    def write(self, event: AuditEvent) -> None:
        self.events.append(event)


class LoggingAuditSink:
    def __init__(self, logger: logging.Logger | None = None) -> None:
        self._logger = logger or logging.getLogger("ztas.audit")

    def write(self, event: AuditEvent) -> None:
        self._logger.info(event.to_json())


class FanoutAuditSink:
    def __init__(self, sinks: list[AuditSink]) -> None:
        self._sinks = sinks

    def write(self, event: AuditEvent) -> None:
        for sink in self._sinks:
            sink.write(event)


class AuditLogger:
    def __init__(self, sink: AuditSink) -> None:
        self._sink = sink

    def record(
        self,
        *,
        actor: str,
        action: str,
        resource: str,
        outcome: str,
        request_id: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> AuditEvent:
        event = AuditEvent(
            event_id=uuid.uuid4().hex,
            timestamp=datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
            actor=actor,
            action=action,
            resource=resource,
            outcome=outcome,
            request_id=request_id,
            details=redact(details or {}),
        )
        self._sink.write(event)
        return event
