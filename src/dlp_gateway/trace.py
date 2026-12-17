"""Trace recording of already-protected gateway data.

TraceRecorder builds one immutable TraceEvent from a payload the gateway has
already protected (placeholders, never raw values) plus its category counts,
and hands it to an injected TraceSink. It does not tokenize, rehydrate, call
a model or read a token store, so it cannot see raw values or token maps.

An event carries only run_id (for correlation), the phase, the protected
payload, read-only category counts and the number of unresolved placeholders.
It has no tenant or session id field.

When nothing was redacted and nothing was unresolved (F3, "nothing logged"),
no event is built for the sink and record() returns NOT_EMITTED. A sink
failure fails closed with TraceDeliveryError, so the caller must stop before
rehydrating or acting. Errors carry fixed reasons only; this module does no
logging.
"""

from __future__ import annotations

import re
import threading
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType
from typing import Protocol, runtime_checkable

from dlp_gateway.contracts import ContractError, JsonValue, freeze_json

__all__ = [
    "InMemoryTraceSink",
    "TraceDeliveryError",
    "TraceError",
    "TraceEvent",
    "TraceOutcome",
    "TracePhase",
    "TraceRecorder",
    "TraceSink",
]

# Same form as token categories (store.get_or_create), e.g. NAME, GOV_ID.
_CATEGORY = re.compile(r"[A-Z]+(?:_[A-Z]+)*")


class TraceError(ValueError):
    """A trace input is invalid; the message is a fixed reason only."""


class TraceDeliveryError(Exception):
    """The sink did not accept an event; the gateway must not continue."""


class TracePhase(Enum):
    """Which side of the model call an event describes."""

    MODEL_REQUEST = "model_request"  # protected messages sent to the model
    MODEL_RESPONSE = "model_response"  # model output, still tokenized


class TraceOutcome(Enum):
    """What record() did."""

    EMITTED = "emitted"
    NOT_EMITTED = "not_emitted"


def _is_count(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


@dataclass(frozen=True, slots=True)
class TraceEvent:
    """One protected, value-free trace record."""

    run_id: str
    phase: TracePhase
    payload: JsonValue
    category_counts: Mapping[str, int]
    unresolved_count: int = 0

    def __post_init__(self) -> None:
        if not isinstance(self.run_id, str) or not self.run_id.strip():
            raise TraceError("run_id: missing or empty identifier")
        if not isinstance(self.phase, TracePhase):
            raise TraceError("phase: unknown phase")
        try:
            payload = freeze_json(self.payload)
        except ContractError:
            raise TraceError("payload: not a valid JSON value") from None
        if not isinstance(self.category_counts, Mapping):
            raise TraceError("category_counts: expected a mapping")
        counts: dict[str, int] = {}
        for category, count in self.category_counts.items():
            if not isinstance(category, str) or not _CATEGORY.fullmatch(category):
                raise TraceError("category_counts: invalid category")
            if not _is_count(count) or count < 1:
                raise TraceError("category_counts: expected positive integer counts")
            counts[category] = count
        if not _is_count(self.unresolved_count) or self.unresolved_count < 0:
            raise TraceError("unresolved_count: expected a non-negative integer")
        object.__setattr__(self, "payload", payload)
        object.__setattr__(
            self, "category_counts", MappingProxyType(dict(sorted(counts.items())))
        )

    @property
    def has_findings(self) -> bool:
        """True when anything was redacted or left unresolved."""
        return bool(self.category_counts) or self.unresolved_count > 0


@runtime_checkable
class TraceSink(Protocol):
    """Where trace events go (an observability backend, a test list, ...)."""

    def emit(self, event: TraceEvent) -> None:
        """Store or forward one event; raise to signal a delivery failure."""
        ...


class InMemoryTraceSink:
    """Thread-safe list sink for tests and demos."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._events: list[TraceEvent] = []

    def emit(self, event: TraceEvent) -> None:
        if not isinstance(event, TraceEvent):
            raise TraceError("event: expected a TraceEvent")
        with self._lock:
            self._events.append(event)

    def events(self) -> tuple[TraceEvent, ...]:
        """Return the events emitted so far, oldest first."""
        with self._lock:
            return tuple(self._events)


class TraceRecorder:
    """Validates protected trace data and emits it to the injected sink."""

    def __init__(self, sink: TraceSink) -> None:
        if not isinstance(sink, TraceSink):
            raise TraceError("sink: expected a TraceSink")
        self._sink = sink

    def record(
        self,
        *,
        run_id: str,
        phase: TracePhase,
        payload: object,
        category_counts: Mapping[str, int],
        unresolved_count: int = 0,
    ) -> TraceOutcome:
        """Emit one event, or return NOT_EMITTED when there are no findings.

        payload must already be protected; this method does not redact it.
        Raises TraceError for invalid input and TraceDeliveryError if the sink
        fails.
        """
        event = TraceEvent(
            run_id=run_id,
            phase=phase,
            payload=payload,
            category_counts=category_counts,
            unresolved_count=unresolved_count,
        )
        if not event.has_findings:
            return TraceOutcome.NOT_EMITTED
        try:
            self._sink.emit(event)
        except Exception:
            raise TraceDeliveryError("trace sink failure") from None
        return TraceOutcome.EMITTED
