"""Normalized, provider-neutral data contracts for the gateway.

Values are validated and deep-frozen at construction: JSON objects become
read-only mappings and JSON arrays become tuples, so a contract never shares
mutable state with its caller. Errors name the field and a fixed reason only,
never the offending value.

JSON nesting is limited to MAX_JSON_DEPTH containers, and cyclic input is
rejected, so malformed input raises ContractError instead of RecursionError.
"""

from __future__ import annotations

import math
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from types import MappingProxyType

__all__ = [
    "AssistantMessage",
    "ContractError",
    "GatewayContext",
    "JsonValue",
    "MAX_JSON_DEPTH",
    "Message",
    "ModelResponse",
    "SystemMessage",
    "ToolCall",
    "ToolMessage",
    "UserMessage",
    "freeze_json",
    "to_plain",
]

MAX_JSON_DEPTH = 64
"""Maximum number of nested JSON objects/arrays accepted in one value."""

type JsonValue = (
    None | bool | int | float | str | tuple[JsonValue, ...] | Mapping[str, JsonValue]
)


class ContractError(ValueError):
    """Raised when a contract is built from invalid input."""

    def __init__(self, field_name: str, reason: str) -> None:
        super().__init__(f"{field_name}: {reason}")
        self.field_name = field_name
        self.reason = reason


def _require_identifier(value: object, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ContractError(field_name, "missing or empty identifier")
    return value


def _freeze_json(
    value: object, field_name: str, path: frozenset[int] = frozenset()
) -> JsonValue:
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ContractError(field_name, "non-finite number")
        return value
    if isinstance(value, (list, tuple)):
        inner = _enter_container(value, field_name, path)
        return tuple(_freeze_json(item, field_name, inner) for item in value)
    if isinstance(value, Mapping):
        return _freeze_object(value, field_name, path)
    raise ContractError(field_name, "not a JSON-native value")


def _freeze_object(
    value: object, field_name: str, path: frozenset[int] = frozenset()
) -> Mapping[str, JsonValue]:
    if not isinstance(value, Mapping):
        raise ContractError(field_name, "not a JSON object")
    inner = _enter_container(value, field_name, path)
    frozen: dict[str, JsonValue] = {}
    for key, item in value.items():
        if not isinstance(key, str):
            raise ContractError(field_name, "non-string object key")
        frozen[key] = _freeze_json(item, field_name, inner)
    return MappingProxyType(frozen)


def _enter_container(
    value: object, field_name: str, path: frozenset[int]
) -> frozenset[int]:
    """Return the container path extended by value, rejecting cycles and depth."""
    if id(value) in path:
        raise ContractError(field_name, "cyclic value")
    if len(path) >= MAX_JSON_DEPTH:
        raise ContractError(field_name, "nesting too deep")
    return path | {id(value)}


def freeze_json(value: object) -> JsonValue:
    """Return a validated, deep-frozen copy of a JSON value; raise ContractError."""
    return _freeze_json(value, "value")


def to_plain(value: JsonValue) -> object:
    """Return a fresh plain copy of a JSON value: mappings to dicts, tuples to lists.

    Use it on contract payloads such as ToolCall.arguments or ToolMessage.content
    before json.dumps or returning data to callers. Primitives are unchanged.
    The value is validated first, so depth and cycle limits apply here too.
    """
    return _thaw(_freeze_json(value, "value"))


def _thaw(value: JsonValue) -> object:
    if isinstance(value, Mapping):
        return {key: _thaw(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [_thaw(item) for item in value]
    return value


def _freeze_arguments(value: object, field_name: str) -> Mapping[str, JsonValue] | str:
    # A string is kept verbatim, valid JSON or not; the codec decides later.
    if isinstance(value, str):
        return value
    if isinstance(value, Mapping):
        return _freeze_object(value, field_name)
    raise ContractError(field_name, "not a JSON object or string")


def _optional_text(value: object, field_name: str) -> str | None:
    if value is not None and not isinstance(value, str):
        raise ContractError(field_name, "not text")
    return value


def _freeze_tool_calls(value: object, field_name: str) -> tuple[ToolCall, ...]:
    if isinstance(value, (str, bytes, Mapping)) or not isinstance(value, Iterable):
        raise ContractError(field_name, "not a sequence of tool calls")
    calls = tuple(value)
    if not all(isinstance(call, ToolCall) for call in calls):
        raise ContractError(field_name, "not a sequence of tool calls")
    return calls


@dataclass(frozen=True, slots=True)
class GatewayContext:
    """Scope of one gateway call; every identifier must be non-empty."""

    tenant_id: str
    session_id: str
    run_id: str

    def __post_init__(self) -> None:
        _require_identifier(self.tenant_id, "context.tenant_id")
        _require_identifier(self.session_id, "context.session_id")
        _require_identifier(self.run_id, "context.run_id")


@dataclass(frozen=True, slots=True)
class ToolCall:
    """A tool invocation requested by the model.

    arguments is a JSON object, or a string kept verbatim (valid JSON or not).
    """

    id: str
    name: str
    arguments: Mapping[str, JsonValue] | str

    def __post_init__(self) -> None:
        _require_identifier(self.id, "tool_call.id")
        _require_identifier(self.name, "tool_call.name")
        object.__setattr__(
            self, "arguments", _freeze_arguments(self.arguments, "tool_call.arguments")
        )


@dataclass(frozen=True, slots=True)
class SystemMessage:
    """Instructions set by the agent for the model."""

    content: str

    def __post_init__(self) -> None:
        if not isinstance(self.content, str):
            raise ContractError("system_message.content", "not text")


@dataclass(frozen=True, slots=True)
class UserMessage:
    """Text sent by the user."""

    content: str

    def __post_init__(self) -> None:
        if not isinstance(self.content, str):
            raise ContractError("user_message.content", "not text")


@dataclass(frozen=True, slots=True)
class AssistantMessage:
    """A model turn kept in history: optional text plus any tool calls."""

    content: str | None = None
    tool_calls: tuple[ToolCall, ...] = field(default=())

    def __post_init__(self) -> None:
        _optional_text(self.content, "assistant_message.content")
        object.__setattr__(
            self,
            "tool_calls",
            _freeze_tool_calls(self.tool_calls, "assistant_message.tool_calls"),
        )


@dataclass(frozen=True, slots=True)
class ToolMessage:
    """A tool result, linked to its ToolCall by tool_call_id."""

    tool_call_id: str
    content: JsonValue

    def __post_init__(self) -> None:
        _require_identifier(self.tool_call_id, "tool_message.tool_call_id")
        object.__setattr__(
            self, "content", _freeze_json(self.content, "tool_message.content")
        )


type Message = SystemMessage | UserMessage | AssistantMessage | ToolMessage


@dataclass(frozen=True, slots=True)
class ModelResponse:
    """What a model returns for one call: optional text plus any tool calls."""

    content: str | None = None
    tool_calls: tuple[ToolCall, ...] = field(default=())

    def __post_init__(self) -> None:
        _optional_text(self.content, "model_response.content")
        object.__setattr__(
            self,
            "tool_calls",
            _freeze_tool_calls(self.tool_calls, "model_response.tool_calls"),
        )
