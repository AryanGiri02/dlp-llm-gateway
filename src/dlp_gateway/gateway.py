"""The gateway wrapper: gateway(model_call, policy, store, trace_sink).

wrapped(messages, tools, ctx) has the same shape as model_call plus ctx, so an
agent swaps one for the other without knowing the gateway is there. One call:

1. Validate ctx (tenant_id, session_id, opaque run_id) and the messages.
2. Protect model-bound structured data with the field policy: every tool
   result (matched to its tool through tool_call_id) and every replayed
   assistant tool-call argument. System, user and assistant text pass
   unchanged in V0 (no free-text detector yet). Every message is validated
   in a dry pass first, so unknown or malformed structured data anywhere in
   the history fails closed before any token is minted or the model called.
3. Trace the protected request, then call model_call exactly once with the
   protected messages and a deep copy of the caller's tools.
4. Validate the response, count placeholders in its content that do not
   resolve in this scope, and trace the response while still tokenized.
5. Check every tool call against the policy's TOOL_INPUT contract (the tool
   contract is the allowlist): an unknown tool, an unknown or extra argument
   path, or non-JSON arguments reject the response before any token is
   resolved for it.
6. Only then rehydrate each tool call from the caller's tenant + session.
   One unresolved or malformed token rejects the response. Response content
   is returned unchanged (tokens stay literal; display rehydration is open).

Trace category counts are all placeholders per category in the traced
payload, unresolved ones included; unresolved_count is the number of content
placeholders that do not resolve in this scope. A no-PII call (F3) emits no
event and a token-only response still does. When protection changes nothing,
the caller's JSON text and message keys are passed through exactly.
No retries, no logging. Every failure is a GatewayError with a fixed reason
and the cause suppressed, so payload values, tokens, scope ids and provider
text never appear in it. Messages use plain dicts in the normalized shape:
{"role": "system"|"user", "content": str}; {"role": "assistant",
"content": str|None, "tool_calls": [{"id", "name", "arguments"}]};
{"role": "tool", "tool_call_id": str, "content": object or JSON text}.
A tool result must follow the assistant tool call it answers, and must be a
JSON object or array (or JSON text holding one); plain-text tool results fail
closed until a free-text detector exists.

Free text: pass detector= (V1, e.g. a CompositeDetector of PatternDetector
and PresidioDetector) to protect system, user and assistant content and
plain-text tool results. Structured data is validated first (recording the
values it will tokenize), then every text is analyzed: values already
tokenized in this scope, or about to be, are found as exact literals before
the detectors run, so a name seen once is caught again even when Presidio
misses it. Only when all text and structured data pass are tokens minted, so
a detector failure fails closed before the model or the trace. Existing
placeholders are kept, and the same value gets the same token in text and in
structured data. Structured fields whose policy rule is allow follow the
policy and are not scanned as free text. A plain-text tool result that starts
with "[" or "{" is treated as JSON and fails closed if it is not valid JSON
(for example "[error] ..."), even with a detector.
Without a detector (V0) free text is not scanned: raw PII typed there reaches
the model and, when the call has findings, the trace, and plain-text tool
results fail closed. V0 alone therefore does not meet F1 or AC7.
"""

from __future__ import annotations

import copy
import json
import re
from collections import Counter
from collections.abc import Callable, Mapping
from typing import Any

from dlp_gateway.contracts import (
    AssistantMessage,
    ContractError,
    GatewayContext,
    Message,
    ModelResponse,
    SystemMessage,
    ToolCall,
    ToolMessage,
    UserMessage,
    to_plain,
)
from dlp_gateway.detector import Detection, Detector
from dlp_gateway.free_text import FreeTextError, FreeTextProtector
from dlp_gateway.policy import Direction
from dlp_gateway.protection import FieldDecider, MessageProtector, ProtectionError
from dlp_gateway.rehydration import RehydrationError, ToolCallRehydrator
from dlp_gateway.store import TOKEN_PATTERN, TokenScope, TokenStore, find_tokens
from dlp_gateway.trace import (
    TraceDeliveryError,
    TraceError,
    TracePhase,
    TraceRecorder,
    TraceSink,
)

__all__ = ["GatewayError", "gateway"]

ModelCall = Callable[[list[dict[str, Any]], Any], Any]
Wrapped = Callable[[Any, Any, Any], dict[str, Any]]

# run_id goes into traces, so it must be an opaque id, never user text.
_RUN_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
_MESSAGE_KEYS = {
    "system": {"role", "content"},
    "user": {"role", "content"},
    "assistant": {"role", "content", "tool_calls"},
    "tool": {"role", "tool_call_id", "content"},
}
_TOOL_CALL_KEYS = {"id", "name", "arguments"}
_RESPONSE_KEYS = {"content", "tool_calls"}


class GatewayError(Exception):
    """The gateway refused the call; reason is fixed text only."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def gateway(
    model_call: ModelCall,
    policy: FieldDecider,
    store: TokenStore,
    trace_sink: TraceSink,
    *,
    detector: Detector | None = None,
) -> Wrapped:
    """Return wrapped(messages, tools, ctx), a drop-in for model_call.

    detector is optional and keyword-only, so the PDF's four positional
    arguments keep their meaning; without it, free text is not scanned (V0)
    and any TokenStore is accepted. With it, store must also be a
    KnownValueTokenStore; otherwise this raises the fixed "invalid gateway
    configuration" error before any call.
    """
    if not callable(model_call):
        raise GatewayError("invalid gateway configuration")
    try:
        free_text = None if detector is None else FreeTextProtector(detector, store)
        protector = MessageProtector(policy, store)
        rehydrator = ToolCallRehydrator(store)
        recorder = TraceRecorder(trace_sink)
    except Exception:
        raise GatewayError("invalid gateway configuration") from None

    def wrapped(messages: Any, tools: Any, ctx: Any) -> dict[str, Any]:
        context = _context(ctx)
        scope = TokenScope.from_context(context)
        history = _normalize_messages(messages)
        dry_store = _DryRunStore()
        call_validator = MessageProtector(policy, dry_store)
        keep_text = None if free_text is None else (lambda index, text: text)
        _protect_messages(history, call_validator, scope, keep_text)
        plans = _plan_free_text(history, free_text, scope, dry_store.planned)
        protect_text = None
        if plans is not None:
            def protect_text(index: int, text: str) -> str:
                return _apply_free_text(free_text, text, plans[index], scope)
        protected = _protect_messages(history, protector, scope, protect_text)
        try:
            tools_copy = copy.deepcopy(tools)
        except Exception:
            raise GatewayError("invalid tools") from None

        _record(recorder, context, TracePhase.MODEL_REQUEST, protected)
        try:
            raw_response = model_call(protected, tools_copy)
        except Exception:
            raise GatewayError("model call failure") from None
        response = _normalize_response(raw_response)
        unresolved = _unresolved_count(store, scope, response.content)
        _record(
            recorder, context, TracePhase.MODEL_RESPONSE, _plain_response(response), unresolved
        )

        for call in response.tool_calls:
            try:
                _protect_structured(
                    call.arguments, call_validator, scope, call.name, Direction.TOOL_INPUT,
                    "malformed tool call arguments",
                )
            except GatewayError as error:
                raise GatewayError(f"tool call rejected: {error.reason}") from None
        calls = []
        for call in response.tool_calls:
            try:
                calls.append(rehydrator.rehydrate(call, scope))
            except RehydrationError as error:
                raise GatewayError(f"tool call rejected: {error.reason}") from None
        return _plain_response(ModelResponse(content=response.content, tool_calls=tuple(calls)))

    return wrapped


class _DryRunStore:
    """Validation-pass store: mints nothing, records what would be tokenized."""

    def __init__(self) -> None:
        self.planned: list[tuple[str, str]] = []

    def get_or_create(self, scope: TokenScope, category: str, value: str) -> str:
        self.planned.append((category, value))
        return f"[{category}_1_DRYRUN]"

    def known_values(self, scope: TokenScope) -> tuple[tuple[str, str], ...]:
        return ()

    def resolve(self, scope: TokenScope, token: object) -> str | None:
        return None

    def delete_scope(self, scope: TokenScope) -> None:
        return None


def _context(ctx: object) -> GatewayContext:
    if isinstance(ctx, Mapping):
        try:
            ctx = GatewayContext(
                tenant_id=ctx.get("tenant_id"),
                session_id=ctx.get("session_id"),
                run_id=ctx.get("run_id"),
            )
        except ContractError:
            raise GatewayError("invalid context") from None
    if not isinstance(ctx, GatewayContext):
        raise GatewayError("invalid context")
    if not _RUN_ID.fullmatch(ctx.run_id):
        raise GatewayError("invalid run_id")
    return ctx


def _normalize_messages(messages: object) -> list[tuple[Message, frozenset[str] | None]]:
    """Return (message, caller keys) pairs; keys is None for contract objects."""
    if isinstance(messages, (str, bytes, Mapping)) or not isinstance(messages, (list, tuple)):
        raise GatewayError("invalid messages")
    try:
        return [
            (_message(item), frozenset(item) if isinstance(item, Mapping) else None)
            for item in messages
        ]
    except (ContractError, TypeError):
        raise GatewayError("malformed message") from None


def _message(item: object) -> Message:
    if isinstance(item, (SystemMessage, UserMessage, AssistantMessage, ToolMessage)):
        return item
    if not isinstance(item, Mapping) or item.get("role") not in _MESSAGE_KEYS:
        raise GatewayError("malformed message")
    role = item["role"]
    if not set(item) <= _MESSAGE_KEYS[role]:
        raise GatewayError("malformed message")
    if role == "system":
        return SystemMessage(content=item.get("content"))
    if role == "user":
        return UserMessage(content=item.get("content"))
    if role == "assistant":
        calls = item.get("tool_calls", [])
        if not isinstance(calls, (list, tuple)):
            raise GatewayError("malformed message")
        return AssistantMessage(
            content=item.get("content"), tool_calls=tuple(_tool_call(c) for c in calls)
        )
    return ToolMessage(tool_call_id=item.get("tool_call_id"), content=item.get("content"))


def _tool_call(item: object) -> ToolCall:
    if isinstance(item, ToolCall):
        return item
    if not isinstance(item, Mapping) or set(item) != _TOOL_CALL_KEYS:
        raise GatewayError("malformed tool call")
    return ToolCall(id=item["id"], name=item["name"], arguments=item["arguments"])


def _is_free_text_result(content: object) -> bool:
    # Text that looks like JSON must be structured; anything else is prose.
    return isinstance(content, str) and not content.lstrip().startswith(("{", "["))


def _free_texts(history: list[tuple[Message, frozenset[str] | None]]) -> list[tuple[int, str]]:
    texts = []
    for index, (item, _) in enumerate(history):
        if isinstance(item, (SystemMessage, UserMessage)):
            texts.append((index, item.content))
        elif isinstance(item, AssistantMessage):
            if item.content is not None:
                texts.append((index, item.content))
        elif _is_free_text_result(item.content):
            texts.append((index, item.content))
    return texts


def _plan_free_text(
    history: list[tuple[Message, frozenset[str] | None]],
    free_text: FreeTextProtector | None,
    scope: TokenScope,
    planned: list[tuple[str, str]],
) -> dict[int, tuple[Detection, ...]] | None:
    if free_text is None:
        return None
    plans = {}
    for index, text in _free_texts(history):
        try:
            plans[index] = free_text.plan(text, scope, planned)
        except FreeTextError as error:
            raise GatewayError(f"free-text protection failed: {error.reason}") from None
    return plans


def _apply_free_text(
    free_text: FreeTextProtector, text: str, spans: tuple[Detection, ...], scope: TokenScope
) -> str:
    try:
        return free_text.apply(text, spans, scope).text
    except FreeTextError as error:
        raise GatewayError(f"free-text protection failed: {error.reason}") from None


def _protect_messages(
    history: list[tuple[Message, frozenset[str] | None]],
    protector: MessageProtector,
    scope: TokenScope,
    protect_text: Callable[[int, str], str] | None = None,
) -> list[dict[str, Any]]:
    """Protect structured data; protect_text, when given, handles free text."""
    tool_names: dict[str, str] = {}
    protected: list[dict[str, Any]] = []
    for index, (item, keys) in enumerate(history):
        if isinstance(item, (SystemMessage, UserMessage)):
            role = "system" if isinstance(item, SystemMessage) else "user"
            content = item.content if protect_text is None else protect_text(index, item.content)
            protected.append({"role": role, "content": content})
        elif isinstance(item, AssistantMessage):
            calls = []
            for call in item.tool_calls:
                if call.id in tool_names:
                    raise GatewayError("duplicate tool call id")
                tool_names[call.id] = call.name
                arguments = _protect_structured(
                    call.arguments, protector, scope, call.name, Direction.TOOL_INPUT,
                    "malformed tool call arguments",
                )
                calls.append({"id": call.id, "name": call.name, "arguments": arguments})
            message: dict[str, Any] = {"role": "assistant"}
            if keys is None or "content" in keys:
                content = item.content
                if protect_text is not None and content is not None:
                    content = protect_text(index, content)
                message["content"] = content
            if (keys is None and calls) or (keys is not None and "tool_calls" in keys):
                message["tool_calls"] = calls
            protected.append(message)
        else:
            # A tool result names its call only by tool_call_id.
            tool = tool_names.get(item.tool_call_id)
            if tool is None:
                raise GatewayError("uncorrelated tool result")
            if protect_text is not None and _is_free_text_result(item.content):
                content = protect_text(index, item.content)
            else:
                content = _protect_structured(
                    item.content, protector, scope, tool, Direction.TOOL_RESULT,
                    "unstructured tool result",
                )
            protected.append({"role": "tool", "tool_call_id": item.tool_call_id, "content": content})
    return protected


def _protect_structured(
    value: object,
    protector: MessageProtector,
    scope: TokenScope,
    tool: str,
    direction: Direction,
    unstructured_reason: str,
) -> object:
    """Protect an object/array, or JSON text holding one (returned as text)."""
    as_text = isinstance(value, str)
    payload = _loads_structured(value, unstructured_reason) if as_text else value
    if not isinstance(payload, (Mapping, list, tuple)):
        raise GatewayError(unstructured_reason)
    try:
        result = protector.protect(payload, tool=tool, direction=direction, scope=scope)
    except ProtectionError as error:
        raise GatewayError(f"protection failed: {error.reason}") from None
    plain = to_plain(result.payload)
    if not as_text:
        return plain
    # Unchanged JSON text is passed through byte for byte (F3).
    return value if plain == payload else json.dumps(plain, ensure_ascii=False, allow_nan=False)


def _loads_structured(text: str, reason: str) -> object:
    def unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, item in pairs:
            if key in result:
                raise GatewayError(reason)
            result[key] = item
        return result

    def reject_constant(_: str) -> object:
        raise ValueError("non-finite number")

    try:
        return json.loads(text, object_pairs_hook=unique, parse_constant=reject_constant)
    except (ValueError, RecursionError):
        raise GatewayError(reason) from None


def _normalize_response(raw: object) -> ModelResponse:
    if isinstance(raw, ModelResponse):
        return raw
    if not isinstance(raw, Mapping) or not set(raw) <= _RESPONSE_KEYS:
        raise GatewayError("malformed model response")
    calls = raw.get("tool_calls", [])
    if calls is None:
        calls = []
    if not isinstance(calls, (list, tuple)):
        raise GatewayError("malformed model response")
    try:
        return ModelResponse(
            content=raw.get("content"), tool_calls=tuple(_tool_call(c) for c in calls)
        )
    except (ContractError, GatewayError, TypeError):
        raise GatewayError("malformed model response") from None


def _plain_response(response: ModelResponse) -> dict[str, Any]:
    return {
        "content": response.content,
        "tool_calls": [
            {
                "id": call.id,
                "name": call.name,
                "arguments": call.arguments if isinstance(call.arguments, str) else to_plain(call.arguments),
            }
            for call in response.tool_calls
        ],
    }


def _unresolved_count(store: TokenStore, scope: TokenScope, content: str | None) -> int:
    """Count content placeholders (with repeats) that do not resolve in scope."""
    unresolved = 0
    for token in find_tokens(content or ""):
        try:
            value = store.resolve(scope, token)
        except Exception:
            raise GatewayError("token store failure") from None
        if not isinstance(value, str):
            unresolved += 1
    return unresolved


def _record(
    recorder: TraceRecorder,
    context: GatewayContext,
    phase: TracePhase,
    payload: object,
    unresolved_count: int = 0,
) -> None:
    try:
        recorder.record(
            run_id=context.run_id,
            phase=phase,
            payload=payload,
            category_counts=_token_counts(payload),
            unresolved_count=unresolved_count,
        )
    except TraceDeliveryError:
        raise GatewayError("trace sink failure") from None
    except TraceError:
        raise GatewayError("trace rejected") from None


def _token_counts(value: object) -> dict[str, int]:
    counts: Counter[str] = Counter()
    for text in _strings(value):
        for token in find_tokens(text):
            counts[TOKEN_PATTERN.fullmatch(token).group("category")] += 1
    return dict(counts)


def _strings(value: object) -> list[str]:
    # Payloads here were already depth-checked by the contract types.
    if isinstance(value, str):
        return [value]
    if isinstance(value, Mapping):
        return [s for key, item in value.items() for s in (*_strings(key), *_strings(item))]
    if isinstance(value, (list, tuple)):
        return [s for item in value for s in _strings(item)]
    return []
