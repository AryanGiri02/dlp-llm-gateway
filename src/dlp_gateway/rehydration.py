"""Strict rehydration of tool calls the model asked for.

ToolCallRehydrator replaces every placeholder in a ToolCall's arguments with
the real value from the injected TokenStore, looking only in the caller's
tenant + session scope. Arguments keep their outer type:

* a mapping comes back as a mapping, with strings (keys included) rehydrated
  recursively and every other JSON primitive kept as is;
* a valid JSON string is parsed, rehydrated and serialized back to a string;
* any other string is plain text, and its tokens are replaced in place.

Rehydrated arguments go to a real tool, so the rule is all or nothing: one
token that does not resolve in this scope, or bracketed text that looks like a
token but does not match the grammar (e.g. "[NAME_1]"), aborts the whole call
with RehydrationError. Nothing is guessed and no other scope is searched.
Replacement is a single pass, so a value that itself looks like a token is
never resolved again. Arguments without tokens are returned unchanged.

RehydrationError carries a fixed reason only, never values, tokens or ids.
"""

from __future__ import annotations

import json
import math
import re
from collections.abc import Callable, Mapping

from dlp_gateway.contracts import MAX_JSON_DEPTH, GatewayContext, ToolCall
from dlp_gateway.store import TOKEN_PATTERN, TokenScope, TokenStore

__all__ = ["RehydrationError", "ToolCallRehydrator"]

# Anything shaped like a placeholder; each match must also be a real token.
_TOKEN_LIKE = re.compile(r"\[[A-Za-z][A-Za-z_]*_[0-9]+(?:_[A-Za-z0-9]*)?\]")
_NOT_JSON = object()


class RehydrationError(Exception):
    """The tool call must not run; the reason is fixed text only."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class ToolCallRehydrator:
    """Restores real values in model tool calls from one scope of a store."""

    def __init__(self, store: TokenStore) -> None:
        if not isinstance(store, TokenStore):
            raise RehydrationError("invalid token store")
        self._store = store

    def rehydrate(self, call: ToolCall, scope: TokenScope | GatewayContext) -> ToolCall:
        """Return a new ToolCall with real values, or raise RehydrationError."""
        scope = _to_scope(scope)
        if not isinstance(call, ToolCall):
            raise RehydrationError("invalid tool call")
        arguments = call.arguments
        parsed = _parse_json(arguments) if isinstance(arguments, str) else arguments

        strings: list[str] = []
        if parsed is _NOT_JSON:
            strings.append(arguments)
        else:
            _rebuild(parsed, _collector(strings))
        tokens = _discover(strings)
        if not tokens:
            return _new_call(call, arguments)

        resolved = {token: self._resolve(scope, token) for token in tokens}

        def substitute(text: str) -> str:
            return TOKEN_PATTERN.sub(lambda match: resolved[match.group(0)], text)

        if parsed is _NOT_JSON:
            return _new_call(call, substitute(arguments))
        rebuilt = _rebuild(parsed, substitute)
        if isinstance(arguments, str):
            rebuilt = json.dumps(rebuilt, ensure_ascii=False, allow_nan=False)
        return _new_call(call, rebuilt)

    def _resolve(self, scope: TokenScope, token: str) -> str:
        try:
            value = self._store.resolve(scope, token)
        except Exception:
            raise RehydrationError("token store failure") from None
        if not isinstance(value, str):
            raise RehydrationError("unresolved token")
        return value


def _to_scope(scope: object) -> TokenScope:
    if isinstance(scope, TokenScope):
        return scope
    if isinstance(scope, GatewayContext):
        return TokenScope.from_context(scope)
    raise RehydrationError("missing token scope")


def _parse_json(text: str) -> object:
    def reject_constant(_: str) -> object:
        raise ValueError("non-finite number")

    try:
        return json.loads(text, parse_constant=reject_constant)
    except RecursionError:
        raise RehydrationError("nesting too deep") from None
    except ValueError:
        return _NOT_JSON


def _collector(strings: list[str]) -> Callable[[str], str]:
    def collect(text: str) -> str:
        strings.append(text)
        return text

    return collect


def _discover(strings: list[str]) -> tuple[str, ...]:
    """Return unique tokens in first-seen order; abort on token-like text."""
    found: dict[str, None] = {}
    for text in strings:
        for match in _TOKEN_LIKE.finditer(text):
            if not TOKEN_PATTERN.fullmatch(match.group(0)):
                raise RehydrationError("malformed token")
        for match in TOKEN_PATTERN.finditer(text):
            found.setdefault(match.group(0))
    return tuple(found)


def _rebuild(
    value: object,
    transform: Callable[[str], str],
    active: frozenset[int] = frozenset(),
) -> object:
    """Return a plain JSON copy with transform applied to every string."""
    if isinstance(value, str):
        return transform(value)
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise RehydrationError("not a JSON value")
        return value
    if not isinstance(value, (Mapping, list, tuple)):
        raise RehydrationError("not a JSON value")
    if id(value) in active:
        raise RehydrationError("cyclic value")
    if len(active) >= MAX_JSON_DEPTH:
        raise RehydrationError("nesting too deep")
    inner = active | {id(value)}
    if isinstance(value, Mapping):
        result: dict[str, object] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise RehydrationError("not a JSON value")
            new_key = transform(key)
            if new_key in result:
                raise RehydrationError("duplicate key after rehydration")
            result[new_key] = _rebuild(item, transform, inner)
        return result
    return [_rebuild(item, transform, inner) for item in value]


def _new_call(call: ToolCall, arguments: object) -> ToolCall:
    try:
        return ToolCall(id=call.id, name=call.name, arguments=arguments)
    except Exception:
        raise RehydrationError("invalid tool call") from None
