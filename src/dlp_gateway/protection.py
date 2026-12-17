"""Field-policy protection for structured, model-bound tool payloads.

MessageProtector walks one JSON object or array (a tool result or tool-call
arguments), asks the injected policy for a decision on every primitive leaf,
and builds a new frozen payload:

* ALLOW keeps the leaf as is, type included.
* STRIP deletes the object key, or drops the list element.
* TOKENIZE replaces a non-empty string with the store's placeholder. An empty
  string is kept and not counted; a non-string leaf fails closed.

Only primitive leaves get a decision. A rule that matches an object or array
fails closed, so a later nested field can never ride along under a container
rule. Every object or array, the root included, must sit at a known container
path (a strict prefix of a rule path), so an unknown key fails closed even when
its value is empty. The kind must match too: an array needs a known "[]" child
path and an object must not have one (a path configured as both fails closed).
An uncovered leaf, a non-JSON value, cyclic or too-deep input also fail closed.
Input is never mutated.

The whole payload is validated before the store is called, so a payload that
fails validation mints no tokens. A token-store failure during the second pass
may leave tokens minted earlier in that pass in the same scope.

ProtectionError carries a fixed reason and, at most, a config-defined field
path; never payload values, tokens or scope ids. Free text, model calls,
rehydration and tracing live elsewhere.
"""

from __future__ import annotations

import math
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Protocol, runtime_checkable

from dlp_gateway.contracts import MAX_JSON_DEPTH, JsonValue
from dlp_gateway.policy import (
    ARRAY_ITEM,
    Action,
    Decision,
    Direction,
    FieldPath,
    PolicyError,
)
from dlp_gateway.store import TokenScope, TokenStore

__all__ = [
    "FieldDecider",
    "MessageProtector",
    "ProtectionError",
    "ProtectionResult",
]


@runtime_checkable
class FieldDecider(Protocol):
    """What protection needs from a policy; FieldPolicy satisfies it."""

    def decide(self, tool: str, direction: Direction, path: FieldPath) -> Decision:
        """Return the decision for a path, or raise PolicyError if uncovered."""
        ...

    def is_container_path(self, tool: str, direction: Direction, path: FieldPath) -> bool:
        """Return True only if an object or array may appear at path."""
        ...


class ProtectionError(Exception):
    """Protection refused a payload; nothing from it may reach the model."""

    def __init__(self, reason: str, field_path: str | None = None) -> None:
        super().__init__(reason if field_path is None else f"{field_path}: {reason}")
        self.reason = reason
        self.field_path = field_path


@dataclass(frozen=True, slots=True)
class ProtectionResult:
    """Protected frozen payload plus how many leaves each category tokenized."""

    payload: JsonValue
    category_counts: Mapping[str, int]


_Tokenize = Callable[[str, str], str]


def _dry_run_tokenize(category: str, value: str) -> str:
    return ""


class MessageProtector:
    """Applies an injected policy and token store to structured payloads."""

    def __init__(self, policy: FieldDecider, store: TokenStore) -> None:
        if not isinstance(policy, FieldDecider):
            raise ProtectionError("invalid policy")
        if not isinstance(store, TokenStore):
            raise ProtectionError("invalid token store")
        self._policy = policy
        self._store = store

    def protect(
        self,
        payload: object,
        *,
        tool: str,
        direction: Direction,
        scope: TokenScope,
    ) -> ProtectionResult:
        """Return the protected payload, or raise ProtectionError."""
        if not isinstance(scope, TokenScope):
            raise ProtectionError("missing token scope")
        if not isinstance(tool, str) or not tool:
            raise ProtectionError("invalid tool name")
        if not isinstance(direction, Direction):
            raise ProtectionError("unknown direction")
        if not isinstance(payload, (Mapping, list, tuple)):
            raise ProtectionError("structured payload must be a JSON object or array")

        # Pass 1 checks everything without touching the store.
        _Walk(self._policy, tool, direction, _dry_run_tokenize).value(payload, ())

        def tokenize(category: str, value: str) -> str:
            try:
                token = self._store.get_or_create(scope, category, value)
            except Exception:
                raise ProtectionError("token store failure") from None
            if not isinstance(token, str) or not token:
                raise ProtectionError("token store failure")
            return token

        walk = _Walk(self._policy, tool, direction, tokenize)
        protected = walk.value(payload, ())
        counts = MappingProxyType(dict(sorted(walk.counts.items())))
        return ProtectionResult(payload=protected, category_counts=counts)


_STRIPPED = object()


class _Walk:
    """One traversal of one payload; collects category counts."""

    def __init__(
        self,
        policy: FieldDecider,
        tool: str,
        direction: Direction,
        tokenize: _Tokenize,
    ) -> None:
        self._policy = policy
        self._tool = tool
        self._direction = direction
        self._tokenize = tokenize
        self._active: set[int] = set()
        self.counts: dict[str, int] = {}

    def value(self, value: object, path: FieldPath) -> object:
        if isinstance(value, Mapping):
            return self._container(value, path, self._object)
        if isinstance(value, (list, tuple)):
            return self._container(value, path, self._array)
        if value is None or isinstance(value, (bool, int, str)):
            return self._leaf(value, path)
        if isinstance(value, float) and math.isfinite(value):
            return self._leaf(value, path)
        raise ProtectionError("not a JSON value")

    def _container(
        self, value: object, path: FieldPath, build: Callable[[object, FieldPath], object]
    ) -> object:
        if id(value) in self._active:
            raise ProtectionError("cyclic value")
        if len(self._active) >= MAX_JSON_DEPTH:
            raise ProtectionError("nesting too deep")
        if path and self._rule_exists(path):
            raise ProtectionError("policy rule targets a container", _dotted(path))
        if not self._is_container_path(path):
            raise ProtectionError("uncovered field")
        has_items = self._is_known(path + (ARRAY_ITEM,))
        if has_items != isinstance(value, (list, tuple)):
            raise ProtectionError("uncovered field")
        self._active.add(id(value))
        try:
            return build(value, path)
        finally:
            self._active.discard(id(value))

    def _object(self, value: Mapping[object, object], path: FieldPath) -> object:
        result: dict[str, object] = {}
        for key, item in value.items():
            if not isinstance(key, str) or key == ARRAY_ITEM:
                raise ProtectionError("invalid object key")
            protected = self.value(item, (*path, key))
            if protected is not _STRIPPED:
                result[key] = protected
        return MappingProxyType(result)

    def _array(self, value: list[object] | tuple[object, ...], path: FieldPath) -> object:
        item_path = (*path, ARRAY_ITEM)
        items = (self.value(item, item_path) for item in value)
        return tuple(item for item in items if item is not _STRIPPED)

    def _leaf(self, value: object, path: FieldPath) -> object:
        decision = self._decide(path)
        if decision.action is Action.ALLOW:
            return value
        if decision.action is Action.STRIP:
            return _STRIPPED
        if decision.action is Action.TOKENIZE and decision.category:
            if not isinstance(value, str):
                raise ProtectionError("tokenize field is not text", _dotted(path))
            if not value:
                return value
            token = self._tokenize(decision.category, value)
            self.counts[decision.category] = self.counts.get(decision.category, 0) + 1
            return token
        raise ProtectionError("invalid policy decision", _dotted(path))

    def _decide(self, path: FieldPath) -> Decision:
        if not path:
            raise ProtectionError("uncovered field")
        try:
            decision = self._policy.decide(self._tool, self._direction, path)
        except PolicyError:
            raise ProtectionError("uncovered field") from None
        except Exception:
            raise ProtectionError("policy failure") from None
        if not isinstance(decision, Decision):
            raise ProtectionError("invalid policy decision")
        return decision

    def _is_container_path(self, path: FieldPath) -> bool:
        try:
            known = self._policy.is_container_path(self._tool, self._direction, path)
        except Exception:
            raise ProtectionError("policy failure") from None
        return known is True

    def _is_known(self, path: FieldPath) -> bool:
        return self._rule_exists(path) or self._is_container_path(path)

    def _rule_exists(self, path: FieldPath) -> bool:
        # Queried only to refuse a rule on a container; never applied to one.
        try:
            self._policy.decide(self._tool, self._direction, path)
        except PolicyError:
            return False
        except Exception:
            raise ProtectionError("policy failure") from None
        return True


def _dotted(path: FieldPath) -> str:
    # Only called for paths the policy recognised, so the text is config-defined.
    return ".".join(path)
