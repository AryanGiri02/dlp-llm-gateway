"""Scoped two-way token storage.

A scope is one tenant plus one session; run_id never partitions mappings, so
a token minted in one run resolves in later runs of the same session.

Placeholders look like "[NAME_1_K7P4D2]": category, a per-scope per-category
counter, and a random per-scope tag. The tag reveals nothing about the tenant
or session and is never reused by the same store, so a token from another
scope, or from a deleted scope, cannot resolve to a value in this one.

Values are matched exactly (no case folding or trimming). Errors carry fixed
reasons only, never tenant/session ids, values or tokens.
"""

from __future__ import annotations

import re
import secrets
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable

from dlp_gateway.contracts import GatewayContext

__all__ = [
    "InMemoryTokenStore",
    "KnownValueTokenStore",
    "TOKEN_PATTERN",
    "TokenScope",
    "TokenStore",
    "TokenStoreError",
    "find_tokens",
]

TAG_LENGTH = 6
_TAG_ALPHABET = "ABCDEFGHJKMNPQRSTVWXYZ23456789"  # no 0/O, 1/I/L, U
_TAG_PATTERN = re.compile(rf"[A-Z0-9]{{{TAG_LENGTH}}}")
# Categories have no digits so "[GOV_ID_12_K7P4D2]" parses one way only.
_CATEGORY_PATTERN = re.compile(r"[A-Z]+(?:_[A-Z]+)*")
TOKEN_PATTERN = re.compile(
    rf"\[(?P<category>[A-Z]+(?:_[A-Z]+)*)_(?P<counter>[1-9][0-9]*)"
    rf"_(?P<tag>[A-Z0-9]{{{TAG_LENGTH}}})\]"
)
"""The one placeholder grammar; search it to find tokens inside longer text."""
_MAX_TAG_ATTEMPTS = 16


class TokenStoreError(ValueError):
    """Invalid store input or state; the message is a fixed reason only."""


def find_tokens(text: str) -> tuple[str, ...]:
    """Return every placeholder literal in text, in order, repeats included."""
    if not isinstance(text, str):
        raise TokenStoreError("text: expected a string")
    return tuple(match.group(0) for match in TOKEN_PATTERN.finditer(text))


def _require_identifier(value: object, reason: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise TokenStoreError(reason)
    return value


@dataclass(frozen=True, slots=True)
class TokenScope:
    """Tenant plus session; the key every store operation is confined to."""

    tenant_id: str = field(repr=False)
    session_id: str = field(repr=False)

    def __post_init__(self) -> None:
        _require_identifier(self.tenant_id, "scope.tenant_id: missing or empty identifier")
        _require_identifier(self.session_id, "scope.session_id: missing or empty identifier")

    @classmethod
    def from_context(cls, context: GatewayContext) -> TokenScope:
        """Build the scope for a gateway call; run_id is deliberately dropped."""
        if not isinstance(context, GatewayContext):
            raise TokenStoreError("scope: expected a GatewayContext")
        return cls(tenant_id=context.tenant_id, session_id=context.session_id)


@runtime_checkable
class TokenStore(Protocol):
    """What gateway code needs from a token store."""

    def get_or_create(self, scope: TokenScope, category: str, value: str) -> str:
        """Return the scope's token for (category, value), minting one if new."""
        ...

    def resolve(self, scope: TokenScope, token: object) -> str | None:
        """Return the value behind a token of this scope, or None if unresolved."""
        ...

    def delete_scope(self, scope: TokenScope) -> None:
        """Forget every mapping of the scope; deleting twice is a no-op."""
        ...


@runtime_checkable
class KnownValueTokenStore(TokenStore, Protocol):
    """A TokenStore that can also list its scope's values; free text needs it.

    The gateway requires this only when a detector is given. Without one, any
    TokenStore (the V0 interface) is accepted.
    """

    def known_values(self, scope: TokenScope) -> tuple[tuple[str, str], ...]:
        """Return (category, value) pairs already tokenized in this scope only.

        A read-only snapshot in a stable order, used to find those exact values
        again in free text; it never includes tokens or other scopes' values.
        """
        ...


def _random_tag() -> str:
    return "".join(secrets.choice(_TAG_ALPHABET) for _ in range(TAG_LENGTH))


@dataclass(slots=True)
class _ScopeState:
    tag: str
    counters: dict[str, int] = field(default_factory=dict)
    token_by_value: dict[tuple[str, str], str] = field(default_factory=dict)
    value_by_token: dict[str, str] = field(default_factory=dict)


class InMemoryTokenStore:
    """Thread-safe, process-local TokenStore; nothing is persisted.

    tag_factory returns a candidate scope tag of TAG_LENGTH characters from
    A-Z and 0-9. It is injectable for deterministic tests; the default uses
    the secrets module. A candidate is rejected if malformed, already used by
    this store, or containing the scope's tenant or session id in any case.
    shortcut: used tags are kept for the store's lifetime so a deleted scope's
    tokens never resolve again; bound this set if stores become long-lived.
    """

    def __init__(self, tag_factory: Callable[[], str] = _random_tag) -> None:
        self._tag_factory = tag_factory
        self._lock = threading.Lock()
        self._scopes: dict[TokenScope, _ScopeState] = {}
        self._used_tags: set[str] = set()

    def get_or_create(self, scope: TokenScope, category: str, value: str) -> str:
        _check_scope(scope)
        if not isinstance(category, str) or not _CATEGORY_PATTERN.fullmatch(category):
            raise TokenStoreError("category: expected upper-case letters and underscores")
        if not isinstance(value, str) or not value:
            raise TokenStoreError("value: expected a non-empty string")
        with self._lock:
            state = self._scopes.get(scope)
            if state is None:
                state = _ScopeState(tag=self._new_tag(scope))
                self._scopes[scope] = state
            key = (category, value)
            token = state.token_by_value.get(key)
            if token is None:
                counter = state.counters.get(category, 0) + 1
                state.counters[category] = counter
                token = f"[{category}_{counter}_{state.tag}]"
                state.token_by_value[key] = token
                state.value_by_token[token] = value
            return token

    def resolve(self, scope: TokenScope, token: object) -> str | None:
        _check_scope(scope)
        if not isinstance(token, str) or not TOKEN_PATTERN.fullmatch(token):
            return None
        with self._lock:
            state = self._scopes.get(scope)
            return None if state is None else state.value_by_token.get(token)

    def delete_scope(self, scope: TokenScope) -> None:
        _check_scope(scope)
        with self._lock:
            self._scopes.pop(scope, None)

    def known_values(self, scope: TokenScope) -> tuple[tuple[str, str], ...]:
        _check_scope(scope)
        with self._lock:
            state = self._scopes.get(scope)
            return () if state is None else tuple(sorted(state.token_by_value))

    def _new_tag(self, scope: TokenScope) -> str:
        # Caller holds self._lock.
        for _ in range(_MAX_TAG_ATTEMPTS):
            tag = self._tag_factory()
            if (
                isinstance(tag, str)
                and _TAG_PATTERN.fullmatch(tag)
                and tag not in self._used_tags
                # Tags are upper-case, so compare ids case-insensitively.
                and scope.tenant_id.upper() not in tag
                and scope.session_id.upper() not in tag
            ):
                self._used_tags.add(tag)
                return tag
        raise TokenStoreError("scope tag: could not allocate a valid unique tag")


def _check_scope(scope: object) -> None:
    if not isinstance(scope, TokenScope):
        raise TokenStoreError("scope: expected a TokenScope")
