"""TokenStore adapter for a Redis-compatible server (Redis, Valkey).

The client is injected: any object with redis-py's hget, hsetnx, hincrby,
hgetall, hdel, delete and sadd methods (redis.Redis, or a test double).
redis-py is imported only by from_url, so the core package and its tests need
no dependency and no network.

Layout (prefix defaults to "dlpgw"; <ns> is a SHA-256 digest of the scope):
* <prefix>:s:<ns>:meta  hash: "scope" -> canonical scope, "tag" -> tag
* <prefix>:s:<ns>:v     hash: digest(ns, category, value) -> token
* <prefix>:s:<ns>:t     hash: token -> raw value
* <prefix>:c:<tag>      hash: "<CATEGORY>" -> counter (never deleted)
* <prefix>:tags         set of every tag ever issued (never reused)
Key names and hash fields hold digests, categories and tokens only; raw
values and scope ids appear only as hash values. Every read checks the stored
canonical scope (and the token's value and category for a value hit), so a
digest collision fails closed instead of mixing scopes or values.

Atomicity: an instance lock serializes callers in this process, so a single
instance gives the same guarantees as InMemoryTokenStore. Across instances
(processes), atomic HSETNX/HINCRBY/SADD decide every race:
* the scope tag is reserved with SADD (global uniqueness) and claimed with
  HSETNX; a loser adopts the winner's tag;
* a new token takes HINCRBY's counter, is written to the token hash first,
  then claimed with HSETNX on the value hash; a loser deletes its own token
  and returns the winner's. The same value therefore always gets one token,
  and a lost race leaves a harmless gap in that category's counter.
* delete_scope removes only the scope keys. A tag is never reused and its
  counter only grows, so every token string is minted at most once: a write
  racing a delete cannot re-bind an old placeholder to another value.
No TTL yet. The adapter never logs and never retries a command; any client,
reply or decoding failure raises a fixed-text TokenStoreError from None, so no
URL, host, password, command, key, token or value is exposed.
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
from collections.abc import Callable

from dlp_gateway.store import (
    _CATEGORY_PATTERN,
    _MAX_TAG_ATTEMPTS,
    _TAG_PATTERN,
    TOKEN_PATTERN,
    TokenScope,
    TokenStoreError,
    _check_scope,
    _random_tag,
)

__all__ = ["RedisTokenStore"]

CLIENT_METHODS = ("hget", "hsetnx", "hincrby", "hgetall", "hdel", "delete", "sadd")
_PREFIX = re.compile(r"[a-z][a-z0-9_-]{0,31}")
_UNAVAILABLE = "token store unavailable"
_BAD_REPLY = "token store: unexpected reply"
_INTEGRITY = "token store integrity check failed"


def _digest(domain: str, *parts: str) -> str:
    """SHA-256 over a domain label and length-unambiguous JSON parts."""
    payload = json.dumps([domain, *parts], ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _canonical(scope: TokenScope) -> str:
    return json.dumps([scope.tenant_id, scope.session_id], ensure_ascii=False, separators=(",", ":"))


def _text(reply: object) -> str | None:
    """Decode a bulk-string reply (bytes, or str with decode_responses=True)."""
    if reply is None:
        return None
    if isinstance(reply, bytes):
        try:
            return reply.decode("utf-8")
        except UnicodeDecodeError:
            raise TokenStoreError(_BAD_REPLY) from None
    if isinstance(reply, str):
        return reply
    raise TokenStoreError(_BAD_REPLY)


def _integer(reply: object) -> int:
    if isinstance(reply, int) and not isinstance(reply, bool):
        return reply
    raise TokenStoreError(_BAD_REPLY)


class RedisTokenStore:
    """Tenant + session scoped token store on a Redis-compatible server."""

    def __init__(
        self,
        client: object,
        *,
        key_prefix: str = "dlpgw",
        tag_factory: Callable[[], str] = _random_tag,
    ) -> None:
        if not all(callable(getattr(client, name, None)) for name in CLIENT_METHODS):
            raise TokenStoreError("redis store: invalid client")
        if not isinstance(key_prefix, str) or not _PREFIX.fullmatch(key_prefix):
            raise TokenStoreError("redis store: invalid key prefix")
        if not callable(tag_factory):
            raise TokenStoreError("redis store: invalid tag factory")
        self._client = client
        self._prefix = key_prefix
        self._tag_factory = tag_factory
        self._lock = threading.Lock()

    def __repr__(self) -> str:
        return "RedisTokenStore()"

    @classmethod
    def from_url(cls, url: str, **options: object) -> RedisTokenStore:
        """Build a store on redis.Redis.from_url; needs the optional redis extra.

        No connection is opened here; the first command connects. The URL (and
        any password in it) is passed to redis-py and never kept or shown.
        """
        try:
            import redis
        except ImportError:
            raise TokenStoreError("redis store unavailable: install the redis extra") from None
        if not isinstance(url, str) or not url:
            raise TokenStoreError("redis store: invalid url")
        try:
            client = redis.Redis.from_url(url, decode_responses=False)
        except Exception:
            raise TokenStoreError("redis store: invalid url") from None
        return cls(client, **options)

    # TokenStore protocol -------------------------------------------------

    def get_or_create(self, scope: TokenScope, category: str, value: str) -> str:
        _check_scope(scope)
        if not isinstance(category, str) or not _CATEGORY_PATTERN.fullmatch(category):
            raise TokenStoreError("category: expected upper-case letters and underscores")
        if not isinstance(value, str) or not value:
            raise TokenStoreError("value: expected a non-empty string")
        with self._lock:
            keys = self._keys(scope)
            self._claim_scope(scope, keys)
            tag = self._tag(scope, keys)
            field = _digest("value", keys["ns"], category, value)
            existing = _text(self._call("hget", keys["v"], field))
            if existing is not None:
                return self._verified(keys, existing, category, value)
            # Counters live per tag, outside the deletable scope keys, so a writer
            # that read the tag before a delete_scope can only mint an unused token.
            counter = _integer(self._call("hincrby", f"{self._prefix}:c:{tag}", category, 1))
            if counter < 1:
                raise TokenStoreError(_BAD_REPLY)
            token = f"[{category}_{counter}_{tag}]"
            # Token -> value first, so any reader that finds the value claim
            # below can already resolve the token.
            if _integer(self._call("hsetnx", keys["t"], token, value)) != 1:
                raise TokenStoreError(_INTEGRITY)
            if _integer(self._call("hsetnx", keys["v"], field, token)) == 1:
                return token
            # Another instance claimed this value first: drop our token, use theirs.
            self._call("hdel", keys["t"], token)
            winner = _text(self._call("hget", keys["v"], field))
            if winner is None:
                raise TokenStoreError(_INTEGRITY)
            return self._verified(keys, winner, category, value)

    def resolve(self, scope: TokenScope, token: object) -> str | None:
        _check_scope(scope)
        if not isinstance(token, str) or not TOKEN_PATTERN.fullmatch(token):
            return None
        with self._lock:
            keys = self._keys(scope)
            if not self._scope_exists(scope, keys):
                return None
            return _text(self._call("hget", keys["t"], token))

    def delete_scope(self, scope: TokenScope) -> None:
        _check_scope(scope)
        with self._lock:
            keys = self._keys(scope)
            # Refuse to delete another scope's data on a namespace collision.
            self._scope_exists(scope, keys)
            self._call("delete", keys["meta"], keys["v"], keys["t"])

    def known_values(self, scope: TokenScope) -> tuple[tuple[str, str], ...]:
        _check_scope(scope)
        with self._lock:
            keys = self._keys(scope)
            if not self._scope_exists(scope, keys):
                return ()
            reply = self._call("hgetall", keys["t"])
            if not isinstance(reply, dict):
                raise TokenStoreError(_BAD_REPLY)
            pairs = set()
            for raw_token, raw_value in reply.items():
                match = TOKEN_PATTERN.fullmatch(_text(raw_token) or "")
                value = _text(raw_value)
                if match is None or not value:
                    raise TokenStoreError(_BAD_REPLY)
                pairs.add((match.group("category"), value))
            return tuple(sorted(pairs))

    # Internals -----------------------------------------------------------

    def _call(self, name: str, *args: object) -> object:
        try:
            return getattr(self._client, name)(*args)
        except Exception:
            raise TokenStoreError(_UNAVAILABLE) from None

    def _keys(self, scope: TokenScope) -> dict[str, str]:
        ns = _digest("scope", scope.tenant_id, scope.session_id)
        base = f"{self._prefix}:s:{ns}"
        return {"ns": ns, "meta": f"{base}:meta", "v": f"{base}:v", "t": f"{base}:t"}

    def _scope_exists(self, scope: TokenScope, keys: dict[str, str]) -> bool:
        stored = _text(self._call("hget", keys["meta"], "scope"))
        if stored is None:
            return False
        if stored != _canonical(scope):
            raise TokenStoreError(_INTEGRITY)
        return True

    def _claim_scope(self, scope: TokenScope, keys: dict[str, str]) -> None:
        if _integer(self._call("hsetnx", keys["meta"], "scope", _canonical(scope))) == 0:
            self._scope_exists(scope, keys)

    def _tag(self, scope: TokenScope, keys: dict[str, str]) -> str:
        existing = _text(self._call("hget", keys["meta"], "tag"))
        if existing is not None:
            return self._checked_tag(existing)
        for _ in range(_MAX_TAG_ATTEMPTS):
            candidate = self._tag_factory()
            if not (
                isinstance(candidate, str)
                and _TAG_PATTERN.fullmatch(candidate)
                # Tags are upper-case, so compare ids case-insensitively.
                and scope.tenant_id.upper() not in candidate
                and scope.session_id.upper() not in candidate
            ):
                continue
            if _integer(self._call("sadd", f"{self._prefix}:tags", candidate)) != 1:
                continue  # issued before, to some scope: never reuse
            if _integer(self._call("hsetnx", keys["meta"], "tag", candidate)) == 1:
                return candidate
            winner = _text(self._call("hget", keys["meta"], "tag"))
            if winner is None:
                raise TokenStoreError(_INTEGRITY)
            return self._checked_tag(winner)
        raise TokenStoreError("scope tag: could not allocate a valid unique tag")

    def _checked_tag(self, tag: str) -> str:
        if not _TAG_PATTERN.fullmatch(tag):
            raise TokenStoreError(_INTEGRITY)
        return tag

    def _verified(self, keys: dict[str, str], token: str, category: str, value: str) -> str:
        """Return a value-hash hit only if its token really maps back to value."""
        match = TOKEN_PATTERN.fullmatch(token)
        if match is None or match.group("category") != category:
            raise TokenStoreError(_INTEGRITY)
        if _text(self._call("hget", keys["t"], token)) != value:
            raise TokenStoreError(_INTEGRITY)
        return token
