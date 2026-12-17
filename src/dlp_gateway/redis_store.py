"""TokenStore adapter for a Redis-compatible server (Redis, Valkey).

The client is injected: any object with redis-py's hget, hincrby, hdel,
delete, sadd and pipeline methods (redis.Redis, or a test double); the
transaction pipeline must offer hget, hsetnx, hgetall and pexpire. redis-py is
imported only by from_url, so the core package and its tests need no
dependency and no network.

Layout (prefix defaults to "dlpgw"; <ns> is a SHA-256 digest of the scope):
* <prefix>:s:<ns>   hash: "scope" -> canonical scope, "tag" -> tag,
                     "v:<digest(ns, category, value)>" -> token,
                     "t:<token>" -> raw value
* <prefix>:c:<tag>  hash: "<CATEGORY>" -> counter (never expired or deleted)
* <prefix>:tags     set of every tag ever issued (never expired or deleted)
Key names and hash fields hold digests, categories and tokens only; raw
values and scope ids appear only as hash values. Every read checks the stored
canonical scope (and the token's value and category for a value hit), so a
digest collision fails closed instead of mixing scopes or values. The
permanent keys cost roughly 100-200 bytes per session, forever.

Atomicity: an instance lock serializes callers in this process. Every read or
write of a scope key is one MULTI/EXEC transaction (pipeline(transaction=True));
the permanent keys are touched only by single atomic commands outside it:
* a new scope tag is reserved with SADD (global uniqueness) and claimed with
  HSETNX in an EXEC that reads it back; a loser adopts the winner's tag;
* a new token takes HINCRBY on <prefix>:c:<tag>, then one EXEC writes
  "t:<token>" and claims "v:<digest>" with HSETNX and reads all back; a loser
  deletes its own "t:" field and returns the verified winner. The two fields
  are therefore always written together, the same value always gets one
  token, and a lost race leaves a harmless counter gap.
* A tag is never reused and its counter only grows, so every token string is
  minted at most once: a write racing a delete or expiry cannot re-bind an old
  placeholder. A writer that read the tag before the scope vanished may carry
  that tag into the scope's next lifetime; its old tokens stay dead.

Inactivity expiry (idle_ttl_ms, off by default): each transaction starts with
PEXPIRE, so an existing key cannot expire inside it, and every write
transaction also ends with PEXPIRE, so a key it just created gets an expiry
in the same EXEC. Only those write transactions can create a scope key, so
with expiry on no scope key exists without one. get_or_create, resolve and
known_values refresh; delete_scope never refreshes or recreates. All
instances sharing a server must use the same idle_ttl_ms.

The adapter never logs and has no retry loop; any client, reply or decoding
failure raises a fixed-text TokenStoreError from None, so no URL, host,
password, command, key, token or value is exposed. redis-py's own client may
re-send a command or a whole EXEC after a connection error; every step here is
safe to re-send (a re-sent HINCRBY only leaves a counter gap, and the write
EXEC verifies by read-back rather than by HSETNX's reply).

Bounded waits: the instance lock is held across network I/O, so a stalled
server blocks every caller of that instance. from_url therefore passes
socket_timeout, socket_connect_timeout and Retry(NoBackoff(), retries) to
redis-py explicitly (redis-py 8.2.1 would otherwise use 5 s timeouts; a
directly built redis.Redis() also retries 10 times with backoff), and rejects
URLs that set those options (or retry=) in the query string, where redis-py
lets them win. These limits bound each socket wait and each attempt, not the
total time of a call: a server that answers slowly but within the timeout can
hold the lock longer. URLs that set ssl_cert_reqs, ssl_check_hostname or
ssl_exclude_verify_flags are rejected too, so rediss:// keeps redis-py's
certificate and host name checks.
An injected client keeps whatever limits it was built with.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import threading
from collections.abc import Callable
from urllib.parse import parse_qs, urlsplit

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

CLIENT_METHODS = ("hget", "hincrby", "hdel", "delete", "sadd", "pipeline")
PIPELINE_METHODS = ("hget", "hsetnx", "hgetall", "pexpire")
MIN_IDLE_TTL_MS = 1_000
MAX_IDLE_TTL_MS = 2_592_000_000  # 30 days
DEFAULT_SOCKET_TIMEOUT_S = 2.0
DEFAULT_SOCKET_CONNECT_TIMEOUT_S = 2.0
DEFAULT_RETRIES = 1
MAX_TIMEOUT_S = 30.0
MAX_RETRIES = 3
# redis-py lets URL query options override from_url's arguments (unknown names
# pass through as keywords), so these are refused in the URL.
_URL_LIMIT_OPTIONS = frozenset(
    {"socket_timeout", "socket_connect_timeout", "timeout", "retry", "retry_on_timeout", "retry_on_error"}
)
# These can turn off TLS certificate or host name checks; keep redis-py's defaults.
_URL_TLS_OPTIONS = frozenset({"ssl_cert_reqs", "ssl_check_hostname", "ssl_exclude_verify_flags"})
_REDIS_LOGGER = "redis"
_PREFIX = re.compile(r"[a-z][a-z0-9_-]{0,31}")
_UNAVAILABLE = "token store unavailable"
_BAD_REPLY = "token store: unexpected reply"
_INTEGRITY = "token store integrity check failed"
# Queued PEXPIRE markers: a refresh may find no key; an ensure must succeed.
_REFRESH = "pexpire?"
_ENSURE = "pexpire!"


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


def _seconds(value: object) -> bool:
    """True for an int or float in (0, MAX_TIMEOUT_S]; bool, NaN and inf are rejected."""
    return isinstance(value, (int, float)) and not isinstance(value, bool) and 0 < value <= MAX_TIMEOUT_S


class RedisTokenStore:
    """Tenant + session scoped token store on a Redis-compatible server."""

    def __init__(
        self,
        client: object,
        *,
        key_prefix: str = "dlpgw",
        tag_factory: Callable[[], str] = _random_tag,
        idle_ttl_ms: int | None = None,
    ) -> None:
        if not all(callable(getattr(client, name, None)) for name in CLIENT_METHODS):
            raise TokenStoreError("redis store: invalid client")
        if not isinstance(key_prefix, str) or not _PREFIX.fullmatch(key_prefix):
            raise TokenStoreError("redis store: invalid key prefix")
        if not callable(tag_factory):
            raise TokenStoreError("redis store: invalid tag factory")
        if idle_ttl_ms is not None and not (
            isinstance(idle_ttl_ms, int)
            and not isinstance(idle_ttl_ms, bool)
            and MIN_IDLE_TTL_MS <= idle_ttl_ms <= MAX_IDLE_TTL_MS
        ):
            raise TokenStoreError("redis store: invalid idle ttl")
        self._client = client
        self._prefix = key_prefix
        self._tag_factory = tag_factory
        self._idle_ttl_ms = idle_ttl_ms
        self._lock = threading.Lock()

    def __repr__(self) -> str:
        return "RedisTokenStore()"

    @classmethod
    def from_url(
        cls,
        url: str,
        *,
        key_prefix: str = "dlpgw",
        tag_factory: Callable[[], str] = _random_tag,
        idle_ttl_ms: int | None = None,
        socket_timeout: float = DEFAULT_SOCKET_TIMEOUT_S,
        socket_connect_timeout: float = DEFAULT_SOCKET_CONNECT_TIMEOUT_S,
        retries: int = DEFAULT_RETRIES,
    ) -> RedisTokenStore:
        """Build a store on redis.Redis.from_url; needs the optional redis extra.

        No connection is opened here; the first command connects. The URL (and
        any password in it) is passed to redis-py and never kept or shown.
        Timeouts are seconds in (0, 30]; retries is 0-3, re-sent with no
        backoff. The "redis" logger is raised to INFO (stricter levels are
        kept), because redis-py's DEBUG failure records include the host.
        """
        try:
            import redis
            from redis.backoff import NoBackoff
            from redis.retry import Retry
        except ImportError:
            raise TokenStoreError("redis store unavailable: install the redis extra") from None
        if not isinstance(url, str) or not url:
            raise TokenStoreError("redis store: invalid url")
        if not (_seconds(socket_timeout) and _seconds(socket_connect_timeout)):
            raise TokenStoreError("redis store: invalid timeout")
        if not (isinstance(retries, int) and not isinstance(retries, bool) and 0 <= retries <= MAX_RETRIES):
            raise TokenStoreError("redis store: invalid retries")
        try:
            query = parse_qs(urlsplit(url).query, keep_blank_values=True)
        except Exception:
            raise TokenStoreError("redis store: invalid url") from None
        if _URL_LIMIT_OPTIONS.intersection(query):
            raise TokenStoreError("redis store: set timeouts and retries as arguments, not in the url")
        if _URL_TLS_OPTIONS.intersection(query):
            raise TokenStoreError("redis store: tls verification options are not allowed in the url")
        try:
            client = redis.Redis.from_url(
                url,
                decode_responses=False,
                socket_timeout=float(socket_timeout),
                socket_connect_timeout=float(socket_connect_timeout),
                retry=Retry(NoBackoff(), retries),
            )
        except Exception:
            raise TokenStoreError("redis store: invalid url") from None
        redis_logger = logging.getLogger(_REDIS_LOGGER)
        if redis_logger.level < logging.INFO:
            redis_logger.setLevel(logging.INFO)
        return cls(client, key_prefix=key_prefix, tag_factory=tag_factory, idle_ttl_ms=idle_ttl_ms)

    # TokenStore protocol -------------------------------------------------

    def get_or_create(self, scope: TokenScope, category: str, value: str) -> str:
        _check_scope(scope)
        if not isinstance(category, str) or not _CATEGORY_PATTERN.fullmatch(category):
            raise TokenStoreError("category: expected upper-case letters and underscores")
        if not isinstance(value, str) or not value:
            raise TokenStoreError("value: expected a non-empty string")
        with self._lock:
            key, ns = self._key(scope)
            canonical = _canonical(scope)
            field = "v:" + _digest("value", ns, category, value)
            stored, tag, existing = self._exec(
                [*self._expiry(key), ("hget", key, "scope"), ("hget", key, "tag"), ("hget", key, field)]
            )
            stored = _text(stored)
            if stored is not None and stored != canonical:
                raise TokenStoreError(_INTEGRITY)
            existing = _text(existing)
            if existing is not None:
                found = self._hit(key, canonical, existing, category, value)
                if found is not None:
                    return found
                # The scope vanished (deleted or expired) after our read: mint anew.
            tag = _text(tag)
            tag = self._checked_tag(tag) if tag is not None else self._new_tag(scope, key, canonical)
            counter = _integer(self._call("hincrby", f"{self._prefix}:c:{tag}", category, 1))
            if counter < 1:
                raise TokenStoreError(_BAD_REPLY)
            token = f"[{category}_{counter}_{tag}]"
            return self._write(key, canonical, field, token, category, value, tag)

    def resolve(self, scope: TokenScope, token: object) -> str | None:
        _check_scope(scope)
        if not isinstance(token, str) or not TOKEN_PATTERN.fullmatch(token):
            return None
        with self._lock:
            key, _ = self._key(scope)
            stored, value = self._exec([*self._expiry(key), ("hget", key, "scope"), ("hget", key, f"t:{token}")])
            if not self._owns(stored, _canonical(scope)):
                return None
            return _text(value)

    def delete_scope(self, scope: TokenScope) -> None:
        _check_scope(scope)
        with self._lock:
            key, _ = self._key(scope)
            # Refuse to delete another scope's data on a namespace collision.
            self._owns(self._call("hget", key, "scope"), _canonical(scope))
            self._call("delete", key)

    def known_values(self, scope: TokenScope) -> tuple[tuple[str, str], ...]:
        _check_scope(scope)
        with self._lock:
            key, _ = self._key(scope)
            stored, fields = self._exec([*self._expiry(key), ("hget", key, "scope"), ("hgetall", key)])
            if not self._owns(stored, _canonical(scope)):
                return ()
            if not isinstance(fields, dict):
                raise TokenStoreError(_BAD_REPLY)
            pairs = set()
            for raw_field, raw_value in fields.items():
                name = _text(raw_field) or ""
                if not name.startswith("t:"):
                    continue
                match = TOKEN_PATTERN.fullmatch(name[2:])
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

    def _expiry(self, key: str, *, ensure: bool = False) -> list[tuple[object, ...]]:
        if self._idle_ttl_ms is None:
            return []
        return [(_ENSURE if ensure else _REFRESH, key, self._idle_ttl_ms)]

    def _exec(self, commands: list[tuple[object, ...]]) -> list[object]:
        """Run commands as one MULTI/EXEC; return the non-PEXPIRE replies in order."""
        try:
            with self._client.pipeline(transaction=True) as pipe:
                for name, *args in commands:
                    getattr(pipe, "pexpire" if name in (_REFRESH, _ENSURE) else name)(*args)
                replies = pipe.execute()
        except Exception:
            raise TokenStoreError(_UNAVAILABLE) from None
        if not isinstance(replies, list) or len(replies) != len(commands):
            raise TokenStoreError(_BAD_REPLY)
        results = []
        for (name, *_), reply in zip(commands, replies):
            if name in (_REFRESH, _ENSURE):
                if not isinstance(reply, bool) or (name == _ENSURE and reply is not True):
                    raise TokenStoreError(_BAD_REPLY)
            else:
                results.append(reply)
        return results

    def _key(self, scope: TokenScope) -> tuple[str, str]:
        ns = _digest("scope", scope.tenant_id, scope.session_id)
        return f"{self._prefix}:s:{ns}", ns

    def _owns(self, stored: object, canonical: str) -> bool:
        """False if the scope key is absent; fail closed if it holds another scope."""
        stored = _text(stored)
        if stored is None:
            return False
        if stored != canonical:
            raise TokenStoreError(_INTEGRITY)
        return True

    def _new_tag(self, scope: TokenScope, key: str, canonical: str) -> str:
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
            claimed_scope, claimed_tag, stored, tag = self._exec(
                [
                    *self._expiry(key),
                    ("hsetnx", key, "scope", canonical),
                    ("hsetnx", key, "tag", candidate),
                    *self._expiry(key, ensure=True),
                    ("hget", key, "scope"),
                    ("hget", key, "tag"),
                ]
            )
            _integer(claimed_scope)
            _integer(claimed_tag)
            if not self._owns(stored, canonical):
                raise TokenStoreError(_INTEGRITY)
            tag = _text(tag)
            if tag is None:
                raise TokenStoreError(_INTEGRITY)
            return self._checked_tag(tag)  # ours, or the winner's (ours is burned)
        raise TokenStoreError("scope tag: could not allocate a valid unique tag")

    def _write(self, key: str, canonical: str, field: str, token: str, category: str, value: str, tag: str) -> str:
        replies = self._exec(
            [
                *self._expiry(key),
                ("hsetnx", key, "scope", canonical),
                ("hsetnx", key, "tag", tag),
                ("hsetnx", key, f"t:{token}", value),
                ("hsetnx", key, field, token),
                *self._expiry(key, ensure=True),
                ("hget", key, "scope"),
                ("hget", key, f"t:{token}"),
                ("hget", key, field),
            ]
        )
        for claimed in replies[:4]:
            _integer(claimed)
        stored, mapped, winner = (_text(reply) for reply in replies[4:])
        if stored != canonical:
            # Another scope holds this key: remove only what this call wrote.
            self._call("hdel", key, f"t:{token}", *([field] if winner == token else []))
            raise TokenStoreError(_INTEGRITY)
        # Verified by read-back, not by HSETNX's reply, so a re-sent EXEC is safe.
        if mapped != value or winner is None:
            raise TokenStoreError(_INTEGRITY)
        if winner == token:
            return token
        # Another instance claimed this value first: drop our token, use theirs.
        self._call("hdel", key, f"t:{token}")
        found = self._hit(key, canonical, winner, category, value)
        if found is None:
            raise TokenStoreError(_INTEGRITY)
        return found

    def _hit(self, key: str, canonical: str, token: str, category: str, value: str) -> str | None:
        """Verify a value-field hit maps back to value; None if the scope vanished."""
        match = TOKEN_PATTERN.fullmatch(token)
        if match is None or match.group("category") != category:
            raise TokenStoreError(_INTEGRITY)
        stored, mapped = self._exec([*self._expiry(key), ("hget", key, "scope"), ("hget", key, f"t:{token}")])
        if not self._owns(stored, canonical):
            return None
        if _text(mapped) != value:
            raise TokenStoreError(_INTEGRITY)
        return token

    def _checked_tag(self, tag: str) -> str:
        if not _TAG_PATTERN.fullmatch(tag):
            raise TokenStoreError(_INTEGRITY)
        return tag
