"""Opt-in: run the shared TokenStore contract against a live Redis server.

Not part of normal discovery (no test* name). Every test here is skipped
unless DLP_REDIS_LIVE=1. Once opted in, a missing URL, a non-rediss:// URL,
an unclear flag value or a missing redis-py makes the module error, so a
misconfigured run can never pass. Run, with both variables already exported
in your own shell:

    PYTHONPATH=src:. python -m unittest -v tst.live_redis_store

Each make_store() call builds a fresh RedisTokenStore through the merged
from_url under a new dlpv21-* prefix, so every store starts empty as the
contract requires. After each test, cleanup() removes every key under the
prefixes that test created (including the permanent counter and tag keys)
and fails if any is left. Only synthetic values are used.

Beyond the contract, live-only cases check TLS settings and refusals, a
wrong password failing closed without exposing secrets, races between
separate instances (each with its own connection pool), inactivity expiry
and prefix-scoped cleanup. A failed assertion never prints the URL, host or
password: secret checks use fixed failure messages.
"""

import importlib.util
import logging
import os
import random
import secrets
import socket
import ssl
import threading
import sys
import time
import traceback
import unittest
from unittest import mock
from urllib.parse import unquote, urlsplit, urlunsplit

from dlp_gateway.redis_store import RedisTokenStore
from dlp_gateway.store import TOKEN_PATTERN, TokenScope, TokenStoreError
from tst import live_redis
from tst.store_contract import (
    ConcurrencyContract,
    DeleteScopeContract,
    FindTokensContract,
    GetOrCreateContract,
    KnownValuesContract,
    ResolveContract,
    TagContract,
)

CONTRACT_TTL_MS = 60_000
SHORT_TTL_MS = 2_000
RACE_INSTANCES = 8
RACE_VALUES = 20
RACE_WRITER_CALLS = 300  # M4: get_or_create calls per writer (4 writers)
RACE_DELETES = 40  # M4: one delete after every 30 writer calls in total
TENANT = "tenant-live"
_RUN = {"inspector": None, "prefixes": [], "redis_log_level": None}


def setUpModule():
    if not live_redis.opted_in():  # an unclear flag value raises here
        return
    live_redis.live_url()
    if importlib.util.find_spec("redis") is None:
        raise live_redis.LiveRedisConfigError(live_redis.NO_CLIENT)
    _RUN["redis_log_level"] = live_redis.quiet_redis_logs()
    _RUN["inspector"] = live_redis.inspect_client()


def tearDownModule():
    inspector = _RUN["inspector"]
    if inspector is None:
        return
    if _RUN["redis_log_level"] is not None:
        logging.getLogger("redis").setLevel(_RUN["redis_log_level"])
    mine = set(_RUN["prefixes"])
    left = {prefix: count for prefix, count in live_redis.sweep(inspector).items() if prefix in mine}
    if left:
        raise live_redis.LiveRedisError(live_redis.LEFTOVER)


class LiveStoreCase:
    """Mixin: skips unless opted in; tracks and cleans every prefix a test creates."""

    IDLE_TTL_MS = None

    def setUp(self):
        if not live_redis.opted_in() or _RUN["inspector"] is None:
            self.skipTest(live_redis.NOT_OPTED_IN)
        self.inspector = _RUN["inspector"]
        self.prefixes = []
        self.addCleanup(self._clean_prefixes)
        super().setUp()

    def _clean_prefixes(self):
        for prefix in self.prefixes:
            live_redis.cleanup(prefix, self.inspector)
            self.assertEqual([], self.inspector.keys(prefix + ":*"))

    def new_prefix(self):
        prefix = live_redis.new_prefix()
        self.prefixes.append(prefix)
        _RUN["prefixes"].append(prefix)
        return prefix

    def live_store(self, prefix=None, **kwargs):
        kwargs.setdefault("idle_ttl_ms", self.IDLE_TTL_MS)
        return live_redis.make_live_store(prefix or self.new_prefix(), **kwargs)

    def make_store(self, tag_factory=None):
        if tag_factory is None:
            return self.live_store()
        return self.live_store(tag_factory=tag_factory)


class LiveTtlStoreCase(LiveStoreCase):
    IDLE_TTL_MS = CONTRACT_TTL_MS


class LiveGetOrCreateTest(LiveStoreCase, GetOrCreateContract, unittest.TestCase):
    pass


class LiveResolveTest(LiveStoreCase, ResolveContract, unittest.TestCase):
    pass


class LiveDeleteScopeTest(LiveStoreCase, DeleteScopeContract, unittest.TestCase):
    pass


class LiveTagTest(LiveStoreCase, TagContract, unittest.TestCase):
    pass


class LiveKnownValuesTest(LiveStoreCase, KnownValuesContract, unittest.TestCase):
    pass


class LiveFindTokensTest(LiveStoreCase, FindTokensContract, unittest.TestCase):
    pass


class LiveConcurrencyTest(LiveStoreCase, ConcurrencyContract, unittest.TestCase):
    pass


class LiveTtlGetOrCreateTest(LiveTtlStoreCase, GetOrCreateContract, unittest.TestCase):
    pass


class LiveTtlResolveTest(LiveTtlStoreCase, ResolveContract, unittest.TestCase):
    pass


class LiveTtlDeleteScopeTest(LiveTtlStoreCase, DeleteScopeContract, unittest.TestCase):
    pass


class LiveTtlTagTest(LiveTtlStoreCase, TagContract, unittest.TestCase):
    pass


class LiveTtlKnownValuesTest(LiveTtlStoreCase, KnownValuesContract, unittest.TestCase):
    pass


class LiveTtlFindTokensTest(LiveTtlStoreCase, FindTokensContract, unittest.TestCase):
    pass


class LiveTtlConcurrencyTest(LiveTtlStoreCase, ConcurrencyContract, unittest.TestCase):
    pass


def live_scope(session="session-1"):
    return TokenScope(tenant_id=TENANT, session_id=session)


def person(index):
    return f"zz-person-{index}@example.test"


def run_threads(targets):
    """Start every target behind one barrier; return the exceptions they raised."""
    barrier = threading.Barrier(len(targets))
    errors = []

    def wrap(target):
        try:
            barrier.wait()
            target()
        except Exception as error:  # collected and asserted by the caller
            errors.append(type(error).__name__ + ": " + str(error))

    threads = [threading.Thread(target=wrap, args=(target,)) for target in targets]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return errors


class LiveTransportTest(LiveStoreCase, unittest.TestCase):
    """T1-T4: TLS on before the first command; refusals; a bad password fails closed."""

    def assert_absent(self, text, private):
        for index, value in enumerate(private):
            # Fixed message: never let a failure print the secret itself.
            self.assertFalse(value and value in text, f"private value #{index} leaked")

    def refuse_network(self):
        opened = []

        def refuse(*args, **kwargs):
            opened.append(1)
            raise OSError("network refused by test")

        for target in ("socket.getaddrinfo", "socket.create_connection"):
            patcher = mock.patch(target, refuse)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = mock.patch.object(socket.socket, "connect", refuse)
        patcher.start()
        self.addCleanup(patcher.stop)
        return opened

    def test_t1_tls_is_verified_before_the_first_command(self):
        from redis.connection import SSLConnection

        store = self.live_store()
        pool = store._client.connection_pool
        self.assertIs(SSLConnection, pool.connection_class)
        conn = pool.make_connection()  # built, not connected
        self.assertEqual((ssl.CERT_REQUIRED, True), (conn.cert_reqs, conn.check_hostname))
        token = store.get_or_create(live_scope(), "EMAIL", person(1))
        self.assertEqual(person(1), store.resolve(live_scope(), token))

    def test_t2_plaintext_url_is_refused_before_any_socket(self):
        url = live_redis.live_url()
        environ = dict(os.environ, **{live_redis.URL_VAR: "redis://" + url[len("rediss://") :]})
        opened = self.refuse_network()
        with self.assertRaises(live_redis.LiveRedisConfigError) as caught:
            live_redis.make_live_store(self.new_prefix(), environ=environ)
        self.assertEqual(live_redis.NOT_TLS, str(caught.exception))
        self.assertEqual([], opened)

    def test_t3_verification_off_url_is_refused_before_any_socket(self):
        url = live_redis.live_url()
        joiner = "&" if "?" in url else "?"
        opened = self.refuse_network()
        for option in ("ssl_cert_reqs=none", "ssl_check_hostname=false"):
            with self.subTest(option=option):
                with self.assertRaises(TokenStoreError) as caught:
                    RedisTokenStore.from_url(url + joiner + option, key_prefix=self.new_prefix())
                self.assertEqual("redis store: tls verification options are not allowed in the url", str(caught.exception))
        self.assertEqual([], opened)

    def test_t4_wrong_password_fails_closed_and_exposes_nothing(self):
        url = live_redis.live_url()
        parts = urlsplit(url)
        self.assertTrue(parts.password, "live redis check: the url carries no password")
        wrong = "zz-wrong-" + secrets.token_hex(8)
        userinfo, _, hostport = parts.netloc.rpartition("@")
        user = userinfo.partition(":")[0]
        # Keep host and port exactly as given, so IPv6 brackets survive.
        bad_url = urlunsplit((parts.scheme, f"{user}:{wrong}@{hostport}", parts.path, parts.query, parts.fragment))
        records = []
        handler = logging.Handler(logging.DEBUG)
        handler.emit = lambda record: records.append(record.getMessage())
        root = logging.getLogger()
        self.addCleanup(root.removeHandler, handler)
        self.addCleanup(root.setLevel, root.level)
        root.addHandler(handler)
        root.setLevel(logging.DEBUG)
        store = RedisTokenStore.from_url(bad_url, key_prefix=self.new_prefix())
        with self.assertRaises(TokenStoreError) as caught:
            store.get_or_create(live_scope(), "EMAIL", person(1))
        error = caught.exception
        self.assertEqual("token store unavailable", str(error))
        self.assertIsNone(error.__cause__)
        text = "\n".join(
            [str(error), repr(error), repr(store), *traceback.format_exception(error), *records]
        )
        private = [parts.hostname, hostport, parts.password, unquote(parts.password), wrong, url, bad_url, person(1)]
        self.assert_absent(text, private)


class LiveMultiInstanceTest(LiveStoreCase, unittest.TestCase):
    """M1-M4: separate from_url instances (own pools) sharing one prefix."""

    def instances(self, count, **kwargs):
        prefix = self.new_prefix()
        return [self.live_store(prefix, **kwargs) for _ in range(count)]

    def test_m1_instances_share_tokens_resolution_and_deletion(self):
        first, second = self.instances(2)
        mine = live_scope()
        token = first.get_or_create(mine, "EMAIL", person(1))
        self.assertEqual(token, second.get_or_create(mine, "EMAIL", person(1)))
        self.assertEqual(person(1), second.resolve(mine, token))
        other = second.get_or_create(mine, "EMAIL", person(2))
        self.assertNotEqual(token, other)
        self.assertEqual((("EMAIL", person(1)), ("EMAIL", person(2))), first.known_values(mine))
        second.delete_scope(mine)
        self.assertIsNone(first.resolve(mine, token))
        self.assertEqual((), first.known_values(mine))

    def test_m2_first_value_race_in_a_new_scope_yields_one_tag_and_token(self):
        stores = self.instances(RACE_INSTANCES)
        mine = live_scope("session-race")
        results = []
        errors = run_threads([lambda s=s: results.append(s.get_or_create(mine, "EMAIL", person(1))) for s in stores])
        self.assertEqual([], errors)
        self.assertEqual(1, len(set(results)), "every instance got the same token")
        for store in stores:
            self.assertEqual(person(1), store.resolve(mine, results[0]))
        self.assertEqual(1, len(self.inspector.keys(self.prefixes[-1] + ":c:*")), "one scope tag")

    def test_m3_many_instances_and_values_never_share_a_token(self):
        stores = self.instances(RACE_INSTANCES)
        mine = live_scope("session-many")
        seen = []

        def work(store):
            order = list(range(RACE_VALUES))
            random.shuffle(order)
            for index in order:
                seen.append((index, store.get_or_create(mine, "EMAIL", person(index))))

        errors = run_threads([lambda s=s: work(s) for s in stores])
        self.assertEqual([], errors)
        by_value = {}
        for index, token in seen:
            by_value.setdefault(index, set()).add(token)
        self.assertEqual(RACE_VALUES, len(by_value))
        self.assertTrue(all(len(tokens) == 1 for tokens in by_value.values()), "one token per value")
        tokens = [next(iter(t)) for t in by_value.values()]
        self.assertEqual(RACE_VALUES, len(set(tokens)), "no token shared by two values")
        for index, found in by_value.items():
            self.assertEqual(person(index), stores[index % len(stores)].resolve(mine, next(iter(found))))

    def test_m4_writes_racing_deletes_never_rebind_a_token(self):
        writers = self.instances(4)
        prefix = self.prefixes[-1]
        deleter = self.live_store(prefix)
        mine = live_scope("session-churn")
        progress = threading.Condition()
        step = len(writers) * RACE_WRITER_CALLS // (RACE_DELETES + 1)  # 29 calls per window
        bound = {}
        conflicts = []
        counts = {"attempts": 0, "calls": 0, "refusals": 0, "deletes": 0}
        lock = threading.Lock()

        def record(token, value):
            with lock:
                if bound.setdefault(token, value) != value:
                    conflicts.append(1)

        def write(store, offset):
            for index in range(offset, offset + RACE_WRITER_CALLS):
                with progress:
                    # Stay at most two delete windows ahead, so every window overlaps a delete.
                    progress.wait_for(
                        lambda: counts["attempts"] < (counts["deletes"] + 2) * step
                        or counts["deletes"] >= RACE_DELETES,
                        timeout=60,
                    )
                    counts["attempts"] += 1
                    progress.notify_all()
                value = person(index % 10)
                try:
                    token = store.get_or_create(mine, "EMAIL", value)
                except TokenStoreError as error:
                    # Known fail-closed refusal: the session was deleted and recreated
                    # (by any write) between this call's first read and its token check.
                    if str(error) != "token store integrity check failed":
                        raise
                    with lock:
                        counts["refusals"] += 1
                    continue
                with lock:
                    counts["calls"] += 1
                record(token, value)
                resolved = store.resolve(mine, token)
                if resolved is not None:
                    record(token, resolved)

        def delete():
            # Deletes are paced by writer progress, not by time, so the interleaving
            # and the command count do not depend on the link's round-trip time.
            for number in range(1, RACE_DELETES + 1):
                with progress:
                    progress.wait_for(lambda n=number: counts["attempts"] >= n * step, timeout=60)
                deleter.delete_scope(mine)
                with progress:
                    counts["deletes"] += 1
                    progress.notify_all()

        targets = [lambda s=s, o=o: write(s, o) for o, s in enumerate(writers)] + [delete]
        errors = run_threads(targets)
        # Counts only, never values or tokens; shown with -v so a run can report them.
        print(f"\nM4: {counts['calls']} calls, {counts['refusals']} fail-closed refusals, "
              f"{counts['deletes']} deletes, {len(bound)} tokens", file=sys.stderr)
        self.assertEqual([], errors)
        self.assertEqual(RACE_DELETES, counts["deletes"])
        self.assertEqual([], conflicts, "a token string was bound to two values")
        self.assertTrue(all(TOKEN_PATTERN.fullmatch(token) for token in bound))
        # Refusals are transient: with no delete running, every value gets one token on every instance.
        for index in range(10):
            tokens = {store.get_or_create(mine, "EMAIL", person(index)) for store in writers}
            self.assertEqual(1, len(tokens))
            token = tokens.pop()
            record(token, person(index))
            self.assertEqual(person(index), deleter.resolve(mine, token))
        self.assertEqual([], conflicts, "a token string was bound to two values")


class LiveExpiryTest(LiveStoreCase, unittest.TestCase):
    """E1-E5: inactivity expiry on a short idle_ttl_ms, and the permanent keys."""

    IDLE_TTL_MS = SHORT_TTL_MS

    def scope_key(self, prefix):
        keys = self.inspector.keys(prefix + ":s:*")
        self.assertEqual(1, len(keys))
        return keys[0]

    def test_e1_to_e3_write_refresh_and_idle_expiry(self):
        store = self.live_store()
        prefix = self.prefixes[-1]
        mine = live_scope()
        token = store.get_or_create(mine, "EMAIL", person(1))
        key = self.scope_key(prefix)
        self.assertTrue(0 < self.inspector.pttl(key) <= SHORT_TTL_MS, "E1: write sets the idle expiry")
        time.sleep(1.2)
        self.assertEqual(person(1), store.resolve(mine, token))
        self.assertGreater(self.inspector.pttl(key), 1_500, "E2: resolve refreshes the expiry")
        time.sleep(3.5)
        self.assertFalse(self.inspector.exists(key))
        self.assertIsNone(store.resolve(mine, token), "E3: an idle scope expires")
        self.assertEqual((), store.known_values(mine))
        again = store.get_or_create(mine, "EMAIL", person(1))
        self.assertNotEqual(token, again)
        old_tag, new_tag = token[-7:-1], again[-7:-1]
        self.assertNotEqual(old_tag, new_tag, "E3: the new lifetime gets a never-used tag")
        self.assertIsNone(store.resolve(mine, token))
        self.assertEqual(person(1), store.resolve(mine, again))

    def test_e4_delete_never_recreates_a_scope(self):
        store = self.live_store()
        prefix = self.prefixes[-1]
        store.delete_scope(live_scope("session-absent"))
        self.assertEqual([], self.inspector.keys(prefix + ":s:*"))
        store.get_or_create(live_scope(), "EMAIL", person(1))
        key = self.scope_key(prefix)
        time.sleep(3.0)
        store.delete_scope(live_scope())
        self.assertFalse(self.inspector.exists(key), "deleting an expired scope leaves nothing")

    def test_e5_counter_and_tag_keys_are_permanent(self):
        store = self.live_store()
        prefix = self.prefixes[-1]
        token = store.get_or_create(live_scope(), "EMAIL", person(1))
        counter = f"{prefix}:c:{token[-7:-1]}"
        for key in (counter, f"{prefix}:tags"):
            self.assertEqual(-1, self.inspector.pttl(key), "permanent key has no expiry until cleanup")


class LiveCleanupTest(LiveStoreCase, unittest.TestCase):
    """K1-K2: cleanup removes only its own prefix and leaves zero keys."""

    def test_cleanup_removes_only_its_own_prefix(self):
        mine, theirs = self.new_prefix(), self.new_prefix()
        for prefix in (mine, theirs):
            store = self.live_store(prefix, idle_ttl_ms=None)
            for index in range(3):
                store.get_or_create(live_scope(f"session-{index}"), "EMAIL", person(index))
        before = self.inspector.keys(theirs + ":*")
        self.assertEqual(7, len(self.inspector.keys(mine + ":*")), "3 scopes, 3 counters, 1 tag set")
        self.assertEqual(7, live_redis.cleanup(mine, self.inspector))
        self.assertEqual([], self.inspector.keys(mine + ":*"))
        self.assertEqual(before, self.inspector.keys(theirs + ":*"))


if __name__ == "__main__":
    unittest.main()
