import importlib.util
import inspect
import io
import logging
import sys
import threading
import types
import unittest
from unittest import mock

from dlp_gateway import redis_store
from dlp_gateway.redis_store import CLIENT_METHODS, PIPELINE_METHODS, RedisTokenStore
from dlp_gateway.store import TOKEN_PATTERN, TokenStore, TokenStoreError
from tst.fake_redis import DataError, FakeClock, FakePipeline, FakeRedis, FakeRedisServer, ResponseError
from tst.store_contract import (
    SECRET,
    SESSION,
    TENANT,
    ConcurrencyContract,
    DeleteScopeContract,
    FindTokensContract,
    GetOrCreateContract,
    KnownValuesContract,
    ResolveContract,
    TagContract,
    scope,
    tags,
)

TTL = 60_000
INTEGRITY = "token store integrity check failed"
BAD_REPLY = "token store: unexpected reply"
UNAVAILABLE = "token store unavailable"


class _RedisStore:
    """Runs the shared TokenStore contract against RedisTokenStore on the fake."""

    def make_store(self, tag_factory=None):
        client = FakeRedis()
        if tag_factory is None:
            return RedisTokenStore(client)
        return RedisTokenStore(client, tag_factory=tag_factory)


class RedisGetOrCreateTest(_RedisStore, GetOrCreateContract, unittest.TestCase):
    pass


class RedisResolveTest(_RedisStore, ResolveContract, unittest.TestCase):
    pass


class RedisDeleteScopeTest(_RedisStore, DeleteScopeContract, unittest.TestCase):
    pass


class RedisTagTest(_RedisStore, TagContract, unittest.TestCase):
    pass


class RedisKnownValuesTest(_RedisStore, KnownValuesContract, unittest.TestCase):
    pass


class RedisFindTokensTest(_RedisStore, FindTokensContract, unittest.TestCase):
    pass


class RedisConcurrencyTest(_RedisStore, ConcurrencyContract, unittest.TestCase):
    pass


class _RedisTtlStore:
    """The same contract with inactivity expiry on and a frozen clock."""

    def make_store(self, tag_factory=None):
        client = FakeRedis(FakeRedisServer(clock=FakeClock()))
        if tag_factory is None:
            return RedisTokenStore(client, idle_ttl_ms=TTL)
        return RedisTokenStore(client, tag_factory=tag_factory, idle_ttl_ms=TTL)


class RedisTtlGetOrCreateTest(_RedisTtlStore, GetOrCreateContract, unittest.TestCase):
    pass


class RedisTtlResolveTest(_RedisTtlStore, ResolveContract, unittest.TestCase):
    pass


class RedisTtlDeleteScopeTest(_RedisTtlStore, DeleteScopeContract, unittest.TestCase):
    pass


class RedisTtlTagTest(_RedisTtlStore, TagContract, unittest.TestCase):
    pass


class RedisTtlKnownValuesTest(_RedisTtlStore, KnownValuesContract, unittest.TestCase):
    pass


class RedisTtlFindTokensTest(_RedisTtlStore, FindTokensContract, unittest.TestCase):
    pass


class RedisTtlConcurrencyTest(_RedisTtlStore, ConcurrencyContract, unittest.TestCase):
    pass


def scope_keys(server):
    return [key for key in server.snapshot() if b":s:" in key]


def scope_key(server):
    (key,) = scope_keys(server)
    return key


def check_invariants(test, server, ledger, at_boundary=True):
    """I1 (ledger: a token string is only ever bound to one value), I5 (permanent
    keys never carry an expiry) and, at round-trip boundaries, I2 (every scope
    key has an expiry) and I3 (every v: field has its t: field, holding the
    value the v: field digests)."""
    data = server.snapshot()
    for key, deadline in server.deadlines.items():
        test.assertIn(b":s:", key, "I5: only scope keys expire")
    for key, content in data.items():
        if b":s:" not in key:
            continue
        ns = key.rsplit(b":", 1)[1].decode()
        for field, raw in content.items():
            if field.startswith(b"t:"):
                token = field[2:].decode()
                test.assertEqual(raw, ledger.setdefault(token, raw), f"I1: {token} re-bound")
        if not at_boundary:
            continue
        test.assertIn(key, server.deadlines, "I2: scope key without expiry")
        for field, raw in content.items():
            if field.startswith(b"v:"):
                value = content.get(b"t:" + raw)
                test.assertIsNotNone(value, "I3: v: field without its t: field")
                category = TOKEN_PATTERN.fullmatch(raw.decode()).group("category")
                expected = redis_store._digest("value", ns, category, value.decode())
                test.assertEqual(field[2:].decode(), expected, "I3: v: field digests another value")


class FakeRedisSemanticsTest(unittest.TestCase):
    """Pins the fake to redis-py 8.2.1 reply types so it cannot drift silently."""

    def test_reply_types_match_redis_py(self):
        client = FakeRedis()
        self.assertIsNone(client.hget("h", "f"))
        self.assertEqual(1, client.hsetnx("h", "f", "v"))
        self.assertEqual(0, client.hsetnx("h", "f", "other"))
        self.assertEqual(b"v", client.hget("h", "f"))
        self.assertEqual(1, client.hincrby("h", "n", 1))
        self.assertEqual(3, client.hincrby("h", "n", 2))
        self.assertEqual({b"f": b"v", b"n": b"3"}, client.hgetall("h"))
        self.assertEqual({}, client.hgetall("missing"))
        self.assertEqual(1, client.sadd("s", "a"))
        self.assertEqual(0, client.sadd("s", "a"))
        self.assertEqual(1, client.hdel("h", "f", "absent"))
        self.assertEqual(1, client.delete("h", "missing"))
        decoding = FakeRedis(client.server, decode_responses=True)
        decoding.hsetnx("d", "f", "é")
        self.assertEqual("é", decoding.hget("d", "f"))

    def test_encoding_and_type_errors_match_redis_py(self):
        client = FakeRedis()
        with self.assertRaises(DataError):
            client.hsetnx("h", "f", True)
        with self.assertRaises(DataError):
            client.hsetnx("h", "f", None)
        client.hsetnx("h", "f", "é")
        self.assertEqual("é".encode("utf-8"), client.hget("h", "f"))
        client.sadd("s", "a")
        with self.assertRaises(ResponseError):
            client.hget("s", "f")
        client.hsetnx("h", "word", "x")
        with self.assertRaises(ResponseError):
            client.hincrby("h", "word", 1)
        with self.assertRaises(AttributeError):
            client.set("k", "v")

    @unittest.skipUnless(importlib.util.find_spec("redis"), "redis-py not installed")
    def test_fake_methods_match_real_redis_py_signatures(self):
        import redis

        pairs = [(redis.Redis, FakeRedis, name) for name in (*CLIENT_METHODS, "hsetnx", "hgetall", "pttl")]
        pipeline_names = (*PIPELINE_METHODS, "hdel", "hincrby", "execute", "reset", "__enter__", "__exit__")
        pairs += [(redis.client.Pipeline, FakePipeline, name) for name in pipeline_names]
        for real, fake, name in pairs:
            with self.subTest(cls=fake.__name__, method=name):
                real_params = [
                    (p.name, p.kind, p.default) for p in inspect.signature(getattr(real, name)).parameters.values()
                ]
                fake_params = [
                    (p.name, p.kind, p.default) for p in inspect.signature(getattr(fake, name)).parameters.values()
                ]
                self.assertEqual(real_params, fake_params)

    def test_expiry_semantics(self):
        clock = FakeClock(1_000)
        client = FakeRedis(FakeRedisServer(clock=clock))
        with client.pipeline(transaction=True) as pipe:
            self.assertIs(pipe, pipe.pexpire("missing", 500))
            self.assertEqual([False], pipe.execute())
        self.assertEqual(-2, client.pttl("missing"))
        client.hsetnx("h", "f", "v")
        self.assertEqual(-1, client.pttl("h"))
        with client.pipeline() as pipe:
            pipe.pexpire("h", 500)
            self.assertEqual([True], pipe.execute())
        clock.advance(400)
        self.assertEqual(100, client.pttl("h"))
        client.hsetnx("h", "g", "w")
        self.assertEqual(100, client.pttl("h"), "a write keeps the deadline")
        clock.advance(100)
        self.assertEqual(b"v", client.hget("h", "f"), "alive at the deadline")
        clock.advance(1)
        self.assertIsNone(client.hget("h", "f"))
        self.assertEqual({}, client.server.snapshot())
        client.hsetnx("h", "f", "v")
        self.assertEqual(-1, client.pttl("h"), "a recreated key has no expiry")
        with client.pipeline() as pipe:
            pipe.pexpire("h", 500).hdel("h", "f")
            pipe.execute()
        self.assertEqual({}, client.server.deadlines, "an emptying HDEL clears the deadline")
        client.hsetnx("h", "f", "v")
        with client.pipeline() as pipe:
            pipe.pexpire("h", 0)
            self.assertEqual([True], pipe.execute())
        self.assertEqual(-2, client.pttl("h"), "PEXPIRE 0 deletes the key")

    def test_transaction_semantics(self):
        server = FakeRedisServer()
        client = FakeRedis(server)
        client.sadd("s", "a")
        with client.pipeline() as pipe:
            pipe.hsetnx("h", "f", "v").hget("s", "f").hincrby("h", "n", 2)
            with self.assertRaises(ResponseError):
                pipe.execute()
        self.assertEqual({b"f": b"v", b"n": b"2"}, server.data[b"h"], "EXEC does not roll back")
        with client.pipeline() as pipe:
            pipe.hget("s", "f").hget("h", "f")
            replies = pipe.execute(raise_on_error=False)
        self.assertIsInstance(replies[0], ResponseError)
        self.assertEqual(b"v", replies[1])
        with client.pipeline() as pipe:
            pipe.hsetnx("h", "x", "1").hsetnx("h", "y", True)
            with self.assertRaises(DataError):
                pipe.execute()
        self.assertNotIn(b"x", server.data[b"h"], "arguments are encoded before anything runs")
        with client.pipeline() as pipe:
            self.assertEqual([], pipe.execute())
            with self.assertRaises(DataError):
                pipe.pexpire("h", 1, nx=True)
            with self.assertRaises(AttributeError):
                pipe.set("k", "v")
        with self.assertRaises(ValueError):
            client.pipeline(transaction=False)

    def test_no_other_client_runs_inside_exec(self):
        server = FakeRedisServer()
        other = FakeRedis(server)

        def intrude(name, args):
            if name == "hget":
                other.hget("h", "f")

        with FakeRedis(server, before_command=intrude).pipeline() as pipe:
            pipe.hget("h", "f")
            with self.assertRaises(AssertionError):
                pipe.execute()
        self.assertFalse(server.in_exec)

    def test_exec_faults(self):
        for fault, raises, applied_times in (
            ("fail_before", True, 0),
            ("fail_after", True, 1),
            ("resend_once", False, 2),
        ):
            with self.subTest(fault=fault):
                client = FakeRedis(exec_fault=lambda names, fault=fault: fault)
                with client.pipeline() as pipe:
                    pipe.hincrby("h", "n", 1)
                    if raises:
                        with self.assertRaises(ConnectionError):
                            pipe.execute()
                    else:
                        self.assertEqual([2], pipe.execute())
                self.assertEqual(applied_times, int(client.server.data.get(b"h", {}).get(b"n", b"0")))


class SharedStateTest(unittest.TestCase):
    def setUp(self):
        self.server = FakeRedisServer()
        self.first = RedisTokenStore(FakeRedis(self.server), tag_factory=tags("AAAAAA"))
        self.second = RedisTokenStore(FakeRedis(self.server), tag_factory=tags("BBBBBB"))
        self.scope = scope()

    def test_instances_share_tokens_resolution_and_deletion(self):
        token = self.first.get_or_create(self.scope, "NAME", "Alice")
        self.assertEqual("[NAME_1_AAAAAA]", token)
        self.assertEqual(token, self.second.get_or_create(self.scope, "NAME", "Alice"))
        self.assertEqual("Alice", self.second.resolve(self.scope, token))
        self.assertEqual("[NAME_2_AAAAAA]", self.second.get_or_create(self.scope, "NAME", "Bob"))
        self.assertEqual((("NAME", "Alice"), ("NAME", "Bob")), self.first.known_values(self.scope))
        self.second.delete_scope(self.scope)
        self.assertIsNone(self.first.resolve(self.scope, token))
        self.assertEqual((), self.first.known_values(self.scope))

    def test_lost_value_race_returns_winner_token_and_leaves_a_gap(self):
        server = FakeRedisServer()
        loser_holder = {}

        def interleave(name, args):
            # After the loser takes counter 2, let the winner claim the value before its write EXEC.
            if name == "execute" and args.count("hsetnx") == 4 and not loser_holder.get("done"):
                loser_holder["done"] = True
                winner.get_or_create(self.scope, "NAME", "Alice")

        winner = RedisTokenStore(FakeRedis(server), tag_factory=tags("AAAAAA"))
        winner.get_or_create(self.scope, "NAME", "Seed")
        loser = RedisTokenStore(FakeRedis(server, before_command=interleave), tag_factory=tags("CCCCCC"))
        token = loser.get_or_create(self.scope, "NAME", "Alice")
        self.assertEqual("[NAME_3_AAAAAA]", token)
        self.assertEqual("Alice", winner.resolve(self.scope, token))
        self.assertIsNone(winner.resolve(self.scope, "[NAME_2_AAAAAA]"))
        self.assertEqual("[NAME_4_AAAAAA]", winner.get_or_create(self.scope, "NAME", "Bob"))
        self.assertEqual((("NAME", "Alice"), ("NAME", "Bob"), ("NAME", "Seed")), loser.known_values(self.scope))

    def test_lost_tag_race_adopts_winner_tag_and_burns_its_own(self):
        server = FakeRedisServer()
        state = {}

        def interleave(name, args):
            # Before the loser's tag-claim EXEC, the winner creates the scope with its tag.
            if name == "execute" and args.count("hsetnx") == 2 and not state.get("done"):
                state["done"] = True
                winner.get_or_create(self.scope, "NAME", "Bob")

        winner = RedisTokenStore(FakeRedis(server), tag_factory=tags("WINNER"))
        loser = RedisTokenStore(FakeRedis(server, before_command=interleave), tag_factory=tags("LOSER2", "LOSER2", "FRESH3"))
        token = loser.get_or_create(self.scope, "NAME", "Alice")
        self.assertTrue(token.endswith("_WINNER]"))
        other = loser.get_or_create(scope(tenant="tenant-other"), "NAME", "Carol")
        self.assertTrue(other.endswith("_FRESH3]"), "a reserved tag is never reused")

    def test_threads_across_instances_agree_on_one_token(self):
        server = FakeRedisServer()
        stores = [RedisTokenStore(FakeRedis(server)) for _ in range(4)]
        barrier = threading.Barrier(16)
        results = []

        def work(index):
            store = stores[index % 4]
            barrier.wait()
            results.append(store.get_or_create(self.scope, "NAME", "Alice"))
            results.append(store.get_or_create(self.scope, "EMAIL", f"user{index % 3}@hr.test"))

        threads = [threading.Thread(target=work, args=(i,)) for i in range(16)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        names = {t for t in results if t.startswith("[NAME_")}
        emails = {t for t in results if t.startswith("[EMAIL_")}
        self.assertEqual(1, len(names))
        self.assertEqual(3, len(emails))
        self.assertEqual(1, len({TOKEN_PATTERN.fullmatch(t).group("tag") for t in results}))
        for token in names | emails:
            self.assertIsNotNone(stores[0].resolve(self.scope, token))
        self.assertEqual(4, len(stores[1].known_values(self.scope)))


class DeleteRaceTest(unittest.TestCase):
    """Audit B-1: a scope delete between a writer's tag read and its counter
    allocation must never let an old placeholder re-bind to another value."""

    def stale_write(self, server, value, tag_seed, deleter):
        """Writer reads the scope tag, then deleter runs delete_scope before the counter step."""
        state = {}

        def interleave(name, args):
            if name == "hincrby" and not state.get("done"):
                state["done"] = True
                deleter.delete_scope(scope())

        writer = RedisTokenStore(FakeRedis(server, before_command=interleave), tag_factory=tags(tag_seed))
        token = writer.get_or_create(scope(), "NAME", value)
        self.assertTrue(state.get("done"), "the delete was injected")
        return token

    def assert_bound(self, store, minted):
        for token, value in minted.items():
            self.assertIn(store.resolve(scope(), token), (value, None), token)

    def test_stale_writer_cannot_rebind_a_deleted_placeholder(self):
        server = FakeRedisServer()
        deleter = RedisTokenStore(FakeRedis(server), tag_factory=tags("AAAAAA"))
        alice = deleter.get_or_create(scope(), "NAME", "Alice")
        self.assertEqual("[NAME_1_AAAAAA]", alice)
        bob = self.stale_write(server, "Bob", "BBBBBB", deleter)
        later = RedisTokenStore(FakeRedis(server), tag_factory=tags("CCCCCC"))
        carol = later.get_or_create(scope(), "NAME", "Carol")
        self.assertNotEqual(alice, bob)
        self.assertNotEqual("Bob", later.resolve(scope(), alice))
        self.assertIsNone(later.resolve(scope(), alice))
        # Design 29: the straddling writer carries its tag into the next lifetime,
        # but the permanent counter means no earlier token string comes back.
        self.assertEqual("[NAME_2_AAAAAA]", bob)
        self.assertEqual("[NAME_3_AAAAAA]", carol)
        self.assert_bound(later, {alice: "Alice", bob: "Bob", carol: "Carol"})

    def test_counters_are_per_category_and_survive_delete(self):
        server = FakeRedisServer()
        store = RedisTokenStore(FakeRedis(server), tag_factory=tags("AAAAAA", "CCCCCC"))
        self.assertEqual("[NAME_1_AAAAAA]", store.get_or_create(scope(), "NAME", "Alice"))
        self.assertEqual("[EMAIL_1_AAAAAA]", store.get_or_create(scope(), "EMAIL", SECRET))
        self.assertEqual("[NAME_2_AAAAAA]", store.get_or_create(scope(), "NAME", "Bob"))
        store.delete_scope(scope())
        self.assertEqual({b"NAME": b"2", b"EMAIL": b"1"}, server.data[b"dlpgw:c:AAAAAA"])
        self.assertEqual("[EMAIL_1_CCCCCC]", store.get_or_create(scope(), "EMAIL", SECRET))
        self.assertEqual({b"dlpgw:c:AAAAAA", b"dlpgw:c:CCCCCC", b"dlpgw:tags"}, {k for k in server.data if b":s:" not in k})

    def test_repeated_delete_and_recreate_cycles_never_rebind(self):
        server = FakeRedisServer()
        seeds = [f"{c * 6}" for c in "DEFGHJKLMN"]
        deleter = RedisTokenStore(FakeRedis(server), tag_factory=tags("AAAAAA", *seeds[:5]))
        minted = {}
        scope_tags = []
        for cycle in range(5):
            first = deleter.get_or_create(scope(), "NAME", f"Person{cycle}")
            scope_tags.append(TOKEN_PATTERN.fullmatch(first).group("tag"))
            stale = self.stale_write(server, f"Stale{cycle}", seeds[5 + cycle], deleter)
            for token, value in ((first, f"Person{cycle}"), (stale, f"Stale{cycle}")):
                self.assertNotIn(token, minted, "a token string is never minted twice")
                minted[token] = value
            self.assert_bound(deleter, minted)
            deleter.delete_scope(scope())
        self.assertEqual(len(scope_tags), len(set(scope_tags)), "every recreated scope gets a new tag")

    def test_counter_reply_failures_fail_closed(self):
        class Lying(FakeRedis):
            def __init__(self, reply):
                super().__init__()
                self.reply = reply

            def _run(self, name, *args):
                if name == "hincrby":
                    if isinstance(self.reply, Exception):
                        raise self.reply
                    return self.reply
                return super()._run(name, *args)

        for reply, reason in (
            (0, "token store: unexpected reply"),
            (-1, "token store: unexpected reply"),
            (True, "token store: unexpected reply"),
            (b"1", "token store: unexpected reply"),
            (None, "token store: unexpected reply"),
            (1.5, "token store: unexpected reply"),
            (ConnectionError("redis://:hunter2@db.internal"), "token store unavailable"),
        ):
            for ttl in (None, TTL):
                with self.subTest(reply=reply, ttl=ttl):
                    client = Lying(reply)
                    with self.assertRaises(TokenStoreError) as caught:
                        RedisTokenStore(client, idle_ttl_ms=ttl).get_or_create(scope(), "NAME", "Alice")
                    self.assertEqual(reason, str(caught.exception))
                    self.assertIsNone(caught.exception.__cause__)
                    fields = [f for v in client.server.data.values() if isinstance(v, dict) for f in v]
                    self.assertFalse([f for f in fields if f.startswith((b"t:", b"v:"))], "nothing minted")


class PrivacyTest(unittest.TestCase):
    def test_keys_and_fields_hold_no_raw_ids_or_values(self):
        server = FakeRedisServer()
        store = RedisTokenStore(FakeRedis(server))
        raw = ("Alice Secretname", SECRET, "000-12-3456")
        for category, value in zip(("NAME", "EMAIL", "GOV_ID"), raw):
            store.get_or_create(scope(), category, value)
        store.get_or_create(scope(tenant="tenant-other"), "NAME", raw[0])
        names = []
        values = []
        for key, content in server.snapshot().items():
            names.append(key)
            if isinstance(content, dict):
                names.extend(content)
                values.extend(content.values())
            else:
                names.extend(content)
        joined_names = b"\n".join(names)
        for private in (*raw, TENANT, SESSION, "tenant-other"):
            self.assertNotIn(private.encode(), joined_names)
        for value in raw:
            self.assertIn(value.encode(), b"\n".join(values))
        self.assertEqual("RedisTokenStore()", repr(store))

    def test_operations_do_not_log(self):
        captured = io.StringIO()
        handler = logging.StreamHandler(captured)
        root = logging.getLogger()
        level = root.level
        root.addHandler(handler)
        root.setLevel(logging.DEBUG)
        try:
            store = RedisTokenStore(FakeRedis())
            token = store.get_or_create(scope(), "EMAIL", SECRET)
            store.resolve(scope(), token)
            store.known_values(scope())
            store.delete_scope(scope())
        finally:
            root.removeHandler(handler)
            root.setLevel(level)
        self.assertEqual("", captured.getvalue())


class FailClosedTest(unittest.TestCase):
    def assert_safe(self, run, reason):
        with self.assertRaises(TokenStoreError) as caught:
            run()
        self.assertEqual(reason, str(caught.exception))
        self.assertIsNone(caught.exception.__cause__)
        for private in ("redis://", "hunter2", "db.internal", "HGET", SECRET, TENANT, SESSION, "[NAME_"):
            self.assertNotIn(private, str(caught.exception) + repr(caught.exception.args))

    def test_client_errors_become_fixed_errors_without_retry(self):
        class Broken(FakeRedis):
            def _run(self, name, *args):
                self.server.calls.append(name)
                raise ConnectionError(f"redis://:hunter2@db.internal:6379 {name.upper()} {args}")

            def _transaction(self, stack, raise_on_error):
                self.server.calls.append("exec")
                raise ConnectionError(f"redis://:hunter2@db.internal:6379 EXEC {stack}")

        for ttl in (None, TTL):
            client = Broken()
            store = RedisTokenStore(client, idle_ttl_ms=ttl)
            for run in (
                lambda: store.get_or_create(scope(), "EMAIL", SECRET),
                lambda: store.resolve(scope(), "[NAME_1_AAAAAA]"),
                lambda: store.delete_scope(scope()),
                lambda: store.known_values(scope()),
            ):
                with self.subTest(ttl=ttl):
                    before = len(client.server.calls)
                    self.assert_safe(run, UNAVAILABLE)
                    self.assertEqual(1, len(client.server.calls) - before, "no retry")

    def test_unexpected_replies_fail_closed(self):
        class Lying(FakeRedis):
            def __init__(self, broken, reply):
                super().__init__()
                self.broken, self.reply = broken, reply

            def _dispatch(self, name, encoded):
                if name == self.broken:
                    return self.reply
                return super()._dispatch(name, encoded)

        cases = (
            ("hsetnx", True, lambda s: s.get_or_create(scope(), "NAME", "Alice")),
            ("hsetnx", "1", lambda s: s.get_or_create(scope(), "NAME", "Alice")),
            ("hincrby", 0, lambda s: s.get_or_create(scope(), "NAME", "Alice")),
            ("sadd", None, lambda s: s.get_or_create(scope(), "NAME", "Alice")),
            ("hget", b"\xff\xfe", lambda s: s.resolve(scope(), "[NAME_1_AAAAAA]")),
            ("hget", 5, lambda s: s.resolve(scope(), "[NAME_1_AAAAAA]")),
            ("pexpire", 1, lambda s: s.resolve(scope(), "[NAME_1_AAAAAA]")),
            ("pexpire", None, lambda s: s.known_values(scope())),
        )
        for command, reply, run in cases:
            with self.subTest(command=command, reply=reply):
                store = RedisTokenStore(Lying(command, reply), idle_ttl_ms=TTL)
                self.assert_safe(lambda: run(store), BAD_REPLY)
        store = RedisTokenStore(Lying("hgetall", [b"x"]))
        store.get_or_create(scope(), "NAME", "Alice")
        self.assert_safe(lambda: store.known_values(scope()), BAD_REPLY)

    def test_trailing_pexpire_must_succeed(self):
        class NoExpiry(FakeRedis):
            def _pexpire(self, name, time):
                return False

        self.assert_safe(lambda: RedisTokenStore(NoExpiry(), idle_ttl_ms=TTL).get_or_create(scope(), "NAME", "Alice"), BAD_REPLY)

    def test_wrong_exec_reply_length_fails_closed(self):
        for change in (lambda replies: replies[:-1], lambda replies: [*replies, 1], lambda replies: tuple(replies)):
            class Short(FakeRedis):
                def _transaction(self, stack, raise_on_error, change=change):
                    return change(super()._transaction(stack, raise_on_error))

            for ttl in (None, TTL):
                with self.subTest(ttl=ttl):
                    store = RedisTokenStore(Short(), idle_ttl_ms=ttl)
                    self.assert_safe(lambda: store.resolve(scope(), "[NAME_1_AAAAAA]"), BAD_REPLY)
                    self.assert_safe(lambda: store.get_or_create(scope(), "NAME", "Alice"), BAD_REPLY)

    def test_namespace_digest_collision_fails_closed(self):
        for ttl in (None, TTL):
            with self.subTest(ttl=ttl):
                server = FakeRedisServer()
                store = RedisTokenStore(FakeRedis(server), idle_ttl_ms=ttl)
                token = store.get_or_create(scope(), "NAME", "Alice")
                key = scope_key(server)
                server.data[key][b"scope"] = b'["tenant-evil","session-x"]'
                for run in (
                    lambda: store.get_or_create(scope(), "NAME", "Alice"),
                    lambda: store.get_or_create(scope(), "NAME", "Bob"),
                    lambda: store.resolve(scope(), token),
                    lambda: store.known_values(scope()),
                    lambda: store.delete_scope(scope()),
                ):
                    self.assert_safe(run, INTEGRITY)
                self.assertIn(key, server.data, "a colliding scope's data is not deleted")
                self.assertEqual(4, len(server.data[key]), "nothing was added to the colliding scope")

    def test_value_digest_collision_fails_closed(self):
        server = FakeRedisServer()
        store = RedisTokenStore(FakeRedis(server))
        store.get_or_create(scope(), "NAME", "Alice")
        bob = store.get_or_create(scope(), "NAME", "Bob")
        content = server.data[scope_key(server)]
        alice_field = next(f for f, t in content.items() if f.startswith(b"v:") and t != bob.encode())
        content[alice_field] = bob.encode()
        self.assert_safe(lambda: store.get_or_create(scope(), "NAME", "Alice"), INTEGRITY)
        content[alice_field] = b"[EMAIL_1_AAAAAA]"
        self.assert_safe(lambda: store.get_or_create(scope(), "NAME", "Alice"), INTEGRITY)

    def test_invalid_construction_is_rejected(self):
        no_pipeline = types.SimpleNamespace(**{name: print for name in CLIENT_METHODS if name != "pipeline"})
        for args, kwargs, reason in (
            ((object(),), {}, "redis store: invalid client"),
            ((no_pipeline,), {}, "redis store: invalid client"),
            ((FakeRedis(),), {"key_prefix": "Bad Prefix"}, "redis store: invalid key prefix"),
            ((FakeRedis(),), {"key_prefix": ""}, "redis store: invalid key prefix"),
            ((FakeRedis(),), {"tag_factory": "AAAAAA"}, "redis store: invalid tag factory"),
        ):
            with self.subTest(reason=reason):
                self.assert_safe(lambda: RedisTokenStore(*args, **kwargs), reason)

    def test_decode_responses_clients_work(self):
        store = RedisTokenStore(FakeRedis(decode_responses=True), tag_factory=tags("AAAAAA"))
        token = store.get_or_create(scope(), "NAME", "Zoë")
        self.assertEqual("[NAME_1_AAAAAA]", token)
        self.assertEqual("Zoë", store.resolve(scope(), token))
        self.assertEqual((("NAME", "Zoë"),), store.known_values(scope()))


class _Retry:
    def __init__(self, backoff, retries):
        self.backoff, self.retries = backoff, retries


class _NoBackoff:
    pass


def redis_modules(redis_cls):
    """sys.modules entries standing in for redis-py, so from_url needs no install."""
    return {
        "redis": types.SimpleNamespace(Redis=redis_cls),
        "redis.backoff": types.SimpleNamespace(NoBackoff=_NoBackoff),
        "redis.retry": types.SimpleNamespace(Retry=_Retry),
    }


class FromUrlTest(unittest.TestCase):
    URL = "redis://:hunter2@db.internal:6379/0"
    PRIVATE = ("redis://", "hunter2", "db.internal", "6379")

    def setUp(self):
        self.seen = []
        seen = self.seen

        class Redis(FakeRedis):
            @classmethod
            def from_url(cls, url, **kwargs):
                seen.append((url, kwargs))
                return cls()

        self.modules = redis_modules(Redis)
        redis_logger = logging.getLogger("redis")
        self.addCleanup(redis_logger.setLevel, redis_logger.level)

    def from_url(self, *args, **kwargs):
        with mock.patch.dict(sys.modules, self.modules):
            return RedisTokenStore.from_url(*args, **kwargs)

    def assert_fixed_error(self, run, reason):
        with self.assertRaises(TokenStoreError) as caught:
            run()
        self.assertEqual(reason, str(caught.exception))
        self.assertIsNone(caught.exception.__cause__)
        for private in self.PRIVATE:
            self.assertNotIn(private, str(caught.exception) + repr(caught.exception.args))

    def limits(self):
        (_, kwargs), = self.seen
        retry = kwargs.pop("retry")
        self.assertIsInstance(retry.backoff, _NoBackoff)
        return kwargs, retry.retries

    def test_missing_redis_package_gives_install_hint(self):
        for missing in ("redis", "redis.backoff", "redis.retry"):
            with self.subTest(missing=missing):
                with mock.patch.dict(sys.modules, {**self.modules, missing: None}):
                    self.assert_fixed_error(
                        lambda: RedisTokenStore.from_url(self.URL),
                        "redis store unavailable: install the redis extra",
                    )

    def test_from_url_uses_redis_py_without_keeping_the_url(self):
        store = self.from_url(self.URL, key_prefix="demo", idle_ttl_ms=TTL)
        self.assertEqual(self.URL, self.seen[0][0])
        self.assertEqual(
            ({"decode_responses": False, "socket_timeout": 2.0, "socket_connect_timeout": 2.0}, 1),
            self.limits(),
            "bounded defaults, not redis-py's",
        )
        self.assertNotIn("hunter2", repr(store) + repr(vars(store)))
        self.assertEqual("RedisTokenStore()", repr(store))
        self.assertEqual("Alice", store.resolve(scope(), store.get_or_create(scope(), "NAME", "Alice")))
        server = store._client.server
        self.assertIn("pexpire", server.calls, "idle_ttl_ms is passed through")
        self.assertEqual(TTL, FakeRedis(server).pttl(scope_key(server)))
        self.assertIn(b"demo:tags", server.snapshot(), "key_prefix is passed through")
        self.assert_fixed_error(lambda: self.from_url(self.URL, idle_ttl_ms=0), "redis store: invalid idle ttl")

    def test_explicit_limits_reach_redis_py(self):
        self.from_url(self.URL, socket_timeout=0.5, socket_connect_timeout=30, retries=3)
        self.assertEqual(
            ({"decode_responses": False, "socket_timeout": 0.5, "socket_connect_timeout": 30.0}, 3), self.limits()
        )
        self.seen.clear()
        self.from_url(self.URL, retries=0)
        self.assertEqual(0, self.limits()[1])

    def test_invalid_limits_fail_with_fixed_errors_before_any_client(self):
        bad_timeouts = (0, -1, 30.001, 31, float("nan"), float("inf"), True, None, "2", 10**400)
        for value in bad_timeouts:
            for name in ("socket_timeout", "socket_connect_timeout"):
                with self.subTest(name=name, value=value):
                    self.assert_fixed_error(
                        lambda: self.from_url(self.URL, **{name: value}), "redis store: invalid timeout"
                    )
        for value in (-1, 4, True, 1.0, None, "1"):
            with self.subTest(retries=value):
                self.assert_fixed_error(lambda: self.from_url(self.URL, retries=value), "redis store: invalid retries")
        self.assertEqual([], self.seen, "no client is built for invalid limits")

    def test_url_limit_options_are_rejected_without_showing_the_url(self):
        for option in ("socket_timeout=60", "socket_connect_timeout=60", "timeout=60", "retry_on_timeout=yes",
                       "retry_on_error=TimeoutError", "db=0&socket_timeout=", "retry=x", "%72etry=x"):
            with self.subTest(option=option):
                self.assert_fixed_error(
                    lambda: self.from_url(f"{self.URL}?{option}"),
                    "redis store: set timeouts and retries as arguments, not in the url",
                )
        self.assertEqual([], self.seen)
        self.from_url(f"{self.URL}?db=2&ssl_ca_certs=ca.pem")
        self.assertEqual(f"{self.URL}?db=2&ssl_ca_certs=ca.pem", self.seen[0][0], "other options pass through")

    def test_url_tls_verification_options_are_rejected_without_showing_the_url(self):
        tls_url = "rediss://:hunter2@db.internal:6379/0"
        for option in ("ssl_cert_reqs=none", "ssl_cert_reqs=required", "ssl_check_hostname=false",
                       "ssl_exclude_verify_flags=VERIFY_X509_STRICT", "db=0&ssl_cert_reqs=", "%73sl_cert_reqs=none"):
            with self.subTest(option=option):
                self.assert_fixed_error(
                    lambda: self.from_url(f"{tls_url}?{option}"),
                    "redis store: tls verification options are not allowed in the url",
                )
        self.assertEqual([], self.seen, "no client is built")

    def test_bad_url_errors_hide_the_url(self):
        class Redis:
            @classmethod
            def from_url(cls, url, **kwargs):
                raise ValueError(f"bad url {url}")

        with mock.patch.dict(sys.modules, redis_modules(Redis)):
            for url in (self.URL, "", None, "redis://[db.internal:6379/0"):
                with self.subTest(url=url):
                    self.assert_fixed_error(lambda: RedisTokenStore.from_url(url), "redis store: invalid url")

    def test_options_are_explicit_keyword_only_and_match_the_constructor(self):
        from_url = inspect.signature(RedisTokenStore.from_url).parameters
        init = inspect.signature(RedisTokenStore).parameters
        self.assertEqual(
            ["url", "key_prefix", "tag_factory", "idle_ttl_ms", "socket_timeout", "socket_connect_timeout", "retries"],
            list(from_url),
        )
        for name in ("key_prefix", "tag_factory", "idle_ttl_ms"):
            with self.subTest(name=name):
                self.assertEqual(inspect.Parameter.KEYWORD_ONLY, from_url[name].kind)
                self.assertEqual(init[name].default, from_url[name].default)
        for name in ("socket_timeout", "socket_connect_timeout", "retries"):
            self.assertEqual(inspect.Parameter.KEYWORD_ONLY, from_url[name].kind)
        with self.assertRaises(TypeError) as caught:
            self.from_url(self.URL, idle_ttl=5)
        with self.assertRaises(TypeError):
            self.from_url(self.URL, "demo")
        for private in self.PRIVATE:
            self.assertNotIn(private, str(caught.exception))
        self.assertEqual([], self.seen)

    def test_from_url_raises_the_redis_logger_to_info(self):
        redis_logger = logging.getLogger("redis")
        for before, after in ((logging.NOTSET, logging.INFO), (logging.DEBUG, logging.INFO),
                              (logging.WARNING, logging.WARNING)):
            with self.subTest(before=before):
                redis_logger.setLevel(before)
                self.from_url(self.URL)
                self.assertEqual(after, redis_logger.level)

    def test_module_import_does_not_load_redis(self):
        self.assertNotIn("redis", vars(redis_store))
        self.assertIsInstance(RedisTokenStore(FakeRedis()), TokenStore)


@unittest.skipUnless(importlib.util.find_spec("redis"), "redis-py not installed")
class RealRedisPyFromUrlTest(unittest.TestCase):
    """from_url on the real redis-py: no server; name lookups and connects are refused."""

    URL = "redis://:hunter2@db.internal:6379/0"

    def setUp(self):
        redis_logger = logging.getLogger("redis")
        self.addCleanup(redis_logger.setLevel, redis_logger.level)
        redis_logger.setLevel(logging.NOTSET)
        lookups = []

        def refuse(*args, **kwargs):
            lookups.append(args[:1])
            raise OSError("refused by test")

        self.lookups = lookups
        for target in ("socket.getaddrinfo", "socket.socket.connect"):
            patcher = mock.patch(target, refuse)
            patcher.start()
            self.addCleanup(patcher.stop)

    def connection(self, store):
        return store._client.connection_pool.make_connection()  # built, not connected

    def test_limits_reach_redis_py_connections(self):
        from redis.backoff import NoBackoff

        for kwargs, expected in (
            ({}, (2.0, 2.0, 1)),
            ({"socket_timeout": 0.5, "socket_connect_timeout": 3, "retries": 0}, (0.5, 3.0, 0)),
        ):
            with self.subTest(kwargs=kwargs):
                conn = self.connection(RedisTokenStore.from_url(self.URL, **kwargs))
                self.assertEqual(
                    expected, (conn.socket_timeout, conn.socket_connect_timeout, conn.retry.get_retries())
                )
                self.assertIsInstance(conn.retry._backoff, NoBackoff)
        self.assertEqual([], self.lookups, "building a store opens nothing")

    def test_rediss_urls_keep_certificate_and_host_name_checks(self):
        import ssl

        import redis

        conn = self.connection(RedisTokenStore.from_url("rediss://:hunter2@db.internal:6380/0"))
        self.assertEqual((ssl.CERT_REQUIRED, True), (conn.cert_reqs, conn.check_hostname))
        # Control: redis-py itself lets the URL turn both checks off; from_url refuses such a URL.
        weak = "rediss://:hunter2@db.internal:6380/0?ssl_cert_reqs=none&ssl_check_hostname=false"
        control = redis.Redis.from_url(weak).connection_pool.make_connection()
        self.assertEqual((ssl.CERT_NONE, False), (control.cert_reqs, control.check_hostname))
        with self.assertRaises(TokenStoreError) as caught:
            RedisTokenStore.from_url(weak)
        self.assertEqual("redis store: tls verification options are not allowed in the url", str(caught.exception))
        self.assertEqual([], self.lookups)

    def test_url_retry_option_cannot_replace_the_bounded_retry(self):
        import redis

        # Control: redis-py passes an unknown "retry" name through and lets it replace the Retry object.
        control = redis.Redis.from_url(self.URL + "?retry=x", retry=None).connection_pool.connection_kwargs
        self.assertEqual("x", control["retry"])
        with self.assertRaises(TokenStoreError) as caught:
            RedisTokenStore.from_url(self.URL + "?retry=x")
        self.assertEqual("redis store: set timeouts and retries as arguments, not in the url", str(caught.exception))

    def capture_debug(self):
        records = []
        handler = logging.Handler(logging.DEBUG)
        handler.emit = lambda record: records.append(record.getMessage())
        root = logging.getLogger()
        self.addCleanup(root.removeHandler, handler)
        self.addCleanup(root.setLevel, root.level)
        root.addHandler(handler)
        root.setLevel(logging.DEBUG)
        return records

    def test_failures_expose_no_url_host_or_password(self):
        records = self.capture_debug()
        store = RedisTokenStore.from_url(self.URL)
        with self.assertRaises(TokenStoreError) as caught:
            store.get_or_create(scope(), "NAME", "Alice")
        self.assertEqual(UNAVAILABLE, str(caught.exception))
        self.assertIsNone(caught.exception.__cause__)
        self.assertEqual(2, len(self.lookups), "the connect is tried once more, then fails closed")
        text = str(caught.exception) + repr(store) + "\n".join(records)
        for private in ("hunter2", "db.internal", "redis://", "Alice"):
            self.assertNotIn(private, text)

    def test_from_url_turns_off_redis_py_debug_failure_records(self):
        # redis-py logs a failed operation's host details only when this is True.
        from redis.client import is_debug_log_enabled

        self.capture_debug()
        self.assertTrue(is_debug_log_enabled(), "control: root DEBUG enables redis-py's host-detail records")
        RedisTokenStore.from_url(self.URL)
        self.assertFalse(is_debug_log_enabled())


class GatewaySubstitutionTest(unittest.TestCase):
    def test_demo_session_runs_on_the_redis_store(self):
        from dlp_gateway import demo
        from dlp_gateway.detector import CompositeDetector, ContactNameDetector, PatternDetector, PresidioDetector

        class NoNames:
            def analyze(self, text, language, entities, score_threshold):
                return []

        for ttl in (None, TTL):
            with self.subTest(ttl=ttl):
                server = FakeRedisServer(clock=FakeClock())
                detector = CompositeDetector(PatternDetector(), ContactNameDetector(), PresidioDetector(NoNames()))
                out = io.StringIO()
                code = demo.run_demo(
                    ["Please make my manager my emergency contact.", "Please make Blake Sample my emergency contact.", "exit"],
                    out=out,
                    detector=detector,
                    store=RedisTokenStore(FakeRedis(server), idle_ttl_ms=ttl),
                    tenant_id="demo-tenant-redis",
                    session_id="demo-session-redis",
                )
                output = out.getvalue()
                self.assertEqual(0, code, output)
                self.assertEqual(2, output.count(": PASS"))
                self.assertFalse(scope_keys(server), "session close deleted the scope keys")
                self.assertEqual(ttl is not None, "pexpire" in server.calls)


class ConfigTest(unittest.TestCase):
    def test_idle_ttl_bounds(self):
        for valid in (None, 1_000, 60_000, 2_592_000_000):
            with self.subTest(valid=valid):
                RedisTokenStore(FakeRedis(), idle_ttl_ms=valid)
        for invalid in (0, -1, 999, True, False, 1.5, 1000.0, "1000", 2_592_000_001, [1000]):
            with self.subTest(invalid=invalid):
                with self.assertRaises(TokenStoreError) as caught:
                    RedisTokenStore(FakeRedis(), idle_ttl_ms=invalid)
                self.assertEqual("redis store: invalid idle ttl", str(caught.exception))
                self.assertIsNone(caught.exception.__cause__)

    def test_expiry_off_sends_no_pexpire(self):
        server = FakeRedisServer(clock=FakeClock())
        store = RedisTokenStore(FakeRedis(server), tag_factory=tags("AAAAAA"))
        token = store.get_or_create(scope(), "NAME", "Alice")
        store.get_or_create(scope(), "NAME", "Alice")
        store.resolve(scope(), token)
        store.known_values(scope())
        self.assertNotIn("pexpire", server.calls)
        self.assertEqual({}, server.deadlines)
        server.clock.advance(10**12)
        self.assertEqual("Alice", store.resolve(scope(), token), "keys persist until delete_scope")


class ExpiryTest(unittest.TestCase):
    TTL = 10_000

    def setUp(self):
        self.clock = FakeClock()
        self.server = FakeRedisServer(clock=self.clock)
        self.client = FakeRedis(self.server)
        self.store = RedisTokenStore(self.client, tag_factory=tags("AAAAAA", "BBBBBB"), idle_ttl_ms=self.TTL)

    def pttl(self):
        return self.client.pttl(scope_key(self.server))

    def test_new_scope_key_ends_with_expiry_and_permanent_keys_have_none(self):
        self.store.get_or_create(scope(), "NAME", "Alice")
        self.assertEqual(self.TTL, self.pttl())
        self.assertEqual(-1, self.client.pttl("dlpgw:tags"))
        self.assertEqual(-1, self.client.pttl("dlpgw:c:AAAAAA"))
        self.assertEqual([scope_key(self.server)], list(self.server.deadlines))

    def test_activity_refreshes_the_idle_timer(self):
        token = self.store.get_or_create(scope(), "NAME", "Alice")
        for touch in (
            lambda: self.store.get_or_create(scope(), "NAME", "Alice"),
            lambda: self.store.get_or_create(scope(), "EMAIL", SECRET),
            lambda: self.store.resolve(scope(), token),
            lambda: self.store.resolve(scope(), "[NAME_9_AAAAAA]"),
            lambda: self.store.known_values(scope()),
        ):
            self.clock.advance(self.TTL - 1_000)
            touch()
            self.assertEqual(self.TTL, self.pttl())
        self.assertGreater(self.clock.now, 3 * self.TTL)
        self.assertEqual("Alice", self.store.resolve(scope(), token))

    def test_idle_scope_expires_and_old_tokens_stay_dead(self):
        alice = self.store.get_or_create(scope(), "NAME", "Alice")
        self.clock.advance(self.TTL + 1)
        self.assertIsNone(self.store.resolve(scope(), alice))
        self.assertEqual((), self.store.known_values(scope()))
        self.assertEqual([], scope_keys(self.server), "reads never recreate an expired scope")
        again = self.store.get_or_create(scope(), "NAME", "Alice")
        self.assertEqual("[NAME_1_BBBBBB]", again, "new token with a new tag")
        self.assertIsNone(self.store.resolve(scope(), alice))
        self.assertEqual({b"NAME": b"1"}, self.server.data[b"dlpgw:c:AAAAAA"], "counters survive expiry")
        self.assertEqual({b"AAAAAA", b"BBBBBB"}, self.server.data[b"dlpgw:tags"])
        self.assertTrue(all(b":s:" in key for key in self.server.deadlines))

    def test_delete_scope_never_refreshes_or_recreates(self):
        self.store.get_or_create(scope(), "NAME", "Alice")
        self.store.delete_scope(scope())
        self.store.delete_scope(scope())
        self.assertEqual([], scope_keys(self.server))
        self.assertEqual({}, self.server.deadlines)
        self.assertNotIn("pexpire", self.server.calls[-4:])

    def test_time_inside_one_exec_cannot_expire_a_refreshed_key(self):
        token = self.store.get_or_create(scope(), "NAME", "Alice")
        self.clock.advance(self.TTL)

        drifted = []

        def drift(name, args):
            if name == "hget" and not drifted:
                drifted.append(name)
                self.clock.advance(self.TTL - 1)

        drifting = RedisTokenStore(FakeRedis(self.server, before_command=drift), idle_ttl_ms=self.TTL)
        self.assertEqual("Alice", drifting.resolve(scope(), token))


class BoundaryTest(unittest.TestCase):
    """Design 29 test 6: an expiry or a delete at every boundary of every operation.

    Round-trip boundaries (before each standalone command and before each EXEC)
    get a delete from a second instance or a clock jump past the scope's
    deadline. Boundaries inside an EXEC, where no other client can act, get the
    largest clock drift a single server step could see (idle_ttl_ms - 1)."""

    TTL = 10_000

    def workload(self, store, minted):
        mine = scope()
        alice = store.get_or_create(mine, "NAME", "Alice")
        minted.append((alice, "Alice"))
        minted.append((store.get_or_create(mine, "NAME", "Alice"), "Alice"))
        minted.append((store.get_or_create(mine, "EMAIL", SECRET), SECRET))
        store.resolve(mine, alice)
        store.resolve(mine, "[NAME_9_AAAAAA]")
        store.known_values(mine)

    def run_with(self, inject_at, mode):
        clock = FakeClock()
        server = FakeRedisServer(clock=clock)
        deleter = RedisTokenStore(FakeRedis(server), idle_ttl_ms=self.TTL)
        ledger = {}
        state = {"count": 0, "in_exec": False, "injected": False}

        def hook(name, args):
            inside = server.in_exec
            check_invariants(self, server, ledger, at_boundary=not inside)
            index = state["count"]
            state["count"] += 1
            if index != inject_at:
                return
            state["injected"] = True
            if inside:
                clock.advance(self.TTL - 1)
            elif mode == "delete":
                deleter.delete_scope(scope())
            else:
                key = next(iter(scope_keys(server)), None)
                clock.advance((server.deadlines.get(key, clock.now) - clock.now) + 1)

        store = RedisTokenStore(
            FakeRedis(server, before_command=hook), tag_factory=tags(*(c * 6 for c in "ABCDEFGH")), idle_ttl_ms=self.TTL
        )
        minted = []
        errors = []
        try:
            self.workload(store, minted)
        except TokenStoreError as error:
            errors.append(str(error))
        # Keep going after the injection: the store must stay usable and correct.
        self.workload(store, minted)
        check_invariants(self, server, ledger)
        for token, value in minted:
            self.assertIn(store.resolve(scope(), token), (value, None))
        return state, errors

    def test_expiry_or_delete_at_every_boundary(self):
        state, _ = self.run_with(-1, "delete")
        total = state["count"]
        self.assertGreater(total, 40)
        for mode in ("delete", "expire"):
            for inject_at in range(total):
                with self.subTest(mode=mode, at=inject_at):
                    state, errors = self.run_with(inject_at, mode)
                    self.assertTrue(state["injected"])
                    self.assertTrue(all(error == INTEGRITY for error in errors), errors)


class RaceAndFaultTest(unittest.TestCase):
    def setUp(self):
        self.server = FakeRedisServer(clock=FakeClock())

    def live_tokens(self, value):
        return [f for f, v in self.server.data[scope_key(self.server)].items() if f.startswith(b"t:") and v == value]

    def test_two_instances_racing_on_one_value_get_one_token(self):
        state = {}

        def interleave(name, args):
            if name == "execute" and args.count("hsetnx") == 4 and not state:
                state["done"] = True
                winner.get_or_create(scope(), "NAME", "Alice")

        winner = RedisTokenStore(FakeRedis(self.server), tag_factory=tags("AAAAAA"), idle_ttl_ms=TTL)
        winner.get_or_create(scope(), "NAME", "Seed")
        loser = RedisTokenStore(FakeRedis(self.server, before_command=interleave), idle_ttl_ms=TTL)
        token = loser.get_or_create(scope(), "NAME", "Alice")
        self.assertEqual("[NAME_3_AAAAAA]", token)
        self.assertEqual([b"t:[NAME_3_AAAAAA]"], self.live_tokens(b"Alice"), "the loser removed its own t: field")
        check_invariants(self, self.server, {})

    def test_failed_loser_cleanup_leaves_an_orphan_bound_to_its_own_value(self):
        def interleave(name, args):
            if name == "execute" and args.count("hsetnx") == 4:
                winner.get_or_create(scope(), "NAME", "Alice")
            if name == "hdel":
                raise ConnectionError("fake: lost")

        winner = RedisTokenStore(FakeRedis(self.server), tag_factory=tags("AAAAAA"), idle_ttl_ms=TTL)
        winner.get_or_create(scope(), "NAME", "Seed")
        loser = RedisTokenStore(FakeRedis(self.server, before_command=interleave), idle_ttl_ms=TTL)
        with self.assertRaises(TokenStoreError) as caught:
            loser.get_or_create(scope(), "NAME", "Alice")
        self.assertEqual(UNAVAILABLE, str(caught.exception))
        self.assertEqual("Alice", winner.resolve(scope(), "[NAME_2_AAAAAA]"), "orphan maps only to its own value")
        self.assertEqual("[NAME_3_AAAAAA]", winner.get_or_create(scope(), "NAME", "Alice"))
        self.assertEqual((("NAME", "Alice"), ("NAME", "Seed")), winner.known_values(scope()))
        check_invariants(self, self.server, {})

    def faulty(self, fault, which):
        def exec_fault(names):
            kind = {4: "write", 2: "claim"}.get(names.count("hsetnx"))
            if kind is None:
                kind = "read" if names.count("hget") == 3 else "hit"
            return fault if kind == which else None

        return RedisTokenStore(FakeRedis(self.server, exec_fault=exec_fault), tag_factory=tags("AAAAAA"), idle_ttl_ms=TTL)

    def test_fail_before_exec_changes_no_scope_state(self):
        RedisTokenStore(FakeRedis(self.server), tag_factory=tags("AAAAAA"), idle_ttl_ms=TTL).get_or_create(scope(), "NAME", "Alice")
        for which, value in (("read", "Bob"), ("write", "Bob"), ("hit", "Alice")):
            with self.subTest(which=which):
                before = self.server.snapshot()[scope_key(self.server)]
                with self.assertRaises(TokenStoreError) as caught:
                    self.faulty("fail_before", which).get_or_create(scope(), "NAME", value)
                self.assertEqual(UNAVAILABLE, str(caught.exception))
                self.assertEqual(before, self.server.snapshot()[scope_key(self.server)])

    def test_lost_write_reply_is_recovered_by_the_next_call(self):
        store = self.faulty("fail_after", "write")
        with self.assertRaises(TokenStoreError) as caught:
            store.get_or_create(scope(), "NAME", "Alice")
        self.assertEqual(UNAVAILABLE, str(caught.exception))
        plain = RedisTokenStore(FakeRedis(self.server), idle_ttl_ms=TTL)
        self.assertEqual("[NAME_1_AAAAAA]", plain.get_or_create(scope(), "NAME", "Alice"))
        self.assertEqual(1, len(self.live_tokens(b"Alice")))
        check_invariants(self, self.server, {})

    def test_resent_write_exec_succeeds_without_integrity_error(self):
        for which in ("claim", "write", "read", "hit"):
            with self.subTest(which=which):
                self.server = FakeRedisServer(clock=FakeClock())
                store = self.faulty("resend_once", which)
                token = store.get_or_create(scope(), "NAME", "Alice")
                self.assertEqual(token, store.get_or_create(scope(), "NAME", "Alice"))
                self.assertEqual("[NAME_1_AAAAAA]", token)
                self.assertEqual(1, len(self.live_tokens(b"Alice")))
                check_invariants(self, self.server, {})

    def test_privacy_with_expiry(self):
        store = RedisTokenStore(FakeRedis(self.server), idle_ttl_ms=TTL)
        store.get_or_create(scope(), "EMAIL", SECRET)
        names = [n for key, content in self.server.snapshot().items() for n in (key, *content)]
        for private in (SECRET, TENANT, SESSION):
            self.assertFalse([n for n in names if private.encode() in n])
        self.assertTrue(all(b":s:" in key for key in self.server.deadlines))


if __name__ == "__main__":
    unittest.main()
