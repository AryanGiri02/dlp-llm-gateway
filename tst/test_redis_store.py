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
from dlp_gateway.redis_store import CLIENT_METHODS, RedisTokenStore
from dlp_gateway.store import TOKEN_PATTERN, TokenStore, TokenStoreError
from tst.fake_redis import DataError, FakeRedis, FakeRedisServer, ResponseError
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

        real = redis.Redis
        for name in CLIENT_METHODS:
            with self.subTest(method=name):
                real_params = list(inspect.signature(getattr(real, name)).parameters)
                fake_params = list(inspect.signature(getattr(FakeRedis, name)).parameters)
                self.assertEqual(real_params, fake_params)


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
            # After the loser takes counter 2, let the winner claim the value first.
            if name == "hsetnx" and isinstance(args[0], str) and args[0].endswith(":t") and not loser_holder.get("done"):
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
            if name == "hsetnx" and isinstance(args[1], str) and args[1] == "tag" and not state.get("done"):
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
        self.assertEqual("CCCCCC", TOKEN_PATTERN.fullmatch(carol).group("tag"), "the old tag is not reused")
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
            (ConnectionError("redis://:hunter2@db.internal"), "token store unavailable"),
        ):
            with self.subTest(reply=reply):
                client = Lying(reply)
                with self.assertRaises(TokenStoreError) as caught:
                    RedisTokenStore(client).get_or_create(scope(), "NAME", "Alice")
                self.assertEqual(reason, str(caught.exception))
                self.assertIsNone(caught.exception.__cause__)
                self.assertFalse([k for k in client.server.data if k.endswith((b":t", b":v"))], "nothing minted")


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

        client = Broken()
        store = RedisTokenStore(client)
        for run in (
            lambda: store.get_or_create(scope(), "EMAIL", SECRET),
            lambda: store.resolve(scope(), "[NAME_1_AAAAAA]"),
            lambda: store.delete_scope(scope()),
            lambda: store.known_values(scope()),
        ):
            before = len(client.server.calls)
            self.assert_safe(run, "token store unavailable")
            self.assertEqual(1, len(client.server.calls) - before, "no retry")

    def test_unexpected_replies_fail_closed(self):
        class Lying(FakeRedis):
            def __init__(self, broken, reply):
                super().__init__()
                self.broken, self.reply = broken, reply

            def _run(self, name, *args):
                if name == self.broken:
                    return self.reply
                return super()._run(name, *args)

        cases = (
            ("hsetnx", True, lambda s: s.get_or_create(scope(), "NAME", "Alice")),
            ("hsetnx", "1", lambda s: s.get_or_create(scope(), "NAME", "Alice")),
            ("hincrby", 0, lambda s: s.get_or_create(scope(), "NAME", "Alice")),
            ("sadd", None, lambda s: s.get_or_create(scope(), "NAME", "Alice")),
            ("hget", b"\xff\xfe", lambda s: s.resolve(scope(), "[NAME_1_AAAAAA]")),
            ("hget", 5, lambda s: s.resolve(scope(), "[NAME_1_AAAAAA]")),
        )
        for command, reply, run in cases:
            with self.subTest(command=command, reply=reply):
                self.assert_safe(lambda: run(RedisTokenStore(Lying(command, reply))), "token store: unexpected reply")
        store = RedisTokenStore(Lying("hgetall", [b"x"]))
        store.get_or_create(scope(), "NAME", "Alice")
        self.assert_safe(lambda: store.known_values(scope()), "token store: unexpected reply")

    def test_namespace_digest_collision_fails_closed(self):
        server = FakeRedisServer()
        store = RedisTokenStore(FakeRedis(server))
        token = store.get_or_create(scope(), "NAME", "Alice")
        meta = next(key for key in server.data if key.endswith(b":meta"))
        server.data[meta][b"scope"] = b'["tenant-evil","session-x"]'
        for run in (
            lambda: store.get_or_create(scope(), "NAME", "Alice"),
            lambda: store.resolve(scope(), token),
            lambda: store.known_values(scope()),
            lambda: store.delete_scope(scope()),
        ):
            self.assert_safe(run, "token store integrity check failed")
        self.assertIn(meta, server.data, "a colliding scope's data is not deleted")

    def test_value_digest_collision_fails_closed(self):
        server = FakeRedisServer()
        store = RedisTokenStore(FakeRedis(server))
        store.get_or_create(scope(), "NAME", "Alice")
        bob = store.get_or_create(scope(), "NAME", "Bob")
        values = next(key for key in server.data if key.endswith(b":v"))
        alice_field = next(field for field, token in server.data[values].items() if token != bob.encode())
        server.data[values][alice_field] = bob.encode()
        self.assert_safe(lambda: store.get_or_create(scope(), "NAME", "Alice"), "token store integrity check failed")
        server.data[values][alice_field] = b"[EMAIL_1_AAAAAA]"
        self.assert_safe(lambda: store.get_or_create(scope(), "NAME", "Alice"), "token store integrity check failed")

    def test_invalid_construction_is_rejected(self):
        for args, kwargs, reason in (
            ((object(),), {}, "redis store: invalid client"),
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


class FromUrlTest(unittest.TestCase):
    URL = "redis://:hunter2@db.internal:6379/0"

    def test_missing_redis_package_gives_install_hint(self):
        with mock.patch.dict(sys.modules, {"redis": None}):
            with self.assertRaises(TokenStoreError) as caught:
                RedisTokenStore.from_url(self.URL)
        self.assertEqual("redis store unavailable: install the redis extra", str(caught.exception))
        self.assertIsNone(caught.exception.__cause__)

    def test_from_url_uses_redis_py_without_keeping_the_url(self):
        seen = {}

        class Redis(FakeRedis):
            @classmethod
            def from_url(cls, url, **kwargs):
                seen.update(url=url, kwargs=kwargs)
                return cls()

        module = types.SimpleNamespace(Redis=Redis)
        with mock.patch.dict(sys.modules, {"redis": module}):
            store = RedisTokenStore.from_url(self.URL, key_prefix="demo")
        self.assertEqual({"url": self.URL, "kwargs": {"decode_responses": False}}, seen)
        self.assertNotIn("hunter2", repr(store) + repr(vars(store)))
        self.assertEqual("Alice", store.resolve(scope(), store.get_or_create(scope(), "NAME", "Alice")))

    def test_bad_url_errors_hide_the_url(self):
        class Redis:
            @classmethod
            def from_url(cls, url, **kwargs):
                raise ValueError(f"bad url {url}")

        with mock.patch.dict(sys.modules, {"redis": types.SimpleNamespace(Redis=Redis)}):
            for url in (self.URL, "", None):
                with self.subTest(url=url):
                    with self.assertRaises(TokenStoreError) as caught:
                        RedisTokenStore.from_url(url)
                    self.assertEqual("redis store: invalid url", str(caught.exception))
                    self.assertNotIn("hunter2", repr(caught.exception.args))
                    self.assertIsNone(caught.exception.__cause__)

    def test_module_import_does_not_load_redis(self):
        self.assertNotIn("redis", vars(redis_store))
        self.assertIsInstance(RedisTokenStore(FakeRedis()), TokenStore)


class GatewaySubstitutionTest(unittest.TestCase):
    def test_demo_session_runs_on_the_redis_store(self):
        from dlp_gateway import demo
        from dlp_gateway.detector import CompositeDetector, ContactNameDetector, PatternDetector, PresidioDetector

        class NoNames:
            def analyze(self, text, language, entities, score_threshold):
                return []

        server = FakeRedisServer()
        detector = CompositeDetector(PatternDetector(), ContactNameDetector(), PresidioDetector(NoNames()))
        out = io.StringIO()
        code = demo.run_demo(
            ["Please make my manager my emergency contact.", "Please make Blake Sample my emergency contact.", "exit"],
            out=out,
            detector=detector,
            store=RedisTokenStore(FakeRedis(server)),
            tenant_id="demo-tenant-redis",
            session_id="demo-session-redis",
        )
        output = out.getvalue()
        self.assertEqual(0, code, output)
        self.assertEqual(2, output.count(": PASS"))
        self.assertFalse([key for key in server.data if b":s:" in key], "session close deleted the scope keys")


if __name__ == "__main__":
    unittest.main()
