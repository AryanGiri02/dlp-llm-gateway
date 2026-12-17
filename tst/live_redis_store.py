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
"""

import importlib.util
import unittest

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
_RUN = {"inspector": None, "prefixes": []}


def setUpModule():
    if not live_redis.opted_in():  # an unclear flag value raises here
        return
    live_redis.live_url()
    if importlib.util.find_spec("redis") is None:
        raise live_redis.LiveRedisConfigError(live_redis.NO_CLIENT)
    _RUN["inspector"] = live_redis.inspect_client()


def tearDownModule():
    inspector = _RUN["inspector"]
    if inspector is None:
        return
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


if __name__ == "__main__":
    unittest.main()
