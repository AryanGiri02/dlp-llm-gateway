"""Offline tests for the opt-in live Redis harness (tst/live_redis.py).

These run in normal discovery on FakeRedis or on redis-py with every name
lookup and connect refused, so they need no server and open no socket. All
URLs, hosts and passwords are synthetic; the .invalid domain never resolves.
"""

import fnmatch
import importlib.util
import inspect
import io
import json
import logging
import os
import socket
import subprocess
import sys
import threading
import traceback
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from dlp_gateway import redis_store
from dlp_gateway.redis_store import RedisTokenStore
from dlp_gateway.store import TokenStoreError
from tst import live_redis, live_redis_latency
from tst.fake_redis import FakeClock, FakeRedis, FakeRedisServer
from tst.live_redis import (
    BACKSTOP_MS,
    FLAG_VAR,
    URL_VAR,
    Inspector,
    LiveRedisConfigError,
    LiveRedisError,
    cleanup,
    live_url,
    make_live_store,
    new_prefix,
    opted_in,
    sweep,
)
from tst.store_contract import scope

FAKE_PASSWORD = "zz-fake-pass-0001"
FAKE_HOST = "db.dlpv21.invalid"
# Built from parts so no credential-bearing URL literal sits in the source.
FAKE_URL = "rediss://default:" + FAKE_PASSWORD + "@" + FAKE_HOST + ":6380"
PLAIN_URL = "redis://default:" + FAKE_PASSWORD + "@" + FAKE_HOST + ":6379"
PRIVATE = (FAKE_PASSWORD, FAKE_HOST, "default:", ":6380", ":6379")
RUN = "dlpv21-202612180930-1a2b3c4d"
OTHER_RUN = "dlpv21-202612180930-ffffffff"
REPO = Path(__file__).resolve().parent.parent
RUN_TIME = datetime(2026, 12, 18, 9, 30, tzinfo=UTC)  # the stamp in RUN and OTHER_RUN
LATER = RUN_TIME + timedelta(minutes=60)


def env(flag="1", url=FAKE_URL):
    values = {}
    if flag is not None:
        values[FLAG_VAR] = flag
    if url is not None:
        values[URL_VAR] = url
    return values


def text_of(error):
    return str(error) + repr(error) + repr(error.args)


class GatingTest(unittest.TestCase):
    def test_off_unless_flag_is_exactly_one(self):
        for flag in (None, "", "0"):
            with self.subTest(flag=flag):
                self.assertFalse(opted_in(env(flag=flag)))
        self.assertTrue(opted_in(env()))

    def test_unclear_flag_values_fail_loudly(self):
        for flag in ("true", "yes", "on", " 1", "1 ", "2", "01"):
            with self.subTest(flag=flag):
                with self.assertRaises(LiveRedisConfigError) as caught:
                    opted_in(env(flag=flag))
                self.assertEqual(live_redis.BAD_FLAG, str(caught.exception))

    def test_url_is_withheld_when_not_opted_in(self):
        for flag in (None, "", "0"):
            with self.subTest(flag=flag):
                with self.assertRaises(LiveRedisConfigError) as caught:
                    live_url(env(flag=flag))
                self.assertEqual(live_redis.NOT_OPTED_IN, str(caught.exception))

    def test_opted_in_without_url_fails_loudly(self):
        for url in (None, ""):
            with self.subTest(url=url):
                with self.assertRaises(LiveRedisConfigError) as caught:
                    live_url(env(url=url))
                self.assertEqual(live_redis.MISSING_URL, str(caught.exception))

    def test_only_rediss_urls_are_accepted(self):
        for url in (PLAIN_URL, "unix:///run/redis.sock", FAKE_HOST + ":6380", "rediss:/" + FAKE_HOST, "http://x"):
            with self.subTest(url=url):
                with self.assertRaises(LiveRedisConfigError) as caught:
                    live_url(env(url=url))
                self.assertEqual(live_redis.NOT_TLS, str(caught.exception))
        self.assertEqual(FAKE_URL, live_url(env()))
        upper = "REDISS://" + FAKE_URL[9:]
        self.assertEqual(upper, live_url(env(url=upper)))

    def test_config_errors_never_contain_the_url(self):
        for values in (env(flag="yes"), env(flag="0"), env(url=""), env(url=PLAIN_URL)):
            with self.subTest(keys=sorted(values)):
                with self.assertRaises(LiveRedisConfigError) as caught:
                    live_url(values)
                for private in PRIVATE:
                    self.assertNotIn(private, text_of(caught.exception))
                self.assertIsNone(caught.exception.__cause__)

    def test_reads_the_process_environment_by_default(self):
        with mock.patch.dict(os.environ, env(), clear=False):
            self.assertEqual(FAKE_URL, live_url())
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertFalse(opted_in())


class PrefixTest(unittest.TestCase):
    def test_shape_matches_the_adapter_prefix_rule(self):
        prefix = new_prefix()
        self.assertEqual(28, len(prefix))
        self.assertRegex(prefix, live_redis.PREFIX_PATTERN)
        self.assertIsNotNone(redis_store._PREFIX.fullmatch(prefix))
        self.assertTrue(fnmatch.fnmatchcase(prefix, live_redis.SWEEP_MATCH))

    def test_stamp_is_utc(self):
        ist = timezone(timedelta(hours=5, minutes=30))
        prefix = new_prefix(datetime(2026, 12, 18, 15, 0, tzinfo=ist))
        self.assertTrue(prefix.startswith("dlpv21-202612180930-"), prefix)
        self.assertTrue(new_prefix(datetime(2026, 1, 2, 3, 4, tzinfo=UTC)).startswith("dlpv21-202601020304-"))

    def test_prefixes_are_unique(self):
        moment = datetime(2026, 12, 18, 9, 30, tzinfo=UTC)
        self.assertEqual(2000, len({new_prefix(moment) for _ in range(2000)}))


class MakeLiveStoreTest(unittest.TestCase):
    def test_not_opted_in_never_builds_a_store(self):
        with mock.patch.object(RedisTokenStore, "from_url") as from_url:
            for values in (env(flag=None), env(url=None), env(url=PLAIN_URL)):
                with self.subTest(keys=sorted(values)):
                    with self.assertRaises(LiveRedisConfigError):
                        make_live_store(RUN, environ=values)
        from_url.assert_not_called()

    def test_only_run_prefixes_are_allowed(self):
        with mock.patch.object(RedisTokenStore, "from_url") as from_url:
            for prefix in ("dlpgw", "dlpv21", "dlpv21-*", RUN + "x", RUN.upper(), RUN + ":s", "", None):
                with self.subTest(prefix=prefix):
                    with self.assertRaises(LiveRedisError) as caught:
                        make_live_store(prefix, environ=env())
                    self.assertEqual(live_redis.BAD_PREFIX, str(caught.exception))
        from_url.assert_not_called()

    def test_builds_through_the_merged_from_url(self):
        with mock.patch.object(RedisTokenStore, "from_url", return_value="store") as from_url:
            self.assertEqual("store", make_live_store(RUN, environ=env(), idle_ttl_ms=60_000))
        from_url.assert_called_once_with(FAKE_URL, key_prefix=RUN, idle_ttl_ms=60_000)


def populate(server, prefix, sessions=2):
    store = RedisTokenStore(FakeRedis(server), key_prefix=prefix)
    for index in range(sessions):
        store.get_or_create(scope(tenant="tenant-live", session=f"session-{index}"), "EMAIL", f"zz-person-{index}@example.test")
    return store


def keys_under(server, prefix):
    return sorted(key for key in server.snapshot() if key.startswith(prefix.encode() + b":"))


class CleanupTest(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.server = FakeRedisServer(self.clock)
        populate(self.server, RUN)
        populate(self.server, OTHER_RUN)
        populate(self.server, "dlpgw")
        populate(self.server, "dlpv21")
        self.mine = keys_under(self.server, RUN)
        self.others = {k: v for k, v in self.server.snapshot().items() if k not in self.mine}

    def test_removes_only_its_own_prefix(self):
        self.assertEqual(5, len(self.mine), "two scope hashes, two counter hashes, one tag set")
        removed = cleanup(RUN, Inspector(FakeRedis(self.server)))
        self.assertEqual(len(self.mine), removed)
        self.assertEqual([], keys_under(self.server, RUN))
        self.assertEqual(self.others, self.server.snapshot())

    def test_backstop_expiry_is_set_and_checked_before_any_delete(self):
        seen = []
        client = FakeRedis(self.server, before_command=lambda name, args: seen.append((name, args)))
        cleanup(RUN, Inspector(client))
        names = [name for name, _ in seen]
        first_delete = names.index("delete")
        self.assertEqual(["scan"], names[:1])
        self.assertEqual({"pexpire", "pttl"}, set(names[1:first_delete]))
        self.assertEqual(len(self.mine), names.count("pexpire"))
        self.assertTrue(all(args[1] == BACKSTOP_MS for name, args in seen if name == "pexpire"))
        self.assertEqual("scan", names[-1], "re-scans after deleting")

    def test_missing_backstop_fails_before_deleting(self):
        class NoExpiry(FakeRedis):
            def pexpire(self, name, time, nx=False, xx=False, gt=False, lt=False):
                return True

        with self.assertRaises(LiveRedisError) as caught:
            cleanup(RUN, Inspector(NoExpiry(self.server)))
        self.assertEqual(live_redis.NO_BACKSTOP, str(caught.exception))
        self.assertEqual(self.mine, keys_under(self.server, RUN))

    def test_backstop_alone_removes_keys_if_delete_never_happens(self):
        class NoDelete(FakeRedis):
            def delete(self, *names):
                return 0

        with self.assertRaises(LiveRedisError) as caught:
            cleanup(RUN, Inspector(NoDelete(self.server)))
        self.assertEqual(live_redis.LEFTOVER, str(caught.exception))
        self.assertEqual(self.mine, keys_under(self.server, RUN))
        self.clock.advance(BACKSTOP_MS + 1)
        self.assertEqual([], keys_under(self.server, RUN))

    def test_a_key_that_expires_mid_cleanup_is_not_an_error(self):
        populate(self.server, RUN)
        store = RedisTokenStore(FakeRedis(self.server), key_prefix=RUN, idle_ttl_ms=1_000)
        store.get_or_create(scope(tenant="tenant-live", session="session-ttl"), "EMAIL", "zz-person-9@example.test")
        # Raw scope keys may vanish between SCAN and PEXPIRE: PTTL -2 is accepted.
        original = FakeRedis._pexpire

        def expire_some(client, name, time):
            if b":s:" in name:
                client.server.remove(name)
                return False
            return original(client, name, time)

        with mock.patch.object(FakeRedis, "_pexpire", expire_some):
            cleanup(RUN, Inspector(FakeRedis(self.server)))
        self.assertEqual([], keys_under(self.server, RUN))

    def test_refuses_anything_but_one_exact_run_prefix(self):
        for prefix in ("dlpgw", "dlpv21", "dlpv21-*", "*", RUN + "*", RUN + ":", "", None, RUN.upper()):
            with self.subTest(prefix=prefix):
                with self.assertRaises(LiveRedisError) as caught:
                    cleanup(prefix, Inspector(FakeRedis(self.server)))
                self.assertEqual(live_redis.BAD_PREFIX, str(caught.exception))
        self.assertNotIn("delete", self.server.calls)
        self.assertNotIn("scan", self.server.calls)

    def test_empty_prefix_cleanup_is_a_no_op(self):
        self.assertEqual(0, cleanup("dlpv21-202612180930-00000000", Inspector(FakeRedis(self.server))))
        self.assertNotIn("delete", self.server.calls)


class SweepTest(unittest.TestCase):
    def setUp(self):
        self.server = FakeRedisServer()
        populate(self.server, RUN, sessions=1)
        populate(self.server, OTHER_RUN, sessions=3)
        populate(self.server, "dlpgw")
        # Look-alikes that are not exact run prefixes are never touched.
        client = FakeRedis(self.server)
        for key in ("dlpv21-bad:x", RUN + "0:x", "dlpv21-202612180930-1A2B3C4D:x", "dlpv21-202612180930-1a2b3c4d"):
            client.hsetnx(key, "f", "v")
        self.before = self.server.snapshot()

    def test_dry_run_lists_counts_and_changes_nothing(self):
        counts = sweep(Inspector(FakeRedis(self.server)))
        self.assertEqual({RUN: 3, OTHER_RUN: 7}, counts)
        self.assertEqual(self.before, self.server.snapshot())

    def test_delete_removes_only_exact_run_prefixes(self):
        self.assertEqual({RUN: 3, OTHER_RUN: 7}, sweep(Inspector(FakeRedis(self.server)), delete=True, now=LATER))
        after = self.server.snapshot()
        self.assertEqual([], keys_under(self.server, RUN) + keys_under(self.server, OTHER_RUN))
        self.assertEqual({k: v for k, v in self.before.items() if k in after}, after)
        self.assertEqual(len(self.before) - 10, len(after))
        self.assertEqual({}, sweep(Inspector(FakeRedis(self.server))))

    def test_delete_skips_prefixes_younger_than_the_minimum_age(self):
        for now in (RUN_TIME, RUN_TIME + timedelta(minutes=59, seconds=59), RUN_TIME - timedelta(days=1)):
            with self.subTest(now=now):
                self.assertEqual({RUN: 3, OTHER_RUN: 7}, sweep(Inspector(FakeRedis(self.server)), delete=True, now=now))
                self.assertEqual(self.before, self.server.snapshot())
        sweep(Inspector(FakeRedis(self.server)), delete=True, min_age_minutes=0, now=RUN_TIME)
        self.assertEqual([], keys_under(self.server, RUN))

    def test_minimum_age_is_validated(self):
        for bad in (-1, 10_081, True, 1.5, None):
            with self.subTest(bad=bad):
                with self.assertRaises(LiveRedisError):
                    sweep(Inspector(FakeRedis(self.server)), delete=True, min_age_minutes=bad)
        self.assertTrue(live_redis.old_enough(RUN, 60, LATER))
        self.assertFalse(live_redis.old_enough(RUN, 61, LATER))
        with self.assertRaises(LiveRedisError):
            live_redis.old_enough("dlpgw", 0, LATER)

    def test_cli_delete_removes_only_old_prefixes(self):
        old = "dlpv21-202001010000-0123abcd"
        populate(self.server, old, sessions=1)
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            rc = live_redis.main(["sweep", "--delete"], inspector=Inspector(FakeRedis(self.server)))
        self.assertEqual(0, rc)
        lines = out.getvalue().splitlines()
        self.assertIn(f"{old}: 3 keys removed", lines)
        self.assertIn(f"{RUN}: 3 keys kept (younger than the minimum age)", lines)
        self.assertEqual("total: 13 keys found under 3 run prefixes, 3 removed", lines[-1])
        self.assertEqual([], keys_under(self.server, old))
        self.assertEqual(self.before, self.server.snapshot())

    def test_cli_lists_prefixes_and_counts_only(self):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = live_redis.main(["sweep"], inspector=Inspector(FakeRedis(self.server)))
        self.assertEqual(0, rc)
        self.assertEqual(
            [f"{RUN}: 3 keys found", f"{OTHER_RUN}: 7 keys found", "total: 10 keys found under 2 run prefixes"],
            out.getvalue().splitlines(),
        )
        self.assertEqual("", err.getvalue())
        self.assertEqual(self.before, self.server.snapshot())

    def test_cli_fails_with_fixed_text_when_not_configured(self):
        for values, message in ((env(flag=None), live_redis.NOT_OPTED_IN), (env(url=PLAIN_URL), live_redis.NOT_TLS)):
            with self.subTest(message=message):
                out, err = io.StringIO(), io.StringIO()
                with redirect_stdout(out), redirect_stderr(err):
                    rc = live_redis.main(["sweep", "--delete"], environ=values)
                self.assertEqual(2, rc)
                self.assertEqual(message + "\n", err.getvalue())
                self.assertEqual("", out.getvalue())


class InspectorTest(unittest.TestCase):
    def test_client_errors_become_fixed_text(self):
        class Broken:
            def _fail(self, *args, **kwargs):
                raise ConnectionError(f"Error connecting to {FAKE_HOST}:6380 with {FAKE_PASSWORD}")

            pttl = pexpire = delete = ping = scan_iter = _fail

        inspector = Inspector(Broken())
        for call in (
            lambda: inspector.keys("dlpv21-*"),
            lambda: inspector.pttl("k"),
            lambda: inspector.exists("k"),
            lambda: inspector.pexpire("k", 1),
            lambda: inspector.delete("k"),
            lambda: inspector.ping(),
        ):
            with self.assertRaises(LiveRedisError) as caught:
                call()
            self.assertEqual(live_redis.UNAVAILABLE, str(caught.exception))
            self.assertIsNone(caught.exception.__cause__)
            self.assertTrue(caught.exception.__suppress_context__)
        self.assertEqual("Inspector()", repr(inspector))

    def test_scan_failing_mid_iteration_is_wrapped(self):
        def scan_iter(match=None, count=None):
            yield b"dlpv21-x:1"
            raise TimeoutError(FAKE_HOST)

        with self.assertRaises(LiveRedisError):
            Inspector(mock.Mock(scan_iter=scan_iter)).keys("*")

    def test_unexpected_pttl_reply_fails_closed(self):
        for reply in (None, b"5", True, 1.5):
            with self.subTest(reply=reply):
                with self.assertRaises(LiveRedisError):
                    Inspector(mock.Mock(pttl=mock.Mock(return_value=reply))).pttl("k")

    def test_non_utf8_key_names_get_their_own_fixed_text(self):
        def scan_iter(match=None, count=None):
            yield b"dlpv21-\xff:1"

        with self.assertRaises(LiveRedisError) as caught:
            Inspector(mock.Mock(scan_iter=scan_iter)).keys("*")
        self.assertEqual(live_redis.BAD_KEY, str(caught.exception))

    def test_exists_and_keys_on_the_fake(self):
        server = FakeRedisServer()
        populate(server, RUN, sessions=1)
        inspector = Inspector(FakeRedis(server, decode_responses=True))
        found = inspector.keys(RUN + ":*")
        self.assertEqual(3, len(found))
        self.assertTrue(all(isinstance(key, str) for key in found))
        self.assertTrue(inspector.exists(found[0]))
        self.assertFalse(inspector.exists(RUN + ":missing"))
        self.assertEqual(0, inspector.delete())


class FakeScanAndExpireTest(unittest.TestCase):
    def test_scan_iter_matches_globs_and_skips_expired_keys(self):
        clock = FakeClock()
        client = FakeRedis(FakeRedisServer(clock))
        for key in ("a:1", "a:2", "ab:1", "b:1"):
            client.hsetnx(key, "f", "v")
        self.assertEqual([b"a:1", b"a:2"], list(client.scan_iter(match="a:*")))
        self.assertEqual(4, len(list(client.scan_iter())))
        self.assertTrue(client.pexpire("a:1", 10))
        self.assertFalse(client.pexpire("missing", 10))
        self.assertEqual(10, client.pttl("a:1"))
        clock.advance(11)
        self.assertEqual([b"a:2"], list(client.scan_iter(match=b"a:*")))

    @unittest.skipUnless(importlib.util.find_spec("redis"), "redis-py not installed")
    def test_fake_signatures_match_redis_py(self):
        import redis

        for name in ("pexpire", "scan_iter"):
            with self.subTest(name=name):
                real = [(p.name, p.kind, p.default) for p in inspect.signature(getattr(redis.Redis, name)).parameters.values()]
                fake = [(p.name, p.kind, p.default) for p in inspect.signature(getattr(FakeRedis, name)).parameters.values()]
                self.assertEqual(real, fake)


@unittest.skipUnless(importlib.util.find_spec("redis"), "redis-py not installed")
class RealRedisPyInspectorTest(unittest.TestCase):
    """inspect_client on the real redis-py: no server; name lookups and connects are refused."""

    def setUp(self):
        redis_logger = logging.getLogger("redis")
        self.addCleanup(redis_logger.setLevel, redis_logger.level)
        redis_logger.setLevel(logging.NOTSET)
        self.lookups = []

        def refuse(*args, **kwargs):
            self.lookups.append(1)
            raise OSError("refused by test")

        for target in ("socket.getaddrinfo", "socket.socket.connect", "socket.create_connection"):
            patcher = mock.patch(target, refuse)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_inspector_uses_verified_tls_and_opens_nothing_when_built(self):
        import ssl

        from redis.connection import SSLConnection

        inspector = live_redis.inspect_client(environ=env())
        pool = inspector._client.connection_pool
        self.assertIs(SSLConnection, pool.connection_class)
        conn = pool.make_connection()
        self.assertEqual((ssl.CERT_REQUIRED, True), (conn.cert_reqs, conn.check_hostname))
        self.assertEqual((2.0, 2.0, 1), (conn.socket_timeout, conn.socket_connect_timeout, conn.retry.get_retries()))
        self.assertEqual([], self.lookups)

    def test_unreachable_server_fails_with_fixed_text_and_no_secrets(self):
        records = []
        handler = logging.Handler(logging.DEBUG)
        handler.emit = lambda record: records.append(record.getMessage())
        root = logging.getLogger()
        self.addCleanup(root.removeHandler, handler)
        self.addCleanup(root.setLevel, root.level)
        root.addHandler(handler)
        root.setLevel(logging.DEBUG)
        inspector = live_redis.inspect_client(environ=env())
        for call in (inspector.ping, lambda: inspector.keys("dlpv21-*"), lambda: cleanup(RUN, inspector)):
            with self.assertRaises(LiveRedisError) as caught:
                call()
            self.assertEqual(live_redis.UNAVAILABLE, str(caught.exception))
            text = text_of(caught.exception) + "\n".join(records)
            for private in PRIVATE:
                self.assertNotIn(private, text)
        self.assertGreater(len(self.lookups), 0)

    def test_verification_off_and_limit_options_are_refused(self):
        for query, message in (
            ("?ssl_cert_reqs=none", "redis store: tls verification options are not allowed in the url"),
            ("?ssl_check_hostname=false", "redis store: tls verification options are not allowed in the url"),
            ("?socket_timeout=60", "redis store: set timeouts and retries as arguments, not in the url"),
        ):
            with self.subTest(query=query):
                with self.assertRaises(TokenStoreError) as caught:
                    live_redis.inspect_client(environ=env(url=FAKE_URL + query))
                self.assertEqual(message, str(caught.exception))
        self.assertEqual([], self.lookups)


class QuietRedisLogsTest(unittest.TestCase):
    def test_holds_the_redis_logger_at_error_and_keeps_stricter_levels(self):
        redis_logger = logging.getLogger("redis")
        self.addCleanup(redis_logger.setLevel, redis_logger.level)
        for start, expected in ((logging.NOTSET, logging.ERROR), (logging.INFO, logging.ERROR), (logging.CRITICAL, logging.CRITICAL)):
            with self.subTest(start=start):
                redis_logger.setLevel(start)
                self.assertEqual(start, live_redis.quiet_redis_logs())
                self.assertEqual(expected, redis_logger.level)

    def test_a_hello_fallback_style_warning_is_not_emitted(self):
        redis_logger = logging.getLogger("redis")
        self.addCleanup(redis_logger.setLevel, redis_logger.level)
        records = []
        handler = logging.Handler(logging.DEBUG)
        handler.emit = lambda record: records.append(record.getMessage())
        root = logging.getLogger()
        self.addCleanup(root.removeHandler, handler)
        root.addHandler(handler)
        redis_logger.setLevel(logging.NOTSET)
        live_redis.quiet_redis_logs()
        logging.getLogger("redis.connection").warning("Server/proxy at %s does not support HELLO", FAKE_HOST)
        self.assertEqual([], records)


class LogFloorCase:
    """Mixin: the live module's ERROR floor, root at WARNING, every other root handler detached."""

    def setUp(self):
        root, redis_logger = logging.getLogger(), logging.getLogger("redis")
        self.addCleanup(root.setLevel, root.level)
        self.addCleanup(redis_logger.setLevel, redis_logger.level)
        redis_logger.setLevel(logging.NOTSET)
        live_redis.quiet_redis_logs()  # the live module's normal ERROR floor
        root.setLevel(logging.WARNING)
        # These tests log synthetic secrets on purpose: detach every other root
        # handler, so only captured_logs() ever sees them.
        saved = list(root.handlers)
        for handler in saved:
            root.removeHandler(handler)
        self.addCleanup(lambda: [root.addHandler(handler) for handler in saved])
        self.handlers = []

    def assert_restored(self):
        self.assertEqual(logging.ERROR, logging.getLogger("redis").level)
        self.assertEqual(logging.WARNING, logging.getLogger().level)
        self.assertEqual(self.handlers, logging.getLogger().handlers)


class CapturedLogsTest(LogFloorCase, unittest.TestCase):
    """live_redis.captured_logs (T4's leak capture) sees redis-py at INFO, never DEBUG, then restores the floor."""

    def test_redis_info_and_warning_records_are_captured_and_debug_is_not(self):
        connection = logging.getLogger("redis.connection")
        other = logging.getLogger("dlpv21.other")
        with live_redis.captured_logs() as records:
            self.assertEqual(logging.INFO, logging.getLogger("redis").level)
            connection.debug("debug %s", FAKE_HOST)
            connection.info("info %s", FAKE_PASSWORD)
            connection.warning("Server/proxy at %s does not support HELLO", FAKE_HOST + ":6380")
            other.debug("other debug")
        self.assertEqual(
            ["info " + FAKE_PASSWORD, "Server/proxy at " + FAKE_HOST + ":6380 does not support HELLO", "other debug"],
            records,
        )
        self.assert_restored()
        connection.warning("after %s", FAKE_HOST)
        self.assertEqual(3, len(records), "nothing is captured after exit")

    def test_levels_and_handler_are_restored_when_the_call_raises(self):
        with self.assertRaises(TokenStoreError):
            with live_redis.captured_logs():
                raise TokenStoreError("token store unavailable")
        self.assert_restored()

    def test_a_previous_debug_level_is_restored_but_not_used(self):
        redis_logger = logging.getLogger("redis")
        redis_logger.setLevel(logging.DEBUG)
        with live_redis.captured_logs() as records:
            self.assertEqual(logging.INFO, redis_logger.level)
            logging.getLogger("redis.connection").debug("debug %s", FAKE_HOST)
        self.assertEqual([], records)
        self.assertEqual(logging.DEBUG, redis_logger.level)

    @unittest.skipUnless(importlib.util.find_spec("redis"), "redis-py not installed")
    def test_capture_entered_after_from_url_uses_the_info_floor(self):
        store = RedisTokenStore.from_url(FAKE_URL, key_prefix="dlpgw")  # raises the redis logger to INFO at most
        self.addCleanup(store._client.close)
        with live_redis.captured_logs():
            self.assertEqual(logging.INFO, logging.getLogger("redis").level)
        self.assert_restored()


WRONG_PASSWORD_ENCODED = FAKE_PASSWORD + "%40x"  # percent-encoded in the URL
WRONG_PASSWORD_DECODED = FAKE_PASSWORD + "@x"  # what redis-py sends in AUTH
WRONG_URL = "rediss://default:" + WRONG_PASSWORD_ENCODED + "@" + FAKE_HOST + ":6380"
WRONG_PRIVATE = (
    FAKE_HOST,
    FAKE_HOST + ":6380",
    WRONG_PASSWORD_ENCODED,
    WRONG_PASSWORD_DECODED,
    WRONG_URL,
    "zz-person-0@example.test",
)
WRONGPASS_REPLY = b"-WRONGPASS invalid username-password pair or user is disabled.\r\n"


def wrongpass_server(served):
    """A stand-in for redis-py's Connection._connect: a socketpair whose far end refuses every command.

    Only _connect is replaced; redis-py's real AUTH/HELLO handshake, reply
    parsing, retry and logging run unchanged, and no name lookup or network
    connect is made.
    """

    def connect(self):
        near, far = socket.socketpair()

        def serve():
            try:
                with far:
                    while far.recv(65536):
                        served.append(1)
                        far.sendall(WRONGPASS_REPLY)
            except OSError:
                pass

        threading.Thread(target=serve, name="dlpv21-wrongpass", daemon=True).start()
        return near

    return connect


T4_CHILD = """
import json, socket, sys, unittest
lookups, served = [], []
def refuse(*args, **kwargs):
    lookups.append(1)
    raise OSError("refused by test")
for name in ("getaddrinfo", "gethostbyname", "gethostbyname_ex", "create_connection"):
    setattr(socket, name, refuse)
socket.socket.connect = refuse
socket.socket.connect_ex = refuse
import logging
import redis.connection
from tst.test_live_redis_harness import wrongpass_server
redis.connection.Connection._connect = wrongpass_server(served)
redis.connection.SSLConnection._connect = wrongpass_server(served)
import tst.live_redis_store as live

class NoKeys:
    def __getattr__(self, name):
        return lambda *args, **kwargs: []

live._RUN["redis_log_level"] = live.live_redis.quiet_redis_logs()
live._RUN["inspector"] = NoKeys()
test = live.LiveTransportTest("test_t4_wrong_password_fails_closed_and_exposes_nothing")
result = unittest.TestResult()
test.run(result)
print(json.dumps({
    "ok": result.wasSuccessful(), "ran": result.testsRun, "skipped": len(result.skipped),
    "problems": [str(error).strip().splitlines()[-1] for _, error in result.failures + result.errors],
    "redis_level": logging.getLogger("redis").level, "lookups": len(lookups), "served": len(served),
}))
"""


@unittest.skipUnless(importlib.util.find_spec("redis"), "redis-py not installed")
class WrongPasswordServerTest(LogFloorCase, unittest.TestCase):
    """T4's path on real redis-py against a simulated server that answers WRONGPASS (no network)."""

    def setUp(self):
        super().setUp()
        from redis.connection import Connection, SSLConnection

        self.served, self.lookups = [], []

        def refuse(*args, **kwargs):
            self.lookups.append(1)
            raise OSError("refused by test")

        for target in ("socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyname_ex", "socket.create_connection"):
            patcher = mock.patch(target, refuse)
            patcher.start()
            self.addCleanup(patcher.stop)
        for cls in (Connection, SSLConnection):
            patcher = mock.patch.object(cls, "_connect", wrongpass_server(self.served))
            patcher.start()
            self.addCleanup(patcher.stop)

    def wrong_store(self):
        store = RedisTokenStore.from_url(WRONG_URL, key_prefix="dlpgw")  # holds the redis logger at INFO or stricter
        self.addCleanup(store._client.close)
        return store

    def fail_closed(self, store):
        with self.assertRaises(TokenStoreError) as caught:
            store.get_or_create(scope(), "EMAIL", "zz-person-0@example.test")
        error = caught.exception
        self.assertEqual("token store unavailable", str(error))
        self.assertIsNone(error.__cause__)
        self.assertGreater(len(self.served), 0, "the simulated server was never reached")
        return error

    def assert_absent(self, text):
        for index, value in enumerate(WRONG_PRIVATE):
            # Fixed message: never let a failure print the secret itself.
            self.assertFalse(value in text, f"private value #{index} leaked")

    def test_t4_capture_sees_no_host_password_or_value(self):
        # T4's order: build the store first, then capture only the failing call.
        store = self.wrong_store()
        with live_redis.captured_logs() as records:
            self.assertEqual(logging.INFO, logging.getLogger("redis").level)
            error = self.fail_closed(store)
        text = "\n".join([str(error), repr(error), repr(store), *traceback.format_exception(error), *records])
        self.assert_absent(text)
        self.assertEqual([], self.lookups)
        self.assert_restored()

    def test_the_same_failure_at_debug_names_the_host(self):
        # Control: proves the simulated failure reaches the record T4 must not capture.
        records = []
        handler = logging.Handler(logging.DEBUG)
        handler.emit = lambda record: records.append(record.getMessage())
        root, redis_logger = logging.getLogger(), logging.getLogger("redis")
        store = self.wrong_store()
        root.addHandler(handler)
        redis_logger.setLevel(logging.DEBUG)
        try:
            self.fail_closed(store)
        finally:
            root.removeHandler(handler)
            redis_logger.setLevel(logging.ERROR)
        self.assertTrue(any(FAKE_HOST in record for record in records), "no DEBUG record named the host")
        self.assertFalse(any(WRONG_PASSWORD_DECODED in record for record in records), "a DEBUG record named the password")
        self.assert_restored()

    def test_the_real_t4_method_passes_and_restores_the_error_floor(self):
        environ = {k: v for k, v in os.environ.items() if k not in (FLAG_VAR, URL_VAR)}
        environ.update({FLAG_VAR: "1", URL_VAR: FAKE_URL, "PYTHONPATH": os.pathsep.join([str(REPO / "src"), str(REPO)])})
        result = subprocess.run(
            [sys.executable, "-c", T4_CHILD], cwd=REPO, env=environ, capture_output=True, text=True, timeout=60, check=False
        )
        output = result.stdout + result.stderr
        for index, value in enumerate((FAKE_HOST, FAKE_PASSWORD, "zz-person-")):
            self.assertFalse(value in output, f"child output leaked private value #{index}")
        self.assertEqual(0, result.returncode, "the T4 child process failed")
        report = json.loads(result.stdout)
        self.assertEqual(
            {"ok": True, "ran": 1, "skipped": 0, "problems": [], "redis_level": logging.ERROR, "lookups": 0},
            {k: v for k, v in report.items() if k != "served"},
        )
        self.assertGreater(report["served"], 0)


class PacedRaceTest(unittest.TestCase):
    """live_redis.paced_race (M4's pacing): a failing writer or deleter stops every thread at once."""

    WRITERS, CALLS, DELETES = 4, 300, 40

    def run_race(self, fail_write_at=None, fail_delete_at=None):
        lock = threading.Lock()
        seen = {"writes": 0, "deletes": 0}

        def write_one(writer, index):
            with lock:
                seen["writes"] += 1
                if seen["writes"] == fail_write_at:
                    raise TokenStoreError("token store unavailable")

        def delete_one():
            with lock:
                seen["deletes"] += 1
                if seen["deletes"] == fail_delete_at:
                    raise TokenStoreError("token store unavailable")

        # A generous timeout: any wait that runs out is counted, and none may.
        errors, state = live_redis.paced_race(self.WRITERS, self.CALLS, self.DELETES, write_one, delete_one, timeout=30.0)
        stranded = [t.name for t in threading.enumerate() if t.name.startswith("dlpv21-race-")]
        return errors, state, seen, stranded

    def test_without_faults_every_call_and_delete_runs_with_no_timeout(self):
        errors, state, seen, stranded = self.run_race()
        self.assertEqual([], errors)
        self.assertEqual({"attempts": 1200, "deletes": 40, "timeouts": 0}, state)
        self.assertEqual({"writes": 1200, "deletes": 40}, seen)
        self.assertEqual([], stranded)

    def test_a_failing_writer_stops_every_thread_at_once(self):
        for fail_at in (1, 100, 1200):
            with self.subTest(fail_at=fail_at):
                errors, state, seen, stranded = self.run_race(fail_write_at=fail_at)
                self.assertEqual(["TokenStoreError: token store unavailable"], errors)
                self.assertEqual(0, state["timeouts"], "no thread waited out its timeout")
                self.assertEqual([], stranded)

    def test_a_failing_deleter_stops_every_thread_at_once(self):
        step = self.WRITERS * self.CALLS // (self.DELETES + 1)
        for fail_at in (1, 3, 40):
            with self.subTest(fail_at=fail_at):
                errors, state, seen, stranded = self.run_race(fail_delete_at=fail_at)
                self.assertEqual(["TokenStoreError: token store unavailable"], errors)
                self.assertEqual(0, state["timeouts"], "no thread waited out its timeout")
                self.assertEqual(fail_at - 1, state["deletes"])
                self.assertEqual([], stranded)
                # Writers never run more than two windows past the last finished delete.
                self.assertLessEqual(seen["writes"], (fail_at + 1) * step)

    def test_errors_carry_only_the_exception_text(self):
        def write_one(writer, index):
            raise TokenStoreError("token store integrity check failed")

        errors, state = live_redis.paced_race(2, 5, 1, write_one, lambda: None, timeout=30.0)
        self.assertTrue(errors)
        self.assertTrue(all(e == "TokenStoreError: token store integrity check failed" for e in errors))
        self.assertEqual(0, state["timeouts"])


class LatencyStatisticsTest(unittest.TestCase):
    def test_nearest_rank_percentiles(self):
        ordered = list(range(1, 101))
        self.assertEqual(50, live_redis_latency.percentile(ordered, 50))
        self.assertEqual(95, live_redis_latency.percentile(ordered, 95))
        self.assertEqual(100, live_redis_latency.percentile(ordered, 100))
        self.assertEqual(1, live_redis_latency.percentile(ordered, 0.5))
        self.assertEqual(7, live_redis_latency.percentile([7], 99))
        for bad in (0, -1, 101):
            with self.assertRaises(ValueError):
                live_redis_latency.percentile(ordered, bad)
        with self.assertRaises(ValueError):
            live_redis_latency.percentile([], 50)

    def test_summary_in_milliseconds_ignores_input_order(self):
        samples = [ms * 1_000_000 for ms in (5, 1, 4, 2, 3, 10, 6, 9, 7, 8)]
        self.assertEqual(
            {"n": 10, "p50": 5.0, "p95": 10.0, "p99": 10.0, "max": 10.0, "mean": 5.5},
            live_redis_latency.summarize(samples),
        )
        with self.assertRaises(ValueError):
            live_redis_latency.summarize([])

    def test_round_trips_and_table(self):
        self.assertEqual(3.0, live_redis_latency.round_trips(30.0, 10.0))
        self.assertIsNone(live_redis_latency.round_trips(30.0, 0.0))
        stats = live_redis_latency.summarize([20_000_000, 40_000_000])
        table = live_redis_latency.format_table({"new value in existing scope": stats, "other": stats}, 10.0)
        rows = table.splitlines()
        self.assertEqual(5, len(rows))
        self.assertTrue(rows[2].startswith("new value in existing scope"))
        self.assertTrue(rows[2].rstrip().endswith("2.0    3"), rows[2])
        self.assertTrue(rows[3].rstrip().endswith("-"), rows[3])

    def test_measure_runs_offline_on_the_fake(self):
        class PingRedis(FakeRedis):
            def ping(self, **kwargs):
                return True

        server = FakeRedisServer()
        built = []

        def make_store():
            built.append(1)
            return RedisTokenStore(PingRedis(server), key_prefix=RUN)

        rows = live_redis_latency.measure(
            make_store, Inspector(PingRedis(server)).ping, samples=5, warmup=1, cold=2, contended_calls=3
        )
        expected = ["cold connect (first command)", "PING (baseline RTT)", *live_redis_latency.EXPECTED_ROUND_TRIPS]
        self.assertEqual([*expected, "contended get_or_create"], list(rows))
        self.assertTrue(all(rows[name]["n"] == 5 for name in live_redis_latency.EXPECTED_ROUND_TRIPS))
        self.assertGreater(rows["contended get_or_create"]["throughput_ops_s"], 0)
        self.assertEqual(16 * 3, rows["contended get_or_create"]["n"])
        self.assertEqual(2 + 1 + 4, len(built), "cold stores, one warm store, four contended instances")
        self.assertGreater(cleanup(RUN, Inspector(FakeRedis(server))), 0)
        self.assertEqual({}, server.snapshot())

    def test_expected_round_trips_match_the_adapter_on_the_fake(self):
        server = FakeRedisServer()
        trips = []

        def count(name, args):
            if name == "execute" or not server.in_exec:
                trips.append(name)

        store = RedisTokenStore(FakeRedis(server, before_command=count), key_prefix=RUN)
        main, known = scope(session="session-main"), scope(session="session-known")
        token = store.get_or_create(main, "EMAIL", "zz-person-0@example.test")
        for index in range(10):
            store.get_or_create(known, "EMAIL", f"zz-person-{index}@example.test")
        store.get_or_create(scope(session="session-gone"), "EMAIL", "zz-person-1@example.test")
        calls = {
            "get_or_create hit": lambda: store.get_or_create(main, "EMAIL", "zz-person-0@example.test"),
            "new value in existing scope": lambda: store.get_or_create(main, "EMAIL", "zz-person-new@example.test"),
            "first value in new scope": lambda: store.get_or_create(scope(session="session-new"), "EMAIL", "zz-a@example.test"),
            "resolve": lambda: store.resolve(main, token),
            "known_values (10 values)": lambda: store.known_values(known),
            "delete_scope": lambda: store.delete_scope(scope(session="session-gone")),
        }
        self.assertEqual(list(live_redis_latency.EXPECTED_ROUND_TRIPS), list(calls))
        for name, call in calls.items():
            with self.subTest(name=name):
                trips.clear()
                call()
                self.assertEqual(live_redis_latency.EXPECTED_ROUND_TRIPS[name], len(trips))

    def test_probe_refuses_to_run_unless_opted_in(self):
        for values, message in ((env(flag=None), live_redis.NOT_OPTED_IN), (env(url=PLAIN_URL), live_redis.NOT_TLS)):
            with self.subTest(message=message):
                out, err = io.StringIO(), io.StringIO()
                with mock.patch.dict(os.environ, values, clear=True), redirect_stdout(out), redirect_stderr(err):
                    rc = live_redis_latency.main(["--samples", "5"])
                self.assertEqual(2, rc)
                self.assertEqual(message + "\n", err.getvalue())
                self.assertEqual("", out.getvalue())


class IsolationTest(unittest.TestCase):
    def test_live_modules_are_outside_test_discovery(self):
        live = sorted(path.name for path in (REPO / "tst").glob("live_*.py"))
        self.assertEqual(["live_redis.py", "live_redis_latency.py", "live_redis_store.py"], live)
        for name in live:
            self.assertFalse(fnmatch.fnmatch(name, "test*.py"), name)

    def test_importing_the_harness_does_not_import_redis_py(self):
        code = "import sys, tst.live_redis, tst.live_redis_latency; print('redis' in sys.modules)"
        environ = {k: v for k, v in os.environ.items() if k not in (FLAG_VAR, URL_VAR)}
        environ["PYTHONPATH"] = os.pathsep.join([str(REPO / "src"), str(REPO)])
        result = subprocess.run(
            [sys.executable, "-c", code], cwd=REPO, env=environ, capture_output=True, text=True, timeout=60, check=False
        )
        self.assertEqual(0, result.returncode, result.stderr[-500:])
        self.assertEqual("False", result.stdout.strip())


if __name__ == "__main__":
    unittest.main()
