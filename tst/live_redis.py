"""Opt-in helpers for checking RedisTokenStore against a live Redis server.

Nothing here runs by default. The module has no test* name, so unittest
discovery never imports it on its own, and importing it opens no connection
and does not import redis-py. A live check needs both environment variables:
* DLP_REDIS_LIVE=1
* DLP_REDIS_LIVE_URL=rediss://... (TLS only; never written to a file)
Unset, empty or "0" means off. Any other flag value, a missing URL or a URL
that is not rediss:// is a misconfiguration and raises LiveRedisConfigError
with fixed text, so an opted-in run can never pass silently.

The URL is read from the environment at call time and handed only to
redis-py. No message, repr or log here contains it, and every redis-py
exception is re-raised as fixed text from None, because redis-py's own
messages can name the host and port.

Every run writes under its own key prefix dlpv21-<UTC yyyymmddHHMM>-<8 hex>.
cleanup() touches only keys under one such prefix: it gives each a 15-minute
backstop expiry first, then deletes it, then re-scans and fails if anything is
left. sweep() lists keys under any dlpv21-* prefix that a killed run left
behind; with delete=True it removes only prefixes whose UTC stamp is at least
min_age_minutes (default 60) old, so a run in progress is left alone. Use a
database dedicated to this check.

redis-py logs a WARNING naming the host and port if the server refuses HELLO;
quiet_redis_logs() holds the "redis" logger at ERROR for a live run.

paced_race() runs the M4 writers-against-deletes race with deletes paced by
writer progress; if any thread exits with an error, every other thread wakes
and stops, so a failure is reported at once instead of after timeouts.

CLI (opted in): python -m tst.live_redis sweep [--delete] [--min-age-minutes N]
"""

from __future__ import annotations

import argparse
import contextlib
import logging
import os
import re
import secrets
import sys
import threading
from collections.abc import Callable, Iterable, Iterator, Mapping
from datetime import UTC, datetime, timedelta

from dlp_gateway.redis_store import RedisTokenStore
from dlp_gateway.store import TokenStoreError

__all__ = [
    "BACKSTOP_MS",
    "FLAG_VAR",
    "URL_VAR",
    "Inspector",
    "LiveRedisConfigError",
    "LiveRedisError",
    "captured_logs",
    "cleanup",
    "inspect_client",
    "old_enough",
    "paced_race",
    "quiet_redis_logs",
    "live_url",
    "make_live_store",
    "new_prefix",
    "opted_in",
    "sweep",
]

FLAG_VAR = "DLP_REDIS_LIVE"
URL_VAR = "DLP_REDIS_LIVE_URL"
BACKSTOP_MS = 900_000  # 15 minutes
PREFIX_PATTERN = re.compile(r"dlpv21-[0-9]{12}-[0-9a-f]{8}")
SWEEP_MATCH = "dlpv21-*"
SWEEP_MIN_AGE_MINUTES = 60
MAX_MIN_AGE_MINUTES = 10_080  # 7 days
INSPECT_TIMEOUT_S = 2.0
INSPECT_RETRIES = 1

NOT_OPTED_IN = "live redis check is off: set DLP_REDIS_LIVE=1 to run it"
BAD_FLAG = "live redis check: DLP_REDIS_LIVE must be 1 (or unset to skip)"
MISSING_URL = "live redis check: DLP_REDIS_LIVE_URL is not set"
NOT_TLS = "live redis check: DLP_REDIS_LIVE_URL must start with rediss://"
NO_CLIENT = "live redis check: install the redis extra"
BAD_PREFIX = "live redis check: invalid run prefix"
UNAVAILABLE = "live redis check: server unavailable"
BAD_KEY = "live redis check: unexpected key name"
NO_BACKSTOP = "live redis check: backstop expiry was not applied"
LEFTOVER = "live redis check: cleanup left keys behind"

_OFF_VALUES = ("", "0")


class LiveRedisConfigError(Exception):
    """An opted-in live run is misconfigured; the text is fixed and secret-free."""


class LiveRedisError(Exception):
    """A live server call or cleanup check failed; the text is fixed and secret-free."""


def quiet_redis_logs() -> int:
    """Hold the "redis" logger at ERROR (stricter levels kept); return the old level."""
    redis_logger = logging.getLogger("redis")
    previous = redis_logger.level
    if previous < logging.ERROR:
        redis_logger.setLevel(logging.ERROR)
    return previous


@contextlib.contextmanager
def captured_logs() -> Iterator[list[str]]:
    """Capture log messages for a leak check, redis-py's at the production INFO floor.

    Sets the "redis" logger to INFO, the level RedisTokenStore.from_url holds
    it at, so the check sees exactly what production can emit. DEBUG stays
    off: redis-py's DEBUG failure records name the host by design. The root
    logger goes to DEBUG and one capturing handler is added; on exit the
    handler is removed and both levels are restored, so a live run returns to
    quiet_redis_logs()'s ERROR floor.
    """
    records: list[str] = []
    handler = logging.Handler(logging.DEBUG)
    handler.emit = lambda record: records.append(record.getMessage())
    root, redis_logger = logging.getLogger(), logging.getLogger("redis")
    root_level, redis_level = root.level, redis_logger.level
    root.addHandler(handler)
    root.setLevel(logging.DEBUG)
    redis_logger.setLevel(logging.INFO)
    try:
        yield records
    finally:
        root.removeHandler(handler)
        root.setLevel(root_level)
        redis_logger.setLevel(redis_level)


def _env(environ: Mapping[str, str] | None) -> Mapping[str, str]:
    return os.environ if environ is None else environ


def opted_in(environ: Mapping[str, str] | None = None) -> bool:
    """True only for DLP_REDIS_LIVE=1; off for unset, "" or "0"; error otherwise."""
    flag = _env(environ).get(FLAG_VAR, "")
    if flag in _OFF_VALUES:
        return False
    if flag != "1":
        raise LiveRedisConfigError(BAD_FLAG)
    return True


def live_url(environ: Mapping[str, str] | None = None) -> str:
    """Return the opted-in rediss:// URL; raise fixed text for any other state."""
    env = _env(environ)
    if not opted_in(env):
        raise LiveRedisConfigError(NOT_OPTED_IN)
    url = env.get(URL_VAR, "")
    if not url:
        raise LiveRedisConfigError(MISSING_URL)
    if url[:9].lower() != "rediss://":
        raise LiveRedisConfigError(NOT_TLS)
    return url


def new_prefix(now: datetime | None = None) -> str:
    """A fresh run prefix, e.g. dlpv21-202612180930-1a2b3c4d (28 characters)."""
    stamp = (now or datetime.now(UTC)).astimezone(UTC).strftime("%Y%m%d%H%M")
    return f"dlpv21-{stamp}-{secrets.token_hex(4)}"


def _check_prefix(prefix: object) -> str:
    if not isinstance(prefix, str) or not PREFIX_PATTERN.fullmatch(prefix):
        raise LiveRedisError(BAD_PREFIX)
    return prefix


def make_live_store(prefix: str, *, environ: Mapping[str, str] | None = None, **kwargs: object) -> RedisTokenStore:
    """The only way the live checks build a store: the merged from_url, one prefix."""
    url = live_url(environ)
    return RedisTokenStore.from_url(url, key_prefix=_check_prefix(prefix), **kwargs)


class Inspector:
    """Raw-client view used only for PTTL, SCAN, PEXPIRE, DEL and PING checks.

    Every client exception becomes LiveRedisError(UNAVAILABLE) from None.
    """

    def __init__(self, client: object) -> None:
        self._client = client

    def __repr__(self) -> str:
        return "Inspector()"

    def _call(self, name: str, *args: object, **kwargs: object) -> object:
        try:
            return getattr(self._client, name)(*args, **kwargs)
        except Exception:
            raise LiveRedisError(UNAVAILABLE) from None

    def keys(self, match: str) -> list[str]:
        try:
            raw = list(self._client.scan_iter(match=match, count=500))
        except Exception:
            raise LiveRedisError(UNAVAILABLE) from None
        try:
            found = [key.decode("utf-8") if isinstance(key, bytes) else key for key in raw]
        except UnicodeDecodeError:
            raise LiveRedisError(BAD_KEY) from None
        return sorted(set(found))

    def pttl(self, key: str) -> int:
        reply = self._call("pttl", key)
        if not isinstance(reply, int) or isinstance(reply, bool):
            raise LiveRedisError(UNAVAILABLE)
        return reply

    def exists(self, key: str) -> bool:
        return self.pttl(key) != -2  # PTTL is -2 only for a missing key

    def pexpire(self, key: str, ms: int) -> bool:
        return self._call("pexpire", key, ms) is True

    def delete(self, *keys: str) -> int:
        return int(self._call("delete", *keys)) if keys else 0

    def ping(self) -> bool:
        return self._call("ping") is True


def inspect_client(*, environ: Mapping[str, str] | None = None) -> Inspector:
    """An Inspector on a raw redis-py client for the opted-in URL.

    The URL first goes through RedisTokenStore.from_url, so the same TLS and
    limit refusals apply and the "redis" logger is held at INFO. Opens nothing.
    """
    url = live_url(environ)
    try:
        import redis
        from redis.backoff import NoBackoff
        from redis.retry import Retry
    except ImportError:
        raise LiveRedisConfigError(NO_CLIENT) from None
    RedisTokenStore.from_url(url, key_prefix="dlpv21")  # validation only
    try:
        client = redis.Redis.from_url(
            url,
            decode_responses=False,
            socket_timeout=INSPECT_TIMEOUT_S,
            socket_connect_timeout=INSPECT_TIMEOUT_S,
            retry=Retry(NoBackoff(), INSPECT_RETRIES),
        )
    except Exception:
        raise LiveRedisError(UNAVAILABLE) from None
    return Inspector(client)


def _remove(inspector: Inspector, keys: Iterable[str]) -> int:
    """Backstop-expire, check, then delete the given keys."""
    keys = list(keys)
    for key in keys:
        inspector.pexpire(key, BACKSTOP_MS)
    for key in keys:
        ttl = inspector.pttl(key)
        if ttl != -2 and not 0 < ttl <= BACKSTOP_MS:
            raise LiveRedisError(NO_BACKSTOP)
    removed = 0
    for start in range(0, len(keys), 100):
        removed += inspector.delete(*keys[start : start + 100])
    return removed


def cleanup(prefix: str, inspector: Inspector) -> int:
    """Remove every key under one dlpv21 run prefix; fail if any is left."""
    prefix = _check_prefix(prefix)
    head = prefix + ":"
    keys = [key for key in inspector.keys(head + "*") if key.startswith(head)]
    removed = _remove(inspector, keys)
    if any(key.startswith(head) for key in inspector.keys(head + "*")):
        raise LiveRedisError(LEFTOVER)
    return removed


def old_enough(prefix: str, min_age_minutes: int, now: datetime | None = None) -> bool:
    """True if the prefix's UTC stamp is at least min_age_minutes before now."""
    stamp = datetime.strptime(_check_prefix(prefix)[7:19], "%Y%m%d%H%M").replace(tzinfo=UTC)
    return (now or datetime.now(UTC)) - stamp >= timedelta(minutes=min_age_minutes)


def sweep(
    inspector: Inspector,
    *,
    delete: bool = False,
    min_age_minutes: int = SWEEP_MIN_AGE_MINUTES,
    now: datetime | None = None,
) -> dict[str, int]:
    """Count keys per dlpv21 run prefix; with delete=True remove the old ones.

    Keys whose prefix is not an exact run prefix are never counted or touched.
    delete=True removes only prefixes at least min_age_minutes old (a stamp in
    the future is never old), so a run in progress is skipped. Returns the
    counts of every prefix found.
    """
    if not (
        isinstance(min_age_minutes, int)
        and not isinstance(min_age_minutes, bool)
        and 0 <= min_age_minutes <= MAX_MIN_AGE_MINUTES
    ):
        raise LiveRedisError("live redis check: invalid minimum age")
    counts: dict[str, list[str]] = {}
    for key in inspector.keys(SWEEP_MATCH):
        prefix, sep, _ = key.partition(":")
        if sep and PREFIX_PATTERN.fullmatch(prefix):
            counts.setdefault(prefix, []).append(key)
    if delete:
        for prefix in counts:
            if old_enough(prefix, min_age_minutes, now):
                cleanup(prefix, inspector)
    return {prefix: len(keys) for prefix, keys in sorted(counts.items())}


def paced_race(
    writers: int,
    calls: int,
    deletes: int,
    write_one: Callable[[int, int], object],
    delete_one: Callable[[], object],
    *,
    timeout: float = 60.0,
) -> tuple[list[str], dict[str, int]]:
    """Run the M4 race: writers threads against one deleter, paced by progress.

    Writer w calls write_one(w, index) for index in range(w, w + calls). The
    deleter calls delete_one() deletes times, the n-th once n * step writer
    calls have started (step = writers * calls // (deletes + 1)); writers stay
    at most two windows ahead. If any thread raises, the error is recorded,
    every waiting thread wakes and stops, and all threads are joined before
    returning (errors, state). state counts attempts, deletes and timeouts (a
    wait that ran out; 0 when the pacing works).
    """
    step = writers * calls // (deletes + 1)
    progress = threading.Condition()
    state = {"attempts": 0, "deletes": 0, "writers_done": 0, "failed": 0, "timeouts": 0}
    errors: list[str] = []

    def wait(ready: Callable[[], bool]) -> bool:
        # Called with progress held; False means another thread failed, so stop.
        if not progress.wait_for(lambda: state["failed"] or ready(), timeout=timeout):
            state["timeouts"] += 1
        return not state["failed"]

    def fail(error: Exception) -> None:
        with progress:
            errors.append(type(error).__name__ + ": " + str(error))
            state["failed"] = 1
            progress.notify_all()

    def write(writer: int) -> None:
        try:
            for index in range(writer, writer + calls):
                with progress:
                    ahead = lambda: state["attempts"] < (state["deletes"] + 2) * step or state["deletes"] >= deletes
                    if not wait(ahead):
                        return
                    state["attempts"] += 1
                    progress.notify_all()
                write_one(writer, index)
        except Exception as error:
            fail(error)
        finally:
            with progress:
                state["writers_done"] += 1
                progress.notify_all()

    def delete() -> None:
        try:
            for number in range(1, deletes + 1):
                with progress:
                    due = lambda n=number: state["attempts"] >= n * step or state["writers_done"] == writers
                    if not wait(due):
                        return
                delete_one()
                with progress:
                    state["deletes"] += 1
                    progress.notify_all()
        except Exception as error:
            fail(error)

    threads = [threading.Thread(target=write, args=(w,), name=f"dlpv21-race-writer-{w}") for w in range(writers)]
    threads.append(threading.Thread(target=delete, name="dlpv21-race-deleter"))
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return errors, {name: state[name] for name in ("attempts", "deletes", "timeouts")}


def main(
    argv: list[str] | None = None, *, environ: Mapping[str, str] | None = None, inspector: Inspector | None = None
) -> int:
    parser = argparse.ArgumentParser(prog="python -m tst.live_redis")
    parser.add_argument("command", choices=("sweep",))
    parser.add_argument("--delete", action="store_true", help="remove old run prefixes (default: list only)")
    parser.add_argument(
        "--min-age-minutes",
        type=int,
        default=SWEEP_MIN_AGE_MINUTES,
        help=f"with --delete, skip prefixes younger than this (default {SWEEP_MIN_AGE_MINUTES})",
    )
    args = parser.parse_args(argv)
    if not 0 <= args.min_age_minutes <= MAX_MIN_AGE_MINUTES:
        parser.error(f"--min-age-minutes must be 0-{MAX_MIN_AGE_MINUTES}")
    previous = quiet_redis_logs()
    now = datetime.now(UTC)
    try:
        if inspector is None:
            inspector = inspect_client(environ=environ)
        counts = sweep(inspector, delete=args.delete, min_age_minutes=args.min_age_minutes, now=now)
    except (LiveRedisConfigError, LiveRedisError, TokenStoreError) as error:
        print(str(error), file=sys.stderr)
        return 2
    finally:
        logging.getLogger("redis").setLevel(previous)
    removed = 0
    for prefix, count in counts.items():
        if not args.delete:
            action = "found"
        elif old_enough(prefix, args.min_age_minutes, now):
            action, removed = "removed", removed + count
        else:
            action = "kept (younger than the minimum age)"
        print(f"{prefix}: {count} keys {action}")
    summary = f"total: {sum(counts.values())} keys found under {len(counts)} run prefixes"
    print(summary + (f", {removed} removed" if args.delete else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
