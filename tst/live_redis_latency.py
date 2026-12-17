"""Opt-in latency probe for RedisTokenStore on a live Redis server.

Needs DLP_REDIS_LIVE=1 and a rediss:// DLP_REDIS_LIVE_URL exported in your
own shell (see tst/live_redis.py). Run:

    PYTHONPATH=src:. python -m tst.live_redis_latency --samples 200

It measures, single-threaded on one warm store unless noted: cold connect
(first command on a new store), baseline PING round trip, and each store
operation, then a contended run (4 instances x 4 threads, a fixed number of
calls each). It prints one summary table: p50, p95, p99, max and mean in
milliseconds per operation, plus p50 / PING p50 as measured round trips next
to the count expected from the adapter code. It never prints the URL or host
(the redis logger is held at ERROR), keeps no raw samples, removes every key
under its own dlpv21-* prefix at the end and closes its connection pools.
Only synthetic values are used.

Command budget with the defaults, counted on the in-process fake: about 17.7K
commands, or 26.3K if the provider bills MULTI and EXEC, plus 220 PINGs.
Every phase is bounded by call count, so this does not depend on round-trip
time.
"""

from __future__ import annotations

import argparse
import logging
import math
import platform
import random
import sys
import threading
import time
from collections.abc import Callable, Sequence

from dlp_gateway.store import TokenScope, TokenStoreError
from tst import live_redis

# Round trips per call, read from the adapter code (not measured).
EXPECTED_ROUND_TRIPS = {
    "get_or_create hit": 2,
    "new value in existing scope": 3,
    "first value in new scope": 5,
    "resolve": 1,
    "known_values (10 values)": 1,
    "delete_scope": 2,
}
MAX_SAMPLES = 2_000
MAX_CONTENDED_CALLS = 1_000
TENANT = "tenant-live"


def percentile(ordered: Sequence[float], pct: float) -> float:
    """Nearest-rank percentile of an ascending, non-empty sequence."""
    if not ordered:
        raise ValueError("no samples")
    if not 0 < pct <= 100:
        raise ValueError("percentile out of range")
    rank = math.ceil(pct / 100 * len(ordered))
    return ordered[rank - 1]


def summarize(samples_ns: Sequence[int]) -> dict[str, float]:
    """n, p50, p95, p99, max and mean, in milliseconds, of nanosecond samples."""
    if not samples_ns:
        raise ValueError("no samples")
    ordered = sorted(ns / 1e6 for ns in samples_ns)
    return {
        "n": len(ordered),
        "p50": percentile(ordered, 50),
        "p95": percentile(ordered, 95),
        "p99": percentile(ordered, 99),
        "max": ordered[-1],
        "mean": sum(ordered) / len(ordered),
    }


def round_trips(op_p50_ms: float, rtt_p50_ms: float) -> float | None:
    """Measured round trips: operation p50 over PING p50 (None without a usable RTT)."""
    if rtt_p50_ms <= 0:
        return None
    return op_p50_ms / rtt_p50_ms


def format_table(rows: dict[str, dict[str, float]], rtt_p50_ms: float | None) -> str:
    header = f"{'operation':<30}{'n':>6}{'p50':>9}{'p95':>9}{'p99':>9}{'max':>9}{'mean':>9}{'RT':>7}{'exp':>5}"
    lines = [header, "-" * len(header)]
    for name, stats in rows.items():
        measured = round_trips(stats["p50"], rtt_p50_ms) if rtt_p50_ms else None
        expected = EXPECTED_ROUND_TRIPS.get(name)
        lines.append(
            f"{name:<30}{stats['n']:>6}"
            + "".join(f"{stats[key]:>9.2f}" for key in ("p50", "p95", "p99", "max", "mean"))
            + (f"{measured:>7.1f}" if measured is not None else f"{'-':>7}")
            + (f"{expected:>5}" if expected is not None else f"{'-':>5}")
        )
    lines.append("times in ms; RT = p50 / PING p50 (measured round trips); exp = round trips expected from the code")
    return "\n".join(lines)


def _time(call: Callable[[], object]) -> int:
    start = time.perf_counter_ns()
    call()
    return time.perf_counter_ns() - start


def _person(index: int) -> str:
    return f"zz-person-{index}@example.test"


def _protocol(store: object) -> str:
    try:
        pool = store._client.connection_pool
        conn = pool.get_connection()
        try:
            return f"RESP{conn.protocol}"
        finally:
            pool.release(conn)
    except Exception:
        return "unknown"


def measure(
    make_store: Callable[[], object],
    ping: Callable[[], object],
    *,
    samples: int,
    warmup: int = 20,
    cold: int = 10,
    contended_calls: int = 50,
) -> dict[str, dict[str, float]]:
    """Collect the summary rows; make_store returns a new store on one shared prefix."""
    rows: dict[str, dict[str, float]] = {}
    probe = TokenScope(tenant_id=TENANT, session_id="session-cold")
    rows["cold connect (first command)"] = summarize(
        [_time(lambda: make_store().resolve(probe, "[EMAIL_1_AAAAAA]")) for _ in range(cold)]
    )
    for _ in range(warmup):
        ping()
    rows["PING (baseline RTT)"] = summarize([_time(ping) for _ in range(samples)])

    store = make_store()
    main = TokenScope(tenant_id=TENANT, session_id="session-main")
    counter = iter(range(10**9))
    hit_token = store.get_or_create(main, "EMAIL", _person(0))
    known = TokenScope(tenant_id=TENANT, session_id="session-known")
    for index in range(10):
        store.get_or_create(known, "EMAIL", _person(index))

    def new_scope() -> TokenScope:
        return TokenScope(tenant_id=TENANT, session_id=f"session-{next(counter)}")

    def deletable() -> Callable[[], object]:
        target = new_scope()
        store.get_or_create(target, "EMAIL", _person(1))
        return lambda: store.delete_scope(target)

    operations: dict[str, Callable[[], Callable[[], object]]] = {
        "get_or_create hit": lambda: lambda: store.get_or_create(main, "EMAIL", _person(0)),
        "new value in existing scope": lambda: (
            lambda value=_person(next(counter)): store.get_or_create(main, "EMAIL", value)
        ),
        "first value in new scope": lambda: (
            lambda target=new_scope(): store.get_or_create(target, "EMAIL", _person(1))
        ),
        "resolve": lambda: lambda: store.resolve(main, hit_token),
        "known_values (10 values)": lambda: lambda: store.known_values(known),
        "delete_scope": deletable,
    }
    for name, prepare in operations.items():
        for _ in range(warmup):
            prepare()()
        timed = []
        for _ in range(samples):
            call = prepare()  # setup (e.g. creating a scope to delete) is not timed
            timed.append(_time(call))
        rows[name] = summarize(timed)

    rows["contended get_or_create"] = _contended(make_store, contended_calls)
    return rows


def _contended(make_store: Callable[[], object], calls: int) -> dict[str, float]:
    """4 instances x 4 threads, each thread making exactly calls get_or_create calls."""
    stores = [make_store() for _ in range(4)]
    shared = TokenScope(tenant_id=TENANT, session_id="session-contended")
    samples: list[int] = []
    lock = threading.Lock()
    barrier = threading.Barrier(16)
    errors: list[str] = []

    def work(store: object) -> None:
        mine = []
        try:
            barrier.wait()
            for _ in range(calls):
                value = _person(random.randrange(50))
                mine.append(_time(lambda: store.get_or_create(shared, "EMAIL", value)))
        except TokenStoreError as error:
            errors.append(str(error))
        with lock:
            samples.extend(mine)

    threads = [threading.Thread(target=work, args=(store,)) for store in stores for _ in range(4)]
    started = time.perf_counter()
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    elapsed = time.perf_counter() - started
    if errors:
        raise TokenStoreError(errors[0])
    stats = summarize(samples)
    stats["throughput_ops_s"] = len(samples) / elapsed if elapsed > 0 else 0.0
    return stats


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m tst.live_redis_latency")
    parser.add_argument("--samples", type=int, default=200)
    parser.add_argument("--warmup", type=int, default=20)
    parser.add_argument("--cold", type=int, default=10)
    parser.add_argument("--contended-calls", type=int, default=50, help="calls per contended thread (16 threads)")
    args = parser.parse_args(argv)
    if not (1 <= args.samples <= MAX_SAMPLES and 0 <= args.warmup <= MAX_SAMPLES and 1 <= args.cold <= 100):
        parser.error("samples 1-2000, warmup 0-2000, cold 1-100")
    if not 1 <= args.contended_calls <= MAX_CONTENDED_CALLS:
        parser.error(f"contended-calls must be 1-{MAX_CONTENDED_CALLS}")
    previous = live_redis.quiet_redis_logs()
    try:
        if not live_redis.opted_in():
            raise live_redis.LiveRedisConfigError(live_redis.NOT_OPTED_IN)
        inspector = live_redis.inspect_client()
    except (live_redis.LiveRedisConfigError, live_redis.LiveRedisError, TokenStoreError) as error:
        print(str(error), file=sys.stderr)
        logging.getLogger("redis").setLevel(previous)
        return 2
    prefix = live_redis.new_prefix()
    status = 0
    stores = []

    def make_store() -> object:
        store = live_redis.make_live_store(prefix)
        stores.append(store)
        return store

    try:
        first = make_store()
        rows = measure(
            make_store,
            inspector.ping,
            samples=args.samples,
            warmup=args.warmup,
            cold=args.cold,
            contended_calls=args.contended_calls,
        )
        import redis

        print(f"date (UTC): {time.strftime('%Y-%m-%d %H:%M', time.gmtime())}")
        print(f"python {platform.python_version()}, redis-py {redis.__version__}, protocol {_protocol(first)}")
        print(format_table(rows, rows["PING (baseline RTT)"]["p50"]))
        contended = rows["contended get_or_create"]
        print(
            f"contended: 4 instances x 4 threads x {args.contended_calls} calls, "
            f"{contended['throughput_ops_s']:.1f} ops/s (each instance's lock serializes its threads)"
        )
    except (live_redis.LiveRedisError, TokenStoreError) as error:
        print(str(error), file=sys.stderr)
        status = 1
    finally:
        try:
            removed = live_redis.cleanup(prefix, inspector)
            print(f"cleanup: {removed} keys removed under {prefix}")
        except live_redis.LiveRedisError as error:
            print(f"{error} (prefix {prefix}; run python -m tst.live_redis sweep)", file=sys.stderr)
            status = 1
        for client in [store._client for store in stores] + [inspector._client]:
            try:
                client.close()  # from_url clients own their pool, so this disconnects it
            except Exception:
                pass
        logging.getLogger("redis").setLevel(previous)
    return status


if __name__ == "__main__":
    sys.exit(main())
