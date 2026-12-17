"""In-process fake of the redis-py commands RedisTokenStore uses.

Only hget, hsetnx, hincrby, hgetall, hdel, delete, sadd, pipeline and, for
tests and the live-check harness only, pttl, pexpire and scan_iter exist;
any other attribute raises AttributeError, so the adapter cannot start
relying on a command the fake does not model. Behaviour follows
redis-py 8.2.1 with the default decode_responses=False:
* arguments are encoded like redis.Encoder.encode (bytes kept; str as UTF-8;
  int/float via repr; bool and other types raise DataError),
* replies are bytes or None (bulk strings), int (integer replies), bool for
  PEXPIRE (redis-py's response callback) and a dict of bytes to bytes for
  HGETALL,
* a command on a key of the wrong type raises ResponseError (WRONGTYPE).
Each command runs under one server-wide lock, matching Redis executing one
command at a time. Several FakeRedis clients may share one FakeRedisServer to
stand in for separate processes.

Expiry: the server reads an injected millisecond clock and, before every
command, drops each key whose deadline has passed. PEXPIRE sets a deadline on
an existing key (False on a missing one); DEL, and an HDEL that empties a
hash, clear it. Writes to an existing key keep its deadline.

Transactions: pipeline(transaction=True) returns a FakePipeline that only
queues commands. execute() encodes every argument first (as redis-py packs
them), then runs the whole queue under the server lock with no other client's
command in between, keeps any ResponseError in place without rolling back the
other commands, and raises the first error afterwards when raise_on_error is
true, as redis-py's _execute_transaction does on an EXEC reply.

Test hooks:
* before_command(name, args) runs before each standalone command, once as
  ("execute", names) before a transaction is sent (a round-trip boundary where
  other clients may act), and before each command inside the transaction,
  where only the clock may move: another client's command there raises.
* exec_fault(names) returns None or one of "fail_before" (nothing applied,
  raise), "fail_after" (applied, reply lost, raise) and "resend_once" (applied
  twice, as redis-py's retry would re-send it, second reply returned).
"""

import fnmatch
import threading


class DataError(Exception):
    pass


class ResponseError(Exception):
    pass


_WRONGTYPE = "WRONGTYPE Operation against a key holding the wrong kind of value"


def _encode(value):
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    if isinstance(value, bool):
        raise DataError("Invalid input of type: 'bool'")
    if isinstance(value, (int, float)):
        return repr(value).encode()
    if isinstance(value, str):
        return value.encode("utf-8")
    raise DataError(f"Invalid input of type: '{type(value).__name__}'")


class FakeClock:
    """Manual millisecond clock for deterministic expiry tests."""

    def __init__(self, now=0):
        self.now = now

    def __call__(self):
        return self.now

    def advance(self, ms):
        self.now += ms


class FakeRedisServer:
    def __init__(self, clock=None):
        self.lock = threading.RLock()
        self.clock = clock or (lambda: 0)
        self.data = {}
        self.deadlines = {}
        self.calls = []
        self.in_exec = False

    def purge(self):
        """Drop every key whose deadline has passed."""
        with self.lock:
            now = self.clock()
            for key, deadline in list(self.deadlines.items()):
                if now > deadline:
                    self.data.pop(key, None)
                    del self.deadlines[key]

    def snapshot(self):
        """Every live key, hash field / set member and value, as bytes."""
        with self.lock:
            self.purge()
            return {key: (dict(value) if isinstance(value, dict) else set(value)) for key, value in self.data.items()}

    def remove(self, key):
        self.data.pop(key, None)
        self.deadlines.pop(key, None)


class FakeRedis:
    def __init__(self, server=None, *, decode_responses=False, before_command=None, exec_fault=None):
        self.server = server or FakeRedisServer()
        self.decode_responses = decode_responses
        self.before_command = before_command
        self.exec_fault = exec_fault

    def _run(self, name, *args):
        if self.before_command is not None:
            self.before_command(name, args)
        encoded = [_encode(arg) for arg in args]
        with self.server.lock:
            if self.server.in_exec:
                raise AssertionError("fake: no other command can run inside EXEC")
            return self._dispatch(name, encoded)

    def _dispatch(self, name, encoded):
        self.server.purge()
        self.server.calls.append(name)
        return getattr(self, f"_{name}")(*encoded)

    def _transaction(self, stack, raise_on_error):
        """Run queued (name, raw_args, encoded_args) as one EXEC under the lock."""
        replies = []
        with self.server.lock:
            if self.server.in_exec:
                raise AssertionError("fake: no other command can run inside EXEC")
            self.server.in_exec = True
            try:
                for name, args, encoded in stack:
                    if self.before_command is not None:
                        self.before_command(name, args)
                    try:
                        replies.append(self._dispatch(name, encoded))
                    except ResponseError as error:
                        replies.append(error)
            finally:
                self.server.in_exec = False
        if raise_on_error:
            for reply in replies:
                if isinstance(reply, ResponseError):
                    raise reply
        return replies

    def _decode(self, value):
        if value is None or not self.decode_responses:
            return value
        return value.decode("utf-8")

    def _hash(self, key, create=False):
        value = self.server.data.get(key)
        if value is None:
            if not create:
                return None
            value = self.server.data[key] = {}
        if not isinstance(value, dict):
            raise ResponseError(_WRONGTYPE)
        return value

    # Public redis-py method names -> encoded implementations.
    def hget(self, name, key):
        return self._run("hget", name, key)

    def hsetnx(self, name, key, value):
        return self._run("hsetnx", name, key, value)

    def hincrby(self, name, key, amount=1):
        return self._run("hincrby", name, key, amount)

    def hgetall(self, name):
        return self._run("hgetall", name)

    def hdel(self, name, *keys):
        return self._run("hdel", name, *keys)

    def delete(self, *names):
        return self._run("delete", *names)

    def sadd(self, name, *values):
        return self._run("sadd", name, *values)

    def pttl(self, name):
        return self._run("pttl", name)

    def pexpire(self, name, time, nx=False, xx=False, gt=False, lt=False):
        if nx or xx or gt or lt:
            raise DataError("fake: PEXPIRE flags are not modelled")
        return self._run("pexpire", name, time)

    def scan_iter(self, match=None, count=None, _type=None, **kwargs):
        """All matching keys at call time (glob via fnmatch), like a full SCAN."""
        if _type is not None or kwargs:
            raise DataError("fake: SCAN TYPE and other options are not modelled")
        yield from self._run("scan", b"*" if match is None else match)

    def pipeline(self, transaction=True, shard_hint=None):
        if transaction is not True:
            raise ValueError("fake: only transaction=True pipelines are modelled")
        return FakePipeline(self)

    def _hget(self, name, key):
        found = self._hash(name)
        return None if found is None else self._decode(found.get(key))

    def _hsetnx(self, name, key, value):
        found = self._hash(name, create=True)
        if key in found:
            return 0
        found[key] = value
        return 1

    def _hincrby(self, name, key, amount):
        found = self._hash(name, create=True)
        try:
            current = int(found.get(key, b"0"))
        except ValueError:
            raise ResponseError("ERR hash value is not an integer") from None
        current += int(amount)
        found[key] = str(current).encode()
        return current

    def _hgetall(self, name):
        found = self._hash(name) or {}
        return {self._decode(k): self._decode(v) for k, v in found.items()}

    def _hdel(self, name, *keys):
        found = self._hash(name)
        if found is None:
            return 0
        removed = sum(1 for key in keys if found.pop(key, None) is not None)
        if not found:
            self.server.remove(name)
        return removed

    def _delete(self, *names):
        removed = sum(1 for name in names if name in self.server.data)
        for name in names:
            self.server.remove(name)
        return removed

    def _sadd(self, name, *values):
        found = self.server.data.get(name)
        if found is None:
            found = self.server.data[name] = set()
        if not isinstance(found, set):
            raise ResponseError(_WRONGTYPE)
        before = len(found)
        found.update(values)
        return len(found) - before

    def _pexpire(self, name, time):
        try:
            ms = int(time)
        except ValueError:
            raise ResponseError("ERR value is not an integer or out of range") from None
        if name not in self.server.data:
            return False
        if ms <= 0:
            self.server.remove(name)
        else:
            self.server.deadlines[name] = self.server.clock() + ms
        return True

    def _scan(self, pattern):
        glob = pattern.decode("latin-1")
        keys = sorted(key for key in self.server.data if fnmatch.fnmatchcase(key.decode("latin-1"), glob))
        return [self._decode(key) for key in keys]

    def _pttl(self, name):
        if name not in self.server.data:
            return -2
        deadline = self.server.deadlines.get(name)
        return -1 if deadline is None else deadline - self.server.clock()


class FakePipeline:
    """redis-py Pipeline(transaction=True) subset: queue, then execute as one EXEC."""

    def __init__(self, client):
        self._client = client
        self._stack = []

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.reset()

    def reset(self):
        self._stack = []

    def _queue(self, name, *args):
        self._stack.append((name, args))
        return self

    def hget(self, name, key):
        return self._queue("hget", name, key)

    def hsetnx(self, name, key, value):
        return self._queue("hsetnx", name, key, value)

    def hgetall(self, name):
        return self._queue("hgetall", name)

    def hdel(self, name, *keys):
        return self._queue("hdel", name, *keys)

    def hincrby(self, name, key, amount=1):
        return self._queue("hincrby", name, key, amount)

    def pexpire(self, name, time, nx=False, xx=False, gt=False, lt=False):
        if nx or xx or gt or lt:
            raise DataError("fake: PEXPIRE flags are not modelled")
        return self._queue("pexpire", name, time)

    def execute(self, raise_on_error=True):
        if not self._stack:
            return []
        client = self._client
        names = tuple(name for name, _ in self._stack)
        if client.before_command is not None:
            client.before_command("execute", names)
        stack = [(name, args, [_encode(arg) for arg in args]) for name, args in self._stack]
        fault = client.exec_fault(names) if client.exec_fault is not None else None
        if fault == "fail_before":
            raise ConnectionError("fake: connection lost before EXEC")
        replies = client._transaction(stack, raise_on_error)
        if fault == "fail_after":
            raise ConnectionError("fake: EXEC reply lost")
        if fault == "resend_once":
            replies = client._transaction(stack, raise_on_error)
        return replies
