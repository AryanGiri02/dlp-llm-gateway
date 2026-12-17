"""In-process fake of the redis-py commands RedisTokenStore uses.

Only hget, hsetnx, hincrby, hgetall, hdel, delete and sadd exist; any other
attribute raises AttributeError, so the adapter cannot start relying on a
command the fake does not model. Behaviour follows redis-py 8.2.1 with the
default decode_responses=False:
* arguments are encoded like redis.Encoder.encode (bytes kept; str as UTF-8;
  int/float via repr; bool and other types raise DataError),
* replies are bytes or None (bulk strings), int (integer replies) and a dict
  of bytes to bytes for HGETALL,
* a command on a key of the wrong type raises ResponseError (WRONGTYPE).
Each command runs under one server-wide lock, matching Redis executing one
command at a time. Several FakeRedis clients may share one FakeRedisServer to
stand in for separate processes, and before_command lets a test interleave
two clients deterministically.
"""

import threading


class DataError(Exception):
    pass


class ResponseError(Exception):
    pass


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


class FakeRedisServer:
    def __init__(self):
        self.lock = threading.RLock()
        self.data = {}
        self.calls = []

    def snapshot(self):
        """Every key, hash field / set member and value, as bytes."""
        with self.lock:
            return {key: (dict(value) if isinstance(value, dict) else set(value)) for key, value in self.data.items()}


class FakeRedis:
    def __init__(self, server=None, *, decode_responses=False, before_command=None):
        self.server = server or FakeRedisServer()
        self.decode_responses = decode_responses
        self.before_command = before_command

    def _run(self, name, *args):
        if self.before_command is not None:
            self.before_command(name, args)
        encoded = [_encode(arg) for arg in args]
        with self.server.lock:
            self.server.calls.append(name)
            return getattr(self, f"_{name}")(*encoded)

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
            raise ResponseError("WRONGTYPE Operation against a key holding the wrong kind of value")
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
            del self.server.data[name]
        return removed

    def _delete(self, *names):
        return sum(1 for name in names if self.server.data.pop(name, None) is not None)

    def _sadd(self, name, *values):
        found = self.server.data.get(name)
        if found is None:
            found = self.server.data[name] = set()
        if not isinstance(found, set):
            raise ResponseError("WRONGTYPE Operation against a key holding the wrong kind of value")
        before = len(found)
        found.update(values)
        return len(found) - before
