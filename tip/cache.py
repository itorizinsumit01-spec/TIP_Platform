"""Hot cache and rate-limit counters. Uses Redis when configured, else process memory."""
import json
import logging
import socket
import threading
import time
from urllib.parse import unquote, urlparse

log = logging.getLogger("tip.cache")


class RedisClient:
    """Minimal RESP2 client for the few commands we need."""

    def __init__(self, url):
        u = urlparse(url)
        self.addr = (u.hostname or "localhost", u.port or 6379)
        self.password = unquote(u.password) if u.password else None
        self.db = int((u.path or "/0").strip("/") or 0)
        self.lock = threading.Lock()
        self.sock = self.file = None

    def _open(self):
        self.sock = socket.create_connection(self.addr, timeout=3)
        self.file = self.sock.makefile("rb")
        if self.password:
            self._roundtrip("AUTH", self.password)
        if self.db:
            self._roundtrip("SELECT", self.db)

    def _read(self):
        line = self.file.readline()
        if not line:
            raise ConnectionError("redis closed the connection")
        kind, rest = line[:1], line[1:-2]
        if kind == b"+":
            return rest.decode()
        if kind == b"-":
            raise RuntimeError(rest.decode())
        if kind == b":":
            return int(rest)
        if kind == b"$":
            n = int(rest)
            return None if n < 0 else self.file.read(n + 2)[:-2].decode()
        if kind == b"*":
            return [self._read() for _ in range(int(rest))]
        raise ConnectionError("bad redis reply")

    def _roundtrip(self, *args):
        out = [f"*{len(args)}\r\n".encode()]
        for arg in args:
            data = str(arg).encode()
            out.append(b"$%d\r\n%s\r\n" % (len(data), data))
        self.sock.sendall(b"".join(out))
        return self._read()

    def command(self, *args):
        with self.lock:
            try:
                if self.sock is None:
                    self._open()
                return self._roundtrip(*args)
            except (OSError, ConnectionError):
                if self.sock:
                    self.sock.close()
                self.sock = None
                raise


class Cache:
    def __init__(self, url=""):
        self.redis = RedisClient(url) if url else None
        self.mem = {}
        self.lock = threading.Lock()

    def _redis(self, *args):
        try:
            return True, self.redis.command(*args)
        except Exception as exc:  # cache must never take the platform down
            log.warning("redis unavailable: %s", exc)
            return False, None

    def get(self, key):
        if self.redis:
            ok, value = self._redis("GET", "tip:" + key)
            if ok:
                return None if value is None else json.loads(value)
        with self.lock:
            item = self.mem.get(key)
            return item[1] if item and item[0] > time.time() else None

    def set(self, key, value, ttl=60):
        if self.redis:
            ok, _ = self._redis("SET", "tip:" + key, json.dumps(value), "EX", int(ttl))
            if ok:
                return
        with self.lock:
            self.mem[key] = (time.time() + ttl, value)

    def delete(self, key):
        if self.redis:
            self._redis("DEL", "tip:" + key)
        with self.lock:
            self.mem.pop(key, None)

    def incr(self, key, ttl=60):
        if self.redis:
            ok, value = self._redis("INCR", "tip:" + key)
            if ok:
                if value == 1:
                    self._redis("EXPIRE", "tip:" + key, int(ttl))
                return value
        with self.lock:
            expires, value = self.mem.get(key, (0, 0))
            if expires <= time.time():
                expires, value = time.time() + ttl, 0
            self.mem[key] = (expires, value + 1)
            return value + 1
