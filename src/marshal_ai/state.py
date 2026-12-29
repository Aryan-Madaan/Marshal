"""Shared policy state: limits that hold across processes and hosts.

    from marshal_ai.state import SQLiteState

    state = SQLiteState("marshal-state.db")          # every process on this host
    # state = RedisState(redis.Redis.from_url(url))  # every process on every host

    tools = RateLimitPolicy(base, max_calls=100, window_seconds=60, state=state)
    models = BudgetPolicy(base, pricing, limit_usd=100, period="day", state=state)
    tracker = FlowTracker(audit_sink=sink, state=state)
    policies = load_policies("policies.yaml", state=state)   # or all of them at once

A stateful policy that keeps its state in the process enforces its limit
*per process*. Behind eight workers a $100 budget is an $800 budget, a
tripped runaway agent runs again on the next worker, and a session that
read private data on worker 1 and untrusted content on worker 2 never
completes the lethal trifecta anywhere. A restart resets all of it.

`StateStore` is the small set of atomic operations those policies need.
`InMemoryState` is the default (and what they always did); pass one
shared store to make the limits real across a deployment.

- **Atomic.** Each operation is one transaction in the store, so two
  workers can't both take the last slot under a limit.
- **Fail closed.** A store that can't be reached raises
  `StateUnavailable`; the guards turn that into an audited denial. After
  a call has already run, a failed *report* is logged and doesn't turn
  the finished call into an error — the next decision fails closed if the
  store is still down.
- **No content.** Keys hold principal ids, tool and model names; call
  arguments are only ever stored as a SHA-256 fingerprint.

Stated limits: windows use each host's wall clock, so keep hosts on NTP.
A budget is charged when usage is reported, so calls already in flight
can overshoot it; `BudgetPolicy(enforce_estimates=True)` narrows that.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
import uuid
from abc import ABC, abstractmethod
from collections import Counter, deque
from pathlib import Path
from typing import Any, Callable, Iterable, Optional

from marshal_ai._sqlite import enable_wal

__all__ = ["InMemoryState", "RedisState", "SQLiteState", "StateStore", "StateUnavailable"]


class StateUnavailable(RuntimeError):
    """The state store couldn't be reached. Guards deny."""


def _stable(value: Any) -> Any:
    # A set's iteration order differs between processes (hash randomization),
    # which would hide a repeated call from a shared store.
    return sorted(map(repr, value)) if isinstance(value, (set, frozenset)) else repr(value)


def fingerprint(*parts: Any) -> str:
    """A stable digest of call arguments, so "the same call again" can be
    recognized without storing what was in it."""
    try:
        text = json.dumps(parts, sort_keys=True, default=_stable, ensure_ascii=False)
    except TypeError:  # dict keys JSON can't write or order
        text = repr(parts)
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


class StateStore(ABC):
    """Implement this to keep policy state somewhere else. Every method
    must be atomic, and must raise `StateUnavailable` when the backend
    can't answer — never return a guess."""

    @abstractmethod
    def hit(self, key: str, window_seconds: float, value: str = "") -> int:
        """Record an event under `key` now; return how many events with
        this same `value` it holds within the window, this one included."""

    @abstractmethod
    def count(self, key: str, window_seconds: float) -> int:
        """Events of any value under `key` within the window."""

    @abstractmethod
    def add(self, key: str, amount: float) -> float:
        """Add to a running total; return the new total. `add(key, 0)` reads it."""

    @abstractmethod
    def add_members(self, key: str, members: Iterable[str]) -> frozenset[str]:
        """Add to a set; return the members that were new."""

    @abstractmethod
    def members(self, key: str) -> frozenset[str]: ...

    @abstractmethod
    def clear(self, key: str) -> None:
        """Forget everything under `key`: events, total and members."""


class InMemoryState(StateStore):
    """One process, lost on restart. The default for every stateful policy."""

    def __init__(self, clock: Optional[Callable[[], float]] = None) -> None:
        self._clock = clock if clock is not None else time.monotonic
        self._events: dict[str, tuple[deque[tuple[float, str]], Counter[str]]] = {}
        self._totals: dict[str, float] = {}
        self._sets: dict[str, frozenset[str]] = {}
        self._lock = threading.Lock()

    def _recent(self, key: str, window_seconds: float) -> tuple[deque[tuple[float, str]], Counter[str]]:
        """The key's events, oldest first, and how many there are per value.
        Only what expired is touched, so a call costs the same however many
        events the window holds."""
        events, counts = self._events.get(key) or (deque(), Counter())
        cutoff = self._clock() - window_seconds
        while events and events[0][0] < cutoff:
            value = events.popleft()[1]
            counts[value] -= 1
            if not counts[value]:
                del counts[value]
        if not events:
            self._events.pop(key, None)
        return events, counts

    def hit(self, key: str, window_seconds: float, value: str = "") -> int:
        with self._lock:
            events, counts = self._recent(key, window_seconds)
            events.append((self._clock(), value))
            counts[value] += 1
            self._events[key] = events, counts
            return counts[value]

    def count(self, key: str, window_seconds: float) -> int:
        with self._lock:
            return len(self._recent(key, window_seconds)[0])

    def add(self, key: str, amount: float) -> float:
        with self._lock:
            total = self._totals.get(key, 0.0) + amount
            if amount:
                self._totals[key] = total
            return total

    def add_members(self, key: str, members: Iterable[str]) -> frozenset[str]:
        with self._lock:
            before = self._sets.get(key, frozenset())
            after = before | frozenset(members)
            if after:
                self._sets[key] = after
            return after - before

    def members(self, key: str) -> frozenset[str]:
        with self._lock:
            return self._sets.get(key, frozenset())

    def clear(self, key: str) -> None:
        with self._lock:
            self._events.pop(key, None)
            self._totals.pop(key, None)
            self._sets.pop(key, None)


_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (key TEXT NOT NULL, value TEXT NOT NULL, at REAL NOT NULL, expires REAL NOT NULL);
CREATE INDEX IF NOT EXISTS events_key ON events (key, at);
CREATE INDEX IF NOT EXISTS events_expires ON events (expires);
CREATE TABLE IF NOT EXISTS totals (key TEXT PRIMARY KEY, total REAL NOT NULL);
CREATE TABLE IF NOT EXISTS members (key TEXT NOT NULL, member TEXT NOT NULL, PRIMARY KEY (key, member));
"""


class SQLiteState(StateStore):
    """Shared by every process on one host that opens the same file, and
    kept across restarts. Open it in each worker, not before a fork (SQLite
    connections can't cross one). Not for network filesystems — SQLite's locking
    isn't reliable there; use `RedisState` across hosts."""

    def __init__(self, path: "str | Path", clock: Callable[[], float] = time.time) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        try:
            self._conn = sqlite3.connect(Path(path), check_same_thread=False, isolation_level=None, timeout=10)
            enable_wal(self._conn)
            # Losing the last few events on power loss is fine; WAL still
            # rules out corruption, and this is on the path of every call.
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.executescript(_SCHEMA)
        except sqlite3.Error as exc:
            raise StateUnavailable(type(exc).__name__) from exc

    def _run(self, fn: Callable[[sqlite3.Connection], Any], write: bool = True) -> Any:
        with self._lock:
            try:
                if not write:
                    return fn(self._conn)
                self._conn.execute("BEGIN IMMEDIATE")
                try:
                    result = fn(self._conn)
                    self._conn.execute("COMMIT")
                    return result
                except BaseException:
                    if self._conn.in_transaction:
                        self._conn.execute("ROLLBACK")
                    raise
            except sqlite3.Error as exc:
                raise StateUnavailable(type(exc).__name__) from exc

    def hit(self, key: str, window_seconds: float, value: str = "") -> int:
        now = self._clock()

        def run(conn: sqlite3.Connection) -> int:
            # Prunes expired rows of every key, so principals that never
            # come back don't accumulate.
            conn.execute("DELETE FROM events WHERE expires < ?", (now,))
            conn.execute("INSERT INTO events VALUES (?, ?, ?, ?)", (key, value, now, now + window_seconds))
            return conn.execute(
                "SELECT COUNT(*) FROM events WHERE key = ? AND at >= ? AND value = ?", (key, now - window_seconds, value)
            ).fetchone()[0]

        return self._run(run)

    def count(self, key: str, window_seconds: float) -> int:
        cutoff = self._clock() - window_seconds
        return self._run(lambda conn: conn.execute(
            "SELECT COUNT(*) FROM events WHERE key = ? AND at >= ?", (key, cutoff)).fetchone()[0], write=False)

    def add(self, key: str, amount: float) -> float:
        def run(conn: sqlite3.Connection) -> float:
            if amount:
                conn.execute(
                    "INSERT INTO totals VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET total = total + excluded.total",
                    (key, amount))
            row = conn.execute("SELECT total FROM totals WHERE key = ?", (key,)).fetchone()
            return row[0] if row else 0.0

        return self._run(run, write=bool(amount))

    def add_members(self, key: str, members: Iterable[str]) -> frozenset[str]:
        wanted = frozenset(members)

        def run(conn: sqlite3.Connection) -> frozenset[str]:
            return frozenset(m for m in wanted if conn.execute(
                "INSERT OR IGNORE INTO members VALUES (?, ?)", (key, m)).rowcount)

        return self._run(run) if wanted else frozenset()

    def members(self, key: str) -> frozenset[str]:
        return self._run(lambda conn: frozenset(
            r[0] for r in conn.execute("SELECT member FROM members WHERE key = ?", (key,))), write=False)

    def clear(self, key: str) -> None:
        def run(conn: sqlite3.Connection) -> None:
            for table in ("events", "totals", "members"):
                conn.execute(f"DELETE FROM {table} WHERE key = ?", (key,))

        self._run(run)

    def close(self) -> None:
        with self._lock:
            self._conn.close()


class RedisState(StateStore):
    """Shared by every process on every host. Pass a `redis.Redis` client
    you configured (TLS, auth, timeouts); set a short `socket_timeout`,
    since a decision waits on it. Works on any server that speaks Redis's
    basic commands (Valkey included); uses MULTI/EXEC, no Lua. Turn on
    persistence if budgets must survive a Redis restart, and use a
    `noeviction` policy — an evicted key is a forgotten limit."""

    def __init__(self, client: Any, prefix: str = "marshal:", clock: Callable[[], float] = time.time) -> None:
        self._client = client
        self._prefix = prefix
        self._clock = clock

    def _key(self, kind: str, key: str) -> str:
        return f"{self._prefix}{kind}:{key}"

    def _exec(self, build: Callable[[Any], None]) -> list[Any]:
        try:
            pipe = self._client.pipeline(transaction=True)
            build(pipe)
            return pipe.execute()
        except Exception as exc:  # redis isn't a dependency, so its error types can't be named here
            raise StateUnavailable(type(exc).__name__) from exc

    def hit(self, key: str, window_seconds: float, value: str = "") -> int:
        now, k = self._clock(), self._key("e", key)

        def build(pipe: Any) -> None:
            pipe.zremrangebyscore(k, "-inf", f"({now - window_seconds}")
            pipe.zadd(k, {f"{value}|{uuid.uuid4().hex}": now})
            pipe.pexpire(k, int(window_seconds * 1000) + 1000)
            pipe.zrange(k, 0, -1)

        wanted = value.encode()
        members = [m if isinstance(m, bytes) else m.encode() for m in self._exec(build)[-1]]
        # The suffix is hex, so the last "|" ends the value even if it contains one.
        return sum(1 for m in members if m.rpartition(b"|")[0] == wanted)

    def count(self, key: str, window_seconds: float) -> int:
        cutoff = self._clock() - window_seconds
        return int(self._exec(lambda p: p.zcount(self._key("e", key), cutoff, "+inf"))[0])

    def add(self, key: str, amount: float) -> float:
        k = self._key("t", key)
        value = self._exec(lambda p: p.incrbyfloat(k, amount) if amount else p.get(k))[0]
        return float(value) if value is not None else 0.0

    def add_members(self, key: str, members: Iterable[str]) -> frozenset[str]:
        wanted = sorted(frozenset(members))
        if not wanted:
            return frozenset()
        k = self._key("s", key)

        def build(pipe: Any) -> None:
            for member in wanted:
                pipe.sadd(k, member)

        return frozenset(m for m, added in zip(wanted, self._exec(build)) if added)

    def members(self, key: str) -> frozenset[str]:
        raw = self._exec(lambda p: p.smembers(self._key("s", key)))[0]
        return frozenset(m.decode() if isinstance(m, bytes) else m for m in raw)

    def clear(self, key: str) -> None:
        self._exec(lambda p: p.delete(*(self._key(kind, key) for kind in "ets")))
