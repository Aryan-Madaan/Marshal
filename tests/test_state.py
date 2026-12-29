"""Shared policy state: one contract for every store, limits that hold across
real processes, and fail-closed behaviour when the store is gone."""

from __future__ import annotations

import logging
import multiprocessing
import os
import sqlite3
import subprocess
import sys
import time
import uuid

import fakeredis
import pytest

from marshal_ai.audit import InMemoryAuditSink
from marshal_ai.config import PolicyConfigError, load_policies
from marshal_ai.flow import FlowLabelingPolicy, FlowTracker, LethalTrifectaPolicy
from marshal_ai.models import (
    AllowlistModelPolicy,
    BudgetPolicy,
    CircuitBreakerPolicy,
    ModelCallDenied,
    ModelCandidate,
    ModelGuard,
    ModelPolicy,
    ModelRateLimitPolicy,
    ModelRunawayPolicy,
)
from marshal_ai.policy import AllowAll, Principal
from marshal_ai.retrieval import Document, RetrievalGuard
from marshal_ai.state import InMemoryState, RedisState, SQLiteState, StateStore, StateUnavailable, fingerprint
from marshal_ai.tools import (
    AutoApprove,
    RateLimitPolicy,
    RiskTierPolicy,
    RunawayAgentPolicy,
    ToolCallDenied,
    ToolCircuitBreakerPolicy,
    ToolGuard,
)

ALICE = Principal("alice")
PRICING = {"m": (1.0, 1.0)}
ALLOW = RiskTierPolicy({"low": "allow"})


def _models() -> AllowlistModelPolicy:
    return AllowlistModelPolicy({"chat": [ModelCandidate("m")]})


class Clock:
    def __init__(self, now: float = 1_800_000_000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


# --- the contract, for every store ---


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture(params=["memory", "sqlite", "fakeredis", "redis"])
def store(request, tmp_path, clock):
    if request.param == "memory":
        yield InMemoryState(clock=clock)
    elif request.param == "sqlite":
        sqlite_store = SQLiteState(tmp_path / "state.db", clock=clock)
        yield sqlite_store
        sqlite_store.close()
    elif request.param == "fakeredis":
        yield RedisState(fakeredis.FakeRedis(), clock=clock)
    else:
        url = os.environ.get("MARSHAL_TEST_REDIS_URL")
        if not url:
            pytest.skip("MARSHAL_TEST_REDIS_URL not set")
        import redis

        client = redis.Redis.from_url(url, socket_timeout=5)
        prefix = f"marshal-test:{uuid.uuid4().hex}:"
        yield RedisState(client, prefix=prefix, clock=clock)
        for key in client.scan_iter(prefix + "*"):
            client.delete(key)
        client.close()


def test_hit_counts_per_value_and_count_counts_all(store):
    assert [store.hit("k", 60, v) for v in ("a", "a", "b", "a", "")] == [1, 2, 1, 3, 1]
    assert store.count("k", 60) == 5
    assert store.count("other", 60) == 0


def test_window_expiry(store, clock):
    store.hit("k", 60, "a")
    clock.now += 40
    assert store.hit("k", 60, "a") == 2
    clock.now += 40
    assert store.count("k", 60) == 1
    assert store.hit("k", 60, "a") == 2
    clock.now += 61
    assert store.count("k", 60) == 0
    assert store.hit("k", 60, "a") == 1


def test_totals(store):
    assert store.add("k", 0) == 0.0
    assert store.add("k", 1.5) == 1.5
    assert store.add("k", 0.25) == 1.75
    assert store.add("k", 0) == 1.75
    assert store.add("other", 0) == 0.0


def test_add_members_returns_only_new_ones(store):
    assert store.add_members("k", ["a", "b"]) == {"a", "b"}
    assert store.add_members("k", ["b", "c", "c"]) == {"c"}
    assert store.add_members("k", []) == frozenset()
    assert store.members("k") == {"a", "b", "c"}
    assert store.members("other") == frozenset()


def test_clear_forgets_everything_under_one_key(store):
    for key in ("k", "kept"):
        store.hit(key, 60, "a")
        store.add(key, 2)
        store.add_members(key, ["x"])
    store.clear("k")
    assert (store.count("k", 60), store.add("k", 0), store.members("k")) == (0, 0.0, frozenset())
    assert (store.count("kept", 60), store.add("kept", 0), store.members("kept")) == (1, 2.0, {"x"})


def test_separators_and_unicode_do_not_collide(store):
    values = ["a", "a|b", "a|", "|a", "é|\u2603", "é"]
    assert [store.hit("k|é", 60, v) for v in values] == [1] * len(values)
    assert [store.hit("k|é", 60, v) for v in values] == [2] * len(values)
    assert store.count("k", 60) == 0
    assert store.add_members("s", values) == set(values)
    assert store.members("s") == set(values)


def test_rate_limits_with_different_windows_share_a_store(store, clock):
    minute = RateLimitPolicy(ALLOW, max_calls=100, window_seconds=60, state=store)
    hour = RateLimitPolicy(minute, max_calls=3, window_seconds=3600, state=store)
    guard = ToolGuard(tool_name="t", policy=hour)
    for _ in range(3):
        guard.authorize(ALICE, {})
        clock.now += 120  # past the short window, well inside the long one
    with pytest.raises(ToolCallDenied, match="rate limit"):
        guard.authorize(ALICE, {})


# --- fingerprints ---


def test_fingerprint_is_the_same_in_every_process():
    code = "from marshal_ai.state import fingerprint; print(fingerprint('t', {'s': {'alpha', 'beta', 'gamma', 'delta'}}))"
    digests = {
        subprocess.run([sys.executable, "-c", code], env={**os.environ, "PYTHONHASHSEED": str(seed)},
                       capture_output=True, text=True, check=True).stdout
        for seed in range(4)
    }
    assert len(digests) == 1


def test_fingerprint_accepts_keys_json_cannot_order():
    args = {"m": {1: "a", "b": 2, (3, 4): 5}}
    assert fingerprint("t", args) == fingerprint("t", args)
    assert fingerprint("t", args) != fingerprint("t", {"m": {}})


# --- real processes on one SQLite file ---

WORKERS = 4
ATTEMPTS = 25


def _rate_limited_worker(path, start, results):
    start.wait()  # everyone opens the (not yet existing) file at once
    policy = RateLimitPolicy(ALLOW, max_calls=30, window_seconds=600, state=SQLiteState(path))
    guard = ToolGuard(tool_name="t", policy=policy)
    allowed = 0
    for _ in range(ATTEMPTS):
        try:
            guard.authorize(ALICE, {})
            allowed += 1
        except ToolCallDenied as exc:
            assert "rate limit" in exc.reason, exc.reason
    results.put(allowed)


def _spending_worker(path, start, results):
    start.wait()
    guard = ModelGuard(BudgetPolicy(_models(), PRICING, limit_usd=1_000, state=SQLiteState(path)))
    for _ in range(ATTEMPTS):
        guard.record_usage(ALICE, "m", 500, 0)  # $0.50, exact in binary
    results.put(ATTEMPTS)


def _run_workers(target, path):
    ctx = multiprocessing.get_context("spawn")
    start, results = ctx.Barrier(WORKERS), ctx.Queue()
    workers = [ctx.Process(target=target, args=(path, start, results)) for _ in range(WORKERS)]
    for worker in workers:
        worker.start()
    try:
        values = [results.get(timeout=60) for _ in workers]
    finally:
        for worker in workers:
            worker.join(timeout=30)
            if worker.is_alive():
                worker.kill()
    assert [w.exitcode for w in workers] == [0] * WORKERS
    return values


def test_processes_share_one_rate_limit_exactly(tmp_path):
    path = str(tmp_path / "state.db")
    assert sum(_run_workers(_rate_limited_worker, path)) == 30


def test_processes_share_one_budget_total_exactly(tmp_path):
    path = str(tmp_path / "state.db")
    _run_workers(_spending_worker, path)
    budget = BudgetPolicy(_models(), PRICING, limit_usd=50, state=SQLiteState(path))
    assert budget.spent_by("alice") == WORKERS * ATTEMPTS * 0.5
    with pytest.raises(ModelCallDenied):
        ModelGuard(budget).resolve(ALICE, "chat")


_RUNAWAY = """
import sys
from marshal_ai.state import SQLiteState
from marshal_ai.tools import RiskTierPolicy, RunawayAgentPolicy, ToolCallDenied, ToolGuard
from marshal_ai.policy import Principal

policy = RunawayAgentPolicy(RiskTierPolicy({"low": "allow"}), 3, 600, state=SQLiteState(sys.argv[1]))
guard = ToolGuard(tool_name="t", policy=policy)
if sys.argv[2] == "reset":
    policy.reset("alice")
for i in range(int(sys.argv[3])):
    try:
        guard.authorize(Principal("alice"), {"q": "same" if sys.argv[2] == "loop" else i})
        print("allow")
    except ToolCallDenied:
        print("deny")
"""


def test_runaway_trip_and_reset_cross_processes(tmp_path):
    def run(mode, calls):
        return subprocess.run(
            [sys.executable, "-c", _RUNAWAY, str(tmp_path / "state.db"), mode, str(calls)],
            capture_output=True, text=True, check=True, timeout=60,
        ).stdout.split()

    assert run("loop", 2) == ["allow", "allow"]
    assert run("loop", 1) == ["deny"]  # the third identical call, though the first two ran elsewhere
    assert run("other", 2) == ["deny", "deny"]
    assert run("reset", 2) == ["allow", "allow"]
    assert run("other", 1) == ["allow"]


def test_model_runaway_trip_and_reset_are_shared(tmp_path):
    first, second = (ModelRunawayPolicy(_models(), 2, 600, state=SQLiteState(tmp_path / "s.db")) for _ in range(2))
    context = {"prompt_fingerprint": "abc"}
    ModelGuard(first).resolve(ALICE, "chat", context)
    with pytest.raises(ModelCallDenied):
        ModelGuard(second).resolve(ALICE, "chat", context)
    with pytest.raises(ModelCallDenied):
        ModelGuard(first).resolve(ALICE, "chat")
    first.reset("alice")
    assert ModelGuard(second).resolve(ALICE, "chat") == "m"


def test_lethal_trifecta_across_three_trackers(store):
    docs = [Document(id="d1", content="salary", metadata={})]
    private = RetrievalGuard(
        lambda q, k: docs,
        FlowLabelingPolicy(AllowAll(), FlowTracker(state=store), default_labels={"private_data"}),
    )
    untrusted = ToolGuard(
        tool_name="fetch_url",
        policy=LethalTrifectaPolicy(ALLOW, FlowTracker(state=store), {"fetch_url": {"untrusted_content"}}),
    )
    email = ToolGuard(
        tool_name="send_email",
        policy=LethalTrifectaPolicy(
            ALLOW, FlowTracker(state=store), {"send_email": {"external_communication"}}, on_violation="deny"
        ),
    )
    email.authorize(ALICE, {})  # nothing read yet
    FlowTracker(state=store).reset(ALICE)
    private.retrieve("q", ALICE)
    untrusted.authorize(ALICE, {})
    with pytest.raises(ToolCallDenied, match="lethal trifecta"):
        email.authorize(ALICE, {})


def test_runaway_never_stores_raw_arguments(tmp_path):
    state = SQLiteState(tmp_path / "state.db")
    guard = ToolGuard(tool_name="t", policy=RunawayAgentPolicy(ALLOW, 2, 600, state=state))
    guard.authorize(ALICE, {"token": "hunter2-very-secret"})
    with pytest.raises(ToolCallDenied):
        guard.authorize(ALICE, {"token": "hunter2-very-secret"})
    stored = b"".join(path.read_bytes() for path in tmp_path.iterdir())
    assert b"alice" in stored  # the files read here really hold the state
    assert b"hunter2" not in stored


# --- fail closed ---


class DeadStore(StateStore):
    """Every operation fails, or only the writes once `writes_only` is set."""

    def __init__(self, writes_only: bool = False) -> None:
        self._memory = InMemoryState()
        self._writes_only = writes_only

    def _read(self, name, *args):
        if not self._writes_only:
            raise StateUnavailable("ConnectionError")
        return getattr(self._memory, name)(*args)

    def hit(self, key, window_seconds, value=""):
        raise StateUnavailable("ConnectionError")

    def count(self, key, window_seconds):
        return self._read("count", key, window_seconds)

    def add(self, key, amount):
        if amount:
            raise StateUnavailable("ConnectionError")
        return self._read("add", key, amount)

    def add_members(self, key, members):
        raise StateUnavailable("ConnectionError")

    def members(self, key):
        return self._read("members", key)

    def clear(self, key):
        raise StateUnavailable("ConnectionError")


@pytest.mark.parametrize("build", [
    lambda s: RateLimitPolicy(ALLOW, 5, 60, state=s),
    lambda s: RunawayAgentPolicy(ALLOW, 5, 60, state=s),
    lambda s: ToolCircuitBreakerPolicy(ALLOW, 5, 60, state=s),
    lambda s: LethalTrifectaPolicy(ALLOW, FlowTracker(state=s), {"t": {"private_data"}}),
])
def test_unavailable_store_is_an_audited_tool_denial(build):
    sink = InMemoryAuditSink()
    guard = ToolGuard(tool_name="t", policy=build(DeadStore()), audit_sink=sink, approval_handler=AutoApprove())
    with pytest.raises(ToolCallDenied, match="StateUnavailable"):
        guard.authorize(ALICE, {"secret": "v"})
    [entry] = sink.query()
    assert entry.outcome == "deny"
    assert "v" not in entry.arguments.values()


@pytest.mark.parametrize("build", [
    lambda s: BudgetPolicy(_models(), PRICING, 1, state=s),
    lambda s: CircuitBreakerPolicy(_models(), 5, 60, state=s),
    lambda s: ModelRateLimitPolicy(_models(), 5, 60, state=s),
    lambda s: ModelRunawayPolicy(_models(), 5, 60, state=s),
])
def test_unavailable_store_is_an_audited_model_denial(build):
    sink = InMemoryAuditSink()
    with pytest.raises(ModelCallDenied, match="StateUnavailable"):
        ModelGuard(build(DeadStore()), sink).resolve(ALICE, "chat")
    [entry] = sink.query()
    assert (entry.outcome, entry.resolved_model) == ("deny", None)


def test_unreachable_stores_raise_state_unavailable(tmp_path):
    with pytest.raises(StateUnavailable):
        SQLiteState(tmp_path / "missing" / "state.db")
    server = fakeredis.FakeServer()
    server.connected = False
    with pytest.raises(StateUnavailable):
        RedisState(fakeredis.FakeRedis(server=server)).hit("k", 60)


@pytest.mark.parametrize("mode", ["enforce", "shadow"])
def test_unavailable_flow_state_withholds_documents_except_in_shadow(mode):
    sink = InMemoryAuditSink()
    policy = FlowLabelingPolicy(AllowAll(), FlowTracker(state=DeadStore()), default_labels={"private_data"})
    guard = RetrievalGuard(lambda q, k: [Document(id="d1", content="x", metadata={})], policy, sink, mode=mode)
    assert [d.id for d in guard.retrieve("q", ALICE)] == ([] if mode == "enforce" else ["d1"])
    [entry] = sink.query()
    assert entry.denied_ids == ["d1"]
    assert "state store unavailable" in entry.denied_reasons["d1"]


def test_failed_tool_report_keeps_the_tools_own_error_and_warns(caplog):
    def broken():
        raise TimeoutError("downstream")

    store = DeadStore(writes_only=True)
    policy = ToolCircuitBreakerPolicy(RunawayAgentPolicy(ALLOW, 5, 60, failed_call_threshold=2), 5, 60, state=store)
    guard = ToolGuard(broken, policy)
    with caplog.at_level(logging.WARNING, "marshal_ai"), pytest.raises(TimeoutError):
        guard.call(ALICE, {})
    assert "not recorded" in caplog.text


def test_failed_model_reports_do_not_raise_and_warn(caplog):
    store = DeadStore(writes_only=True)
    sink = InMemoryAuditSink()
    policy = CircuitBreakerPolicy(BudgetPolicy(_models(), PRICING, 100, state=store), 5, 60, state=store)
    guard = ModelGuard(policy, sink)
    model = guard.resolve(ALICE, "chat")
    with caplog.at_level(logging.WARNING, "marshal_ai"):
        guard.record_usage(ALICE, model, 10, 10)
        guard.record_outcome(ALICE, model, success=False)
    assert "not counted" in caplog.text and "not recorded" in caplog.text
    assert len(sink.query()) == 3


class BrokenPolicy(ModelPolicy):
    def resolve(self, request):
        raise KeyError("sensitive detail")

    def fallback_chain(self, request):
        raise RuntimeError("also broken")


def test_model_guard_fails_closed_on_any_policy_error():
    sink = InMemoryAuditSink()
    with pytest.raises(ModelCallDenied):
        ModelGuard(BrokenPolicy(), sink).resolve(ALICE, "chat")
    [entry] = sink.query()
    assert entry.outcome == "deny" and "KeyError" in entry.reason and "sensitive detail" not in entry.reason


def test_model_guard_shadow_mode_survives_a_broken_policy():
    sink = InMemoryAuditSink()
    assert ModelGuard(BrokenPolicy(), sink, mode="shadow").resolve(ALICE, "chat") == "chat"
    [entry] = sink.query()
    assert entry.outcome == "deny" and entry.shadow


# --- budget periods and config ---


@pytest.mark.parametrize("period,advance", [("hour", 3600), ("day", 86400), ("month", 31 * 86400)])
def test_budget_resets_each_period(period, advance):
    clock = Clock(1_798_761_600.0)  # 2027-01-01T00:00:00Z, the start of all three
    policy = BudgetPolicy(_models(), PRICING, limit_usd=1, period=period, clock=clock)
    guard = ModelGuard(policy)
    guard.record_usage(ALICE, "m", 1000, 0)
    clock.now += advance - 1
    with pytest.raises(ModelCallDenied, match="budget"):
        guard.resolve(ALICE, "chat")
    clock.now += 1
    assert guard.resolve(ALICE, "chat") == "m"
    assert policy.spent_by("alice") == 0


def test_invalid_budget_period():
    with pytest.raises(ValueError, match="period"):
        BudgetPolicy(_models(), PRICING, 1, period="week")


def _config(*tool_wrappers, **budget):
    return {
        "tool_policy": {"base": {"type": "risk_tier", "tiers": {"low": "allow"}}, "wrappers": list(tool_wrappers)},
        "model_policy": {
            "base": {"type": "allowlist", "routes": {"chat": [{"model": "m"}]}},
            "wrappers": [{"type": "budget", "pricing": {"m": [1.0, 1.0]}, "limit_usd": 1, **budget}],
        },
    }


RATE = {"type": "rate_limit", "max_calls": 1, "window_seconds": 60}


def test_loaded_policies_share_state():
    state = InMemoryState()
    first, second = (load_policies(_config(RATE), state=state) for _ in range(2))
    ToolGuard(tool_name="t", policy=first.tool_policy).authorize(ALICE, {})
    with pytest.raises(ToolCallDenied, match="rate limit"):
        ToolGuard(tool_name="t", policy=second.tool_policy).authorize(ALICE, {})
    ModelGuard(first.model_policy).record_usage(ALICE, "m", 1000, 0)
    with pytest.raises(ModelCallDenied, match="budget"):
        ModelGuard(second.model_policy).resolve(ALICE, "chat")


def test_duplicate_state_names_need_a_name():
    with pytest.raises(PolicyConfigError, match="used twice"):
        load_policies(_config(RATE, RATE), state=InMemoryState())
    load_policies(_config(RATE, {**RATE, "name": "second"}), state=InMemoryState())
    load_policies(_config(RATE, RATE))  # nothing shared, nothing to clash


def test_budget_period_in_config():
    loaded = load_policies(_config(period="day"), state=InMemoryState())
    ModelGuard(loaded.model_policy).record_usage(ALICE, "m", 1000, 0)
    with pytest.raises(ModelCallDenied, match="budget"):
        ModelGuard(loaded.model_policy).resolve(ALICE, "chat")
    for bad in ("week", ["day"]):
        with pytest.raises(PolicyConfigError):
            load_policies(_config(period=bad))


def test_a_bad_database_path_fails_at_once_instead_of_waiting_for_a_lock(tmp_path):
    from marshal_ai._sqlite import enable_wal

    path = tmp_path / "ro.db"
    sqlite3.connect(path).execute("CREATE TABLE t (x)").connection.close()
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    start = time.monotonic()
    with pytest.raises(sqlite3.OperationalError):
        enable_wal(conn)
    assert time.monotonic() - start < 2


def test_in_memory_window_matches_a_plain_recount_as_events_expire():
    import random

    rng, now = random.Random(7), [0.0]
    state, log = InMemoryState(clock=lambda: now[0]), []
    for _ in range(2000):
        now[0] += rng.choice([0, 0.1, 1, 5])
        value = rng.choice("abc")
        log.append((now[0], value))
        live = [v for at, v in log if at >= now[0] - 30]
        assert state.hit("k", 30, value) == live.count(value)
        assert state.count("k", 30) == len(live)
    now[0] += 31
    assert state.count("k", 30) == 0 and not state._events
