"""Limits that hold across processes: four workers, one budget, one rate limit.

A web app usually runs several workers. A policy that keeps its state in
the process enforces its limit once *per worker*, so four workers allow
four times the budget. Give the same policies one `SQLiteState` (one host)
or `RedisState` (many hosts) and the limit is the limit.

Run: python examples/shared_state_example.py
"""

import multiprocessing
import tempfile
from pathlib import Path

from marshal_ai import (
    AllowlistModelPolicy,
    BudgetPolicy,
    ModelCallDenied,
    ModelCandidate,
    ModelGuard,
    ModelRateLimitPolicy,
    Principal,
)
from marshal_ai.state import SQLiteState

WORKERS, REQUESTS = 4, 20
PRICING = {"gpt-fast": (0.5, 1.5)}  # USD per 1K tokens


def worker(state_path, results) -> None:
    state = SQLiteState(state_path) if state_path else None  # None: state stays in this process
    policy = AllowlistModelPolicy({"chat": [ModelCandidate("gpt-fast")]})
    policy = BudgetPolicy(policy, PRICING, limit_usd=10, period="day", state=state)
    policy = ModelRateLimitPolicy(policy, max_calls=30, window_seconds=60, state=state)
    guard = ModelGuard(policy)

    calls, spent = 0, 0.0
    for _ in range(REQUESTS):
        try:
            model = guard.resolve(Principal("support-agent"), "chat")
        except ModelCallDenied:
            continue
        guard.record_usage(Principal("support-agent"), model, prompt_tokens=400, completion_tokens=200)  # $0.50
        calls, spent = calls + 1, spent + 0.5
    results.put((calls, spent))


def run(state_path) -> None:
    results = multiprocessing.Queue()
    workers = [multiprocessing.Process(target=worker, args=(state_path, results)) for _ in range(WORKERS)]
    for process in workers:
        process.start()
    totals = [results.get(timeout=60) for _ in workers]
    for process in workers:
        process.join()
    print(f"{sum(c for c, _ in totals)} of {WORKERS * REQUESTS} calls allowed, ${sum(s for _, s in totals):.2f} spent")


if __name__ == "__main__":
    print("limits: $10 a day, 30 calls a minute")
    print("\nstate per process (the default):")
    run(None)
    print("\none SQLiteState shared by all workers:")
    run(Path(tempfile.mkdtemp()) / "state.db")
    print("(calls already in flight when the budget runs out can overshoot it slightly)")
