"""Shared by the modules that keep their own SQLite file."""

from __future__ import annotations

import sqlite3
import time


def enable_wal(conn: sqlite3.Connection, timeout: float = 10.0) -> None:
    """Switch to WAL, waiting for other processes. On a new file the switch
    fails with "database is locked" at once, ignoring the connection's own
    timeout, while another process is doing the same — as when several
    workers start together."""
    deadline = time.monotonic() + timeout
    while True:
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            return
        except sqlite3.OperationalError as exc:
            if "locked" not in str(exc) or time.monotonic() >= deadline:
                raise
            time.sleep(0.01)
