"""One hash-chained audit trail written from many hosts, in PostgreSQL.

    from marshal_ai.sinks_postgres import PostgresAuditSink

    sink = PostgresAuditSink("postgresql://audit_writer@db/marshal")

The chain format, `verify()` and `anchor()` are those of
`SQLiteAuditSink` (same code), and the same things are and aren't
detected: see `SQLiteAuditSink.verify`. The server is what SQLite lacks —
a lock that writers on every host share. Requires the `[pgvector]` extra,
which installs psycopg 3 (the pgvector server extension is not needed).

**One chain, no forks.** A write takes a transaction-scoped advisory lock
keyed on the table, reads the newest hash, inserts, and commits, which
releases the lock. An advisory lock rather than `LOCK TABLE` or a row
lock: it works on an empty table, doesn't block readers, and needs no
UPDATE or DELETE privilege, so the writing role can be granted just SELECT
and INSERT once the table exists. The transaction is pinned to READ
COMMITTED, because under a stricter default the snapshot would predate the
lock and show a stale head. `prev_hash` is UNIQUE, so even a writer that
skips the lock cannot fork the chain.

Limits:
  - No `archive()`. Partitioning and retention of this table are not
    handled here, and deleting old rows makes `verify()` fail.
  - Writes are serialized across all hosts, one round trip of several
    statements each.
  - A host that hangs while holding the lock stalls every writer until the
    server drops it: set `idle_in_transaction_session_timeout` for the
    writing role.
  - `verify()` and `all_entries()` load the whole table.
"""

from __future__ import annotations

import threading
from typing import Any, Callable, Optional

from marshal_ai.audit import AuditableEvent, AuditSink
from marshal_ai.connectors.pgvector import _identifier
from marshal_ai.sinks import (
    GENESIS_HASH,
    ChainAnchor,
    ChainVerificationResult,
    _canonical_json,
    _decode_rows,
    _hash_link,
    _verify_chain,
    _where,
)

_LOCK_SPACE = 0x4D52534C  # first key of the two-key advisory lock, so ours don't collide with an application's


class PostgresAuditSink(AuditSink):
    """`conninfo` is a libpq connection string or URL, or a function
    returning a new `psycopg.Connection`. The sink owns that connection: it
    switches it to autocommit, closes it in `close()`, and gets a new one
    if it is found closed or broken. A write that fails raises — the entry
    was not recorded (or, if the connection died during COMMIT, may have
    been). `table` may be `schema.table`; it is created if missing.
    """

    def __init__(self, conninfo: str | Callable[[], Any], table: str = "marshal_audit_entries") -> None:
        # Validated, so quoting by hand is safe where a name is passed as a value.
        parts = _identifier(table)
        try:
            from psycopg import connect, errors, sql
            from psycopg.rows import tuple_row
        except ImportError as exc:
            raise ImportError("PostgresAuditSink needs psycopg 3: pip install 'marshal-ai[pgvector]'") from exc

        self._connect = conninfo if callable(conninfo) else lambda: connect(conninfo)
        self._lost_creation_race = (errors.DuplicateTable, errors.DuplicateObject, errors.UniqueViolation)
        self._row_factory = tuple_row
        self._name = ".".join(f'"{part}"' for part in parts)
        self._sql = sql
        self._table = sql.Identifier(*parts)
        self._lock = threading.Lock()
        self._conn: Any = None
        with self._lock:
            self._create_table()

    def _cursor(self) -> Any:
        """A cursor on a live connection; call with `self._lock` held."""
        if self._conn is None or self._conn.closed:
            conn = self._connect()
            conn.autocommit = True  # so `transaction()` below really commits, not just releases a savepoint
            self._conn = conn
        return self._conn.cursor(row_factory=self._row_factory)

    def _statement(self, template: str, **parts: Any) -> Any:
        return self._sql.SQL(template).format(table=self._table, **parts)

    def _create_table(self) -> None:
        with self._cursor() as cursor:
            # Looked up first: CREATE ... IF NOT EXISTS demands CREATE on the schema even when the table is there.
            cursor.execute("SELECT to_regclass(%s)", (self._name,))
            if cursor.fetchone()[0] is not None:
                return
            try:
                with self._conn.transaction():
                    cursor.execute(self._statement(
                        "CREATE TABLE {table} ("
                        "seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, "
                        "kind text NOT NULL, "
                        "timestamp double precision NOT NULL, "
                        "principal_id text NOT NULL, "
                        "data text NOT NULL, "  # text, not jsonb: the hash is over these exact bytes
                        "prev_hash text NOT NULL UNIQUE, "
                        "hash text NOT NULL)"
                    ))
                    cursor.execute(self._statement("CREATE INDEX ON {table} (principal_id)"))
                    cursor.execute(self._statement("CREATE INDEX ON {table} (timestamp)"))
            except self._lost_creation_race:
                pass  # another host starting at the same time made it, indexes and all, in its own transaction

    def _fetch(self, template: str, params: Any = (), **parts: Any) -> list[tuple[Any, ...]]:
        with self._lock, self._cursor() as cursor:
            cursor.execute(self._statement(template, **parts), params)
            return cursor.fetchall()

    def write(self, entry: AuditableEvent) -> None:
        data = entry.to_dict()
        canonical = _canonical_json(data)
        with self._lock, self._cursor() as cursor, self._conn.transaction():
            cursor.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            cursor.execute("SELECT pg_advisory_xact_lock(%s::int, %s::regclass::oid::int)", (_LOCK_SPACE, self._name))
            cursor.execute(self._statement("SELECT hash FROM {table} ORDER BY seq DESC LIMIT 1"))
            row = cursor.fetchone()
            prev_hash = row[0] if row is not None else GENESIS_HASH
            cursor.execute(
                self._statement(
                    "INSERT INTO {table} (kind, timestamp, principal_id, data, prev_hash, hash) "
                    "VALUES (%s, %s, %s, %s, %s, %s)"
                ),
                (data["kind"], entry.timestamp, entry.principal_id, canonical, prev_hash,
                 _hash_link(prev_hash, canonical)),
            )

    def all_entries(self) -> list[AuditableEvent]:
        return self.query()

    def query(
        self,
        *,
        principal_id: Optional[str] = None,
        since: Optional[float] = None,
        until: Optional[float] = None,
        denied_only: bool = False,
        on_behalf_of: Optional[str] = None,
    ) -> list[AuditableEvent]:
        """`AuditSink.query` semantics, with principal and time filtered by
        the server."""
        where, params = _where(principal_id, since, until, "%s")
        rows = self._fetch("SELECT data FROM {table} {where} ORDER BY seq", params, where=self._sql.SQL(where))
        return _decode_rows(rows, on_behalf_of, denied_only)

    def anchor(self) -> ChainAnchor:
        """The current `ChainAnchor` — publish it externally on a schedule."""
        count, head_hash = self._fetch(
            "SELECT count(*), (SELECT hash FROM {table} ORDER BY seq DESC LIMIT 1) FROM {table}"
        )[0]
        return ChainAnchor(count=count, head_hash=head_hash or GENESIS_HASH)

    def verify(self, anchor: Optional[ChainAnchor] = None) -> ChainVerificationResult:
        """As `SQLiteAuditSink.verify`, over one snapshot of the table."""
        rows = self._fetch("SELECT seq, kind, principal_id, data, prev_hash, hash FROM {table} ORDER BY seq")
        return _verify_chain(rows, anchor)

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()

    def __len__(self) -> int:
        return self._fetch("SELECT count(*) FROM {table}")[0][0]
