"""`PostgresAuditSink`. The behaviour tests need a real server
(MARSHAL_TEST_PG_DSN, which CI provides) and skip otherwise. Without one,
a recording fake checks only what the sink *sends*: the statements, their
order and their parameters — not that PostgreSQL accepts them."""

import contextlib
import os
import subprocess
import sys
import uuid

import pytest

from marshal_ai.audit import AuditEntry
from marshal_ai.health import HeartbeatEntry
from marshal_ai.sinks import GENESIS_HASH
from marshal_ai.sinks_postgres import PostgresAuditSink
from marshal_ai.tools import ToolCallEntry


def retrieval(i: int, who: str = "alice", **kwargs) -> AuditEntry:
    return AuditEntry(float(i), who, f"q{i}", 1, ["d"], [], {}, **kwargs)


@pytest.mark.parametrize("name", ["", "a b", "t; DROP TABLE users", 't"', "a.b.c", "1t", "t" * 64])
def test_table_name_must_be_an_identifier(name: str):
    with pytest.raises(ValueError, match="identifier"):
        PostgresAuditSink("postgresql://unused", table=name)


def test_missing_psycopg_says_what_to_install(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setitem(sys.modules, "psycopg", None)
    with pytest.raises(ImportError, match=r"marshal-ai\[pgvector\]"):
        PostgresAuditSink("postgresql://unused")


class FakeConnection:
    def __init__(self, table_exists: bool) -> None:
        self.table_exists, self.closed, self.autocommit, self.log = table_exists, False, False, []

    def cursor(self, row_factory):
        return FakeCursor(self)

    @contextlib.contextmanager
    def transaction(self):
        self.log.append(("BEGIN", None))
        yield
        self.log.append(("COMMIT", None))

    def close(self):
        self.closed = True


class FakeCursor(contextlib.AbstractContextManager):
    def __init__(self, conn):
        self.conn = conn

    def __exit__(self, *exc):
        return None

    def execute(self, statement, params=None):
        text = statement if isinstance(statement, str) else statement.as_string(None)
        assert text.count("%s") == len(params or ()), text
        self.conn.log.append((text, params))

    def fetchone(self):
        if "to_regclass" in self.conn.log[-1][0]:
            return ("there" if self.conn.table_exists else None,)
        return None  # empty table

    def fetchall(self):
        return []


def test_statements_sent():
    pytest.importorskip("psycopg")
    conn = FakeConnection(table_exists=False)
    sink = PostgresAuditSink(lambda: conn, table="ops.Audit")
    assert conn.autocommit
    created = [text for text, _ in conn.log]
    assert any(text.startswith('CREATE TABLE "ops"."Audit" (') and "prev_hash text NOT NULL UNIQUE" in text for text in created)

    conn.log.clear()
    sink.write(retrieval(1))
    texts = [text for text, _ in conn.log]
    assert texts[:3] == [
        "BEGIN",
        "SET TRANSACTION ISOLATION LEVEL READ COMMITTED",
        "SELECT pg_advisory_xact_lock(%s::int, %s::regclass::oid::int)",
    ]
    assert texts[3] == 'SELECT hash FROM "ops"."Audit" ORDER BY seq DESC LIMIT 1' and texts[5] == "COMMIT"
    assert conn.log[2][1][1] == '"ops"."Audit"' and conn.log[4][1][4] == GENESIS_HASH

    conn.log.clear()
    sink.query(principal_id="x' OR '1'='1", since=1.0, until=2.0)
    assert conn.log == [(
        'SELECT data FROM "ops"."Audit" WHERE principal_id = %s AND timestamp >= %s AND timestamp <= %s ORDER BY seq',
        ["x' OR '1'='1", 1.0, 2.0],
    )]


def test_existing_table_needs_no_ddl_and_a_closed_connection_is_replaced():
    pytest.importorskip("psycopg")
    made = []

    def connect():
        made.append(FakeConnection(table_exists=True))
        return made[-1]

    sink = PostgresAuditSink(connect)
    assert [text for text, _ in made[0].log] == ["SELECT to_regclass(%s)"]
    made[0].closed = True
    sink.write(retrieval(1))
    assert len(made) == 2 and made[1].autocommit


# --- real server --------------------------------------------------------------


@pytest.fixture
def pg():
    dsn = os.environ.get("MARSHAL_TEST_PG_DSN")
    if not dsn:
        pytest.skip("set MARSHAL_TEST_PG_DSN to a PostgreSQL")
    psycopg = pytest.importorskip("psycopg")
    table = f"audit_{uuid.uuid4().hex[:8]}"
    conn = psycopg.connect(dsn, autocommit=True)
    yield dsn, table, conn
    conn.execute(f"DROP TABLE IF EXISTS {table}")
    conn.close()


def test_real_round_trip_and_query_filters(pg):
    dsn, table, _ = pg
    sink = PostgresAuditSink(dsn, table=table)
    written = [
        retrieval(1),
        ToolCallEntry(2.0, "bob", "send", {"to": "é"}, "low", "deny", "no", on_behalf_of=["alice"]),
        HeartbeatEntry(3.5, "alice"),
    ]
    for entry in written:
        sink.write(entry)

    assert sink.all_entries() == written and len(sink) == 3
    assert sink.query(principal_id="alice") == [written[0], written[2]]
    assert sink.query(since=2.0, until=2.0) == [written[1]]
    assert sink.query(denied_only=True) == sink.query(on_behalf_of="alice") == [written[1]]
    assert sink.query(principal_id="x' OR '1'='1") == []
    assert sink.verify().ok and sink.verify(sink.anchor()).checked == 3
    sink.close()
    assert PostgresAuditSink(dsn, table=table).verify().ok  # reopening creates nothing new


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE {t} SET data = replace(data, 'q2', 'qX')",
        "DELETE FROM {t} WHERE data LIKE '%\"q2\"%'",
        "UPDATE {t} SET hash = 'x' WHERE data LIKE '%\"q3\"%'",
    ],
)
def test_real_tampering_is_detected(pg, statement: str):
    dsn, table, conn = pg
    sink = PostgresAuditSink(dsn, table=table)
    for i in range(1, 5):
        sink.write(retrieval(i))
    conn.execute(statement.replace("{t}", table))
    assert not sink.verify().ok


def test_real_truncation_needs_an_anchor(pg):
    dsn, table, conn = pg
    sink = PostgresAuditSink(dsn, table=table)
    for i in range(1, 5):
        sink.write(retrieval(i))
    anchor = sink.anchor()
    conn.execute(f"DELETE FROM {table} WHERE seq = (SELECT max(seq) FROM {table})")
    assert sink.verify().ok and not sink.verify(anchor).ok


def test_real_dropped_connection_fails_one_write_then_reconnects(pg):
    import psycopg

    dsn, table, conn = pg
    made = []

    def connect():
        made.append(psycopg.connect(dsn))
        return made[-1]

    sink = PostgresAuditSink(connect, table=table)
    sink.write(retrieval(1))
    conn.execute("SELECT pg_terminate_backend(%s)", (made[0].info.backend_pid,))
    with pytest.raises(psycopg.OperationalError):
        sink.write(retrieval(2))
    sink.write(retrieval(3))
    assert len(made) == 2 and sink.verify().ok and len(sink) == 2


_WRITER = """
import sys
from marshal_ai.audit import AuditEntry
from marshal_ai.sinks_postgres import PostgresAuditSink
dsn, table, who = sys.argv[1:]
sink = PostgresAuditSink(dsn, table=table)
for i in range(100):
    sink.write(AuditEntry(float(i), who, "w", 0, [], [], {}))
"""


def test_real_concurrent_writers_make_one_chain(pg):
    dsn, table, conn = pg
    # A stricter default isolation level must not fork (or fail) the chain; the table doesn't exist yet either.
    env = {**os.environ, "PGOPTIONS": "-c default_transaction_isolation=serializable"}
    writers = [subprocess.Popen([sys.executable, "-c", _WRITER, dsn, table, f"w{n}"], env=env) for n in range(4)]
    assert [writer.wait(timeout=120) for writer in writers] == [0, 0, 0, 0]

    sink = PostgresAuditSink(dsn, table=table)
    result = sink.verify()
    assert result.ok and result.checked == 400
    assert conn.execute(f"SELECT count(DISTINCT prev_hash) FROM {table}").fetchone()[0] == 400
