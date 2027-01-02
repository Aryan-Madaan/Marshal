"""Writers sharing a commit, and sharing a file."""

import functools
import sqlite3
import subprocess
import sys
import threading
import time

from marshal_ai.sinks import ChainAnchor, SQLiteAuditSink
from marshal_ai.tools import ToolCallEntry


def entry(principal_id: str) -> ToolCallEntry:
    return ToolCallEntry(time.time(), principal_id, "t", {}, "low", "allow", "r", None)


def run_together(sink: SQLiteAuditSink, principals: list[str]) -> dict[str, BaseException]:
    """Queue every write while the lock is held, so they meet in one batch."""
    errors: dict[str, BaseException] = {}

    def write(principal_id: str) -> None:
        try:
            sink.write(entry(principal_id))
        except BaseException as exc:
            errors[principal_id] = exc

    threads = [threading.Thread(target=write, args=(p,)) for p in principals]
    with sink._lock:
        for thread in threads:
            thread.start()
        while len(sink._queue) < len(threads):
            time.sleep(0.001)
    for thread in threads:
        thread.join()
    return errors


def stored(path) -> list[str]:
    with sqlite3.connect(path) as conn:
        return [row[0] for row in conn.execute("SELECT principal_id FROM audit_entries ORDER BY seq")]


def test_queued_writes_are_committed_when_write_returns(tmp_path):
    sink = SQLiteAuditSink(tmp_path / "a.db")
    names = [f"p{i}" for i in range(8)]
    assert run_together(sink, names) == {}
    assert sorted(stored(tmp_path / "a.db")) == names
    assert sink.verify().ok


def test_a_record_that_cannot_be_stored_fails_only_its_own_writer(tmp_path):
    sink = SQLiteAuditSink(tmp_path / "a.db")
    bad = "lone \ud800 surrogate"
    errors = run_together(sink, ["a", bad, "b", "c"])
    assert list(errors) == [bad]
    assert sorted(stored(tmp_path / "a.db")) == ["a", "b", "c"]
    assert sink.verify().ok


def test_no_writer_returns_success_when_nothing_can_be_written(tmp_path):
    sink = SQLiteAuditSink(tmp_path / "a.db")
    sink._conn.close()
    names = ["a", "b", "c", "d"]
    assert sorted(run_together(sink, names)) == names


def test_committed_records_survive_a_killed_process(tmp_path):
    path = tmp_path / "a.db"
    code = (
        "import sys, os\n"
        "from marshal_ai.sinks import SQLiteAuditSink\n"
        "from marshal_ai.tools import ToolCallEntry\n"
        "sink = SQLiteAuditSink(sys.argv[1])\n"
        "for i in range(20): sink.write(ToolCallEntry(float(i), 'p', 't', {}, 'low', 'allow', 'r', None))\n"
        "os._exit(1)\n"
    )
    subprocess.run([sys.executable, "-c", code, str(path)], check=False)
    sink = SQLiteAuditSink(path)
    assert len(sink) == 20 and sink.verify().ok


def test_a_trail_the_owner_put_in_wal_mode_stays_there(tmp_path):
    SQLiteAuditSink(tmp_path / "a.db").close()
    with sqlite3.connect(tmp_path / "a.db") as conn:
        conn.execute("PRAGMA journal_mode=WAL")
    sink = SQLiteAuditSink(tmp_path / "a.db")
    assert sink._conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"


def small_pages(sink: SQLiteAuditSink) -> None:
    sink._pages = functools.partial(SQLiteAuditSink._pages, sink, size=3)


def test_verify_reading_in_pages_checks_every_record_and_the_anchor(tmp_path):
    sink = SQLiteAuditSink(tmp_path / "a.db")
    for i in range(10):
        sink.write(entry(f"p{i}"))
    anchor = sink.anchor()
    small_pages(sink)
    assert sink.verify(anchor=anchor).checked == 10 and sink.verify(anchor=anchor).ok
    assert not sink.verify(anchor=ChainAnchor(5, anchor.head_hash)).ok
    for seq in (1, 3, 4, 10):
        sink._conn.execute("BEGIN")
        sink._conn.execute("UPDATE audit_entries SET data = data || ' ' WHERE seq = ?", (seq,))
        rows = sink._conn.execute("SELECT * FROM audit_entries").fetchall()
        sink._conn.execute("COMMIT")
        assert len(rows) == 10
        assert sink.verify().broken_at_seq == seq
        sink._conn.execute("UPDATE audit_entries SET data = rtrim(data) WHERE seq = ?", (seq,))
        assert sink.verify().ok


def test_verify_starts_over_if_records_are_archived_while_it_reads(tmp_path):
    sink = SQLiteAuditSink(tmp_path / "a.db")
    for i in range(10):
        sink.write(ToolCallEntry(float(i), "p", "t", {}, "low", "allow", "r", None))
    pages, archived = SQLiteAuditSink._pages, []

    def archive_midway(last):
        for n, row in enumerate(pages(sink, last, size=3)):
            if n == 2 and not archived:
                archived.append(sink.archive(before=8.0, to=tmp_path / "old.gz"))
            yield row

    sink._pages = archive_midway
    result = sink.verify()
    assert archived[0].count == 8 and result.ok and result.checked == 2


def test_wal_is_asked_for_and_writes_stay_fully_synced(tmp_path):
    sink = SQLiteAuditSink(tmp_path / "a.db", wal=True)
    assert sink._conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    assert sink._conn.execute("PRAGMA synchronous").fetchone()[0] == 2  # FULL
    sink.write(entry("p"))
    again = SQLiteAuditSink(tmp_path / "a.db")  # the file keeps the mode
    assert again._conn.execute("PRAGMA synchronous").fetchone()[0] == 2
    assert again._conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal" and len(again) == 1


def test_archived_records_do_not_linger_in_the_wal(tmp_path):
    sink = SQLiteAuditSink(tmp_path / "a.db", wal=True)
    sink.write(ToolCallEntry(1.0, "findme-principal", "t", {}, "low", "allow", "r", None))
    sink.write(ToolCallEntry(9.0, "kept", "t", {}, "low", "allow", "r", None))
    sink.archive(before=5.0, to=tmp_path / "old.gz")
    for path in tmp_path.glob("a.db*"):
        assert b"findme-principal" not in path.read_bytes(), path.name
