"""Retention: `SQLiteAuditSink.archive()` cuts the old end off the chain
without breaking it, loses nothing however it is interrupted, and what it
removed stays checkable."""

import gzip
import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from marshal_ai import sinks
from marshal_ai.audit import AuditEntry
from marshal_ai.cli import main
from marshal_ai.sinks import ChainAnchor, SQLiteAuditSink, verify_archive


def entry(i: int, ts: float | None = None) -> AuditEntry:
    return AuditEntry(float(i) if ts is None else ts, "alice", f"query-{i}", 1, ["d"], [], {})


def make(path: Path, n: int = 10) -> SQLiteAuditSink:
    sink = SQLiteAuditSink(path)
    for i in range(1, n + 1):
        sink.write(entry(i))
    return sink


def sql(path: Path, statement: str, *params):
    conn = sqlite3.connect(path)
    rows = conn.execute(statement, params).fetchall()
    conn.commit()
    conn.close()
    return rows


def queries(entries) -> list[str]:
    return [e.query for e in entries]


def test_archive_moves_the_old_prefix_and_both_halves_verify(tmp_path: Path):
    sink = make(tmp_path / "a.db")
    result = sink.archive(5.0, tmp_path / "old.jsonl.gz")

    assert (result.count, result.path) == (4, tmp_path / "old.jsonl.gz")
    assert queries(sink.all_entries()) == [f"query-{i}" for i in range(5, 11)]
    assert sink.verify().ok and sink.verify().checked == 6
    assert verify_archive(result.path).checked == 4
    joined = verify_archive(result.path, sink=sink)
    assert joined.ok and joined.checked == 10
    with gzip.open(result.path, "rt") as f:
        assert [json.loads(json.loads(line)["data"])["query"] for line in f] == ["query-1", "query-2", "query-3", "query-4"]


def test_only_a_strict_prefix_is_archived(tmp_path: Path):
    sink = SQLiteAuditSink(tmp_path / "a.db")
    for i, ts in enumerate([1, 2, 50, 3, 60]):
        sink.write(entry(i, ts))
    assert sink.archive(10, tmp_path / "old.gz").count == 2
    assert [e.timestamp for e in sink.all_entries()] == [50, 3, 60]  # 3 is old, but behind a newer record


def test_nothing_old_enough_writes_no_file(tmp_path: Path):
    sink = make(tmp_path / "a.db")
    result = sink.archive(1.0, tmp_path / "old.gz")
    assert (result.count, result.path, result.anchor.count) == (0, None, 0)
    assert not (tmp_path / "old.gz").exists()


def test_successive_archives_join_and_the_oldest_can_be_deleted(tmp_path: Path):
    path = tmp_path / "a.db"
    sink = make(path)
    one = sink.archive(4.0, tmp_path / "1.gz")
    two = sink.archive(100.0, tmp_path / "2.gz")  # everything
    assert len(sink) == 0 and sink.anchor() == two.anchor == ChainAnchor(10, two.anchor.head_hash)
    sink.write(entry(11))
    sink.close()

    sink = SQLiteAuditSink(path)  # a fresh process picks the chain up from the checkpoint
    sink.write(entry(12))
    assert sink.verify().ok
    assert verify_archive(one.path, two.path, sink=sink).checked == 12
    one.path.unlink()  # retention
    assert verify_archive(two.path, sink=sink).ok


def test_a_missing_or_reordered_archive_is_detected(tmp_path: Path):
    sink = make(tmp_path / "a.db")
    one = sink.archive(3.0, tmp_path / "1.gz")
    two = sink.archive(6.0, tmp_path / "2.gz")
    three = sink.archive(9.0, tmp_path / "3.gz")
    assert verify_archive(one.path, two.path, three.path, sink=sink).ok
    assert not verify_archive(one.path, three.path).ok
    assert not verify_archive(two.path, one.path).ok
    assert not verify_archive(one.path, two.path, sink=sink).ok  # the database continues from 3
    assert not verify_archive(tmp_path / "nope.gz").ok


@pytest.mark.parametrize("damage", ["edit", "drop", "swap", "truncate-gzip", "empty"])
def test_damaged_archive_fails(tmp_path: Path, damage: str):
    path = make(tmp_path / "a.db").archive(8.0, tmp_path / "old.gz").path
    with gzip.open(path, "rt") as f:
        lines = f.readlines()
    if damage == "truncate-gzip":
        path.write_bytes(path.read_bytes()[:-20])
    else:
        if damage == "edit":
            lines[2] = lines[2].replace("query-3", "query-X")
        elif damage == "drop":
            del lines[2]
        elif damage == "swap":
            lines[2], lines[3] = lines[3], lines[2]
        else:
            lines = []
        with gzip.open(path, "wt") as f:
            f.writelines(lines)
    assert not verify_archive(path).ok


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE audit_entries SET data = replace(data, 'query-7', 'query-X')",
        "DELETE FROM audit_entries WHERE seq = 7",
        "DELETE FROM audit_entries WHERE seq = 5",  # the first one after the checkpoint
        "UPDATE audit_entries SET seq = 70 WHERE seq = 6",  # moved to the end
        "UPDATE audit_checkpoints SET head_hash = 'x'",
    ],
)
def test_tampering_after_an_archive_is_still_detected(tmp_path: Path, statement: str):
    path = tmp_path / "a.db"
    sink = make(path)
    sink.archive(5.0, tmp_path / "old.gz")
    sql(path, statement)
    assert not sink.verify().ok


def test_anchors_across_an_archive(tmp_path: Path):
    path = tmp_path / "a.db"
    sink = SQLiteAuditSink(path)
    anchors = {}
    for i in range(1, 11):
        sink.write(entry(i))
        anchors[i] = sink.anchor()
    archive = sink.archive(5.0, tmp_path / "old.gz")

    assert all(sink.verify(anchors[i]).ok for i in range(4, 11))  # the checkpoint and everything after it
    assert sink.verify(ChainAnchor(0, sinks.GENESIS_HASH)).ok
    older = sink.verify(anchors[2])
    assert not older.ok and "verify_archive" in older.reason
    assert all(verify_archive(archive.path, sink=sink, anchor=anchors[i]).ok for i in range(1, 11))
    assert verify_archive(archive.path, anchor=anchors[2]).ok
    assert not verify_archive(archive.path, anchor=anchors[9]).ok  # not in the file, no database given
    for i in (2, 4, 9):
        assert not verify_archive(archive.path, sink=sink, anchor=ChainAnchor(i, "f" * 64)).ok

    sql(path, "DELETE FROM audit_entries WHERE seq = 10")  # truncation: only an anchor sees it
    assert sink.verify().ok
    assert not sink.verify(anchors[10]).ok
    assert not verify_archive(archive.path, sink=sink, anchor=anchors[10]).ok


def test_a_forged_checkpoint_cannot_satisfy_a_later_anchor(tmp_path: Path):
    path = tmp_path / "a.db"
    sink = make(path)
    held_elsewhere = sink.anchor()
    # Delete the lot and claim it was archived, with a head of the forger's choosing.
    sql(path, "CREATE TABLE audit_checkpoints (archived INTEGER PRIMARY KEY, head_hash TEXT, created_at REAL)")
    sql(path, "INSERT INTO audit_checkpoints VALUES (10, ?, 0)", "e" * 64)
    sql(path, "DELETE FROM audit_entries")
    assert sink.verify().ok  # the documented limit
    assert not sink.verify(held_elsewhere).ok


def test_never_overwrites_and_refuses_a_broken_chain(tmp_path: Path):
    path = tmp_path / "a.db"
    sink = make(path)
    (tmp_path / "old.gz").write_bytes(b"precious")
    with pytest.raises(FileExistsError):
        sink.archive(5.0, tmp_path / "old.gz")
    assert (tmp_path / "old.gz").read_bytes() == b"precious" and len(sink) == 10

    for seq in (2, 5):  # inside the prefix, and the first record that would be kept
        sql(path, "UPDATE audit_entries SET prev_hash = 'x' WHERE seq = ?", seq)
        with pytest.raises(ValueError, match="broken chain"):
            sink.archive(5.0, tmp_path / "new.gz")
        assert len(sink) == 10 and not (tmp_path / "new.gz").exists()


def test_archived_data_is_scrubbed_from_the_database_file(tmp_path: Path):
    path = tmp_path / "a.db"
    make(path).archive(5.0, tmp_path / "old.gz")
    raw = path.read_bytes()
    assert b"query-2" not in raw and b"query-7" in raw


def fail(*_args, **_kwargs):
    raise OSError("injected")


@pytest.mark.parametrize("step", ["os.fsync", "os.link", "_read_archive", "delete"])
def test_a_failing_step_loses_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, step: str):
    path = tmp_path / "a.db"
    sink = make(path)
    with monkeypatch.context() as patch:
        if step.startswith("os."):
            patch.setattr(sinks.os, step[3:], fail)
        elif step == "_read_archive":
            patch.setattr(sinks, step, lambda _path: iter(()))  # reads back wrong
        else:
            sql(path, "CREATE TRIGGER no_delete BEFORE DELETE ON audit_entries BEGIN SELECT RAISE(ABORT, 'injected'); END")
        with pytest.raises((OSError, sqlite3.Error)):
            sink.archive(5.0, tmp_path / "old.gz")
    assert len(sink) == 10 and sink.verify().ok
    assert not list(tmp_path.glob("*.tmp"))
    if step == "delete":  # the file was already published; the checkpoint went back with the delete
        sql(path, "DROP TRIGGER no_delete")
        (tmp_path / "old.gz").unlink()
    else:
        assert not (tmp_path / "old.gz").exists()
    assert sink.archive(5.0, tmp_path / "old.gz").count == 4


_CRASH = """
import os, sys
from marshal_ai import sinks
db, out, point = sys.argv[1:]
sink = sinks.SQLiteAuditSink(db)
if point == "before-publish":
    sinks.os.link = lambda *a: os._exit(9)
elif point == "after-publish":
    real = sinks.os.link
    sinks.os.link = lambda *a: (real(*a), os._exit(9))
else:
    sink._conn.set_trace_callback(lambda s: os._exit(9) if s.startswith(point) else None)
sink.archive(5.0, out)
"""


@pytest.mark.parametrize("point", ["before-publish", "after-publish", "INSERT INTO audit_checkpoints", "DELETE", "COMMIT"])
def test_a_killed_process_loses_nothing(tmp_path: Path, point: str):
    path, out = tmp_path / "a.db", tmp_path / "old.gz"
    make(path).close()
    if point == "COMMIT":  # the first COMMITs are reads; die on the one that would make the delete durable
        script = _CRASH.replace(
            "sink._conn.set_trace_callback(lambda s: os._exit(9) if s.startswith(point) else None)",
            "seen = []\n    sink._conn.set_trace_callback(lambda s: (seen.append(s), "
            "os._exit(9) if s == 'COMMIT' and any(q.startswith('DELETE') for q in seen) else None))",
        )
    else:
        script = _CRASH
    assert subprocess.run([sys.executable, "-c", script, str(path), str(out), point]).returncode == 9

    sink = SQLiteAuditSink(path)
    assert len(sink) == 10 and sink.verify().ok
    if out.exists():
        assert verify_archive(out).ok
        out.unlink()
    assert sink.archive(5.0, out).count == 4
    assert verify_archive(out, sink=sink).ok


_WRITER = """
import sys
from marshal_ai.audit import AuditEntry
from marshal_ai.sinks import SQLiteAuditSink
sink = SQLiteAuditSink(sys.argv[1])
print("ready", flush=True)
for i in range(150):
    sink.write(AuditEntry(1000.0 + i, sys.argv[2], "w", 0, [], [], {}))
"""


def test_writers_in_other_processes_while_archiving(tmp_path: Path):
    path = tmp_path / "a.db"
    sink = make(path, 200)
    writers = [
        subprocess.Popen([sys.executable, "-c", _WRITER, str(path), f"w{n}"], stdout=subprocess.PIPE, text=True)
        for n in range(3)
    ]
    for writer in writers:
        assert writer.stdout.readline() == "ready\n"
    archives = [sink.archive(before, tmp_path / f"{before}.gz") for before in (50, 120, 500)]
    assert [writer.wait(timeout=120) for writer in writers] == [0, 0, 0]

    assert sum(a.count for a in archives) == 200
    result = verify_archive(*(a.path for a in archives), sink=sink)
    assert result.ok and result.checked == 650 and len(sink) == 450


def test_an_existing_database_opens_unchanged(tmp_path: Path):
    path = tmp_path / "a.db"
    make(path).close()
    before = path.read_bytes()
    if os.name == "posix":
        path.chmod(0o400)
    sink = SQLiteAuditSink(path)
    assert sink.verify().ok and sink.anchor().count == 10
    sink.close()
    assert path.read_bytes() == before


def test_cli_archive_and_verify(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    path, out = tmp_path / "a.db", tmp_path / "old.jsonl.gz"
    make(path).close()

    main(["archive", str(path), str(out), "--older-than-days", "1"])
    assert "archived 10 records" in capsys.readouterr().out
    main(["archive", str(path), str(tmp_path / "none.gz"), "--older-than-days", "1"])
    assert "nothing old enough" in capsys.readouterr().out
    main(["verify", str(path)])
    main(["verify", str(path), str(out)])
    assert "ok: 10 records verified" in capsys.readouterr().out

    for argv in (
        ["verify", str(tmp_path / "typo.db")],
        ["verify", str(path), str(tmp_path / "typo.gz")],
        ["archive", str(path), str(out), "--older-than-days", "0"],
    ):
        with pytest.raises(SystemExit) as exit_info:
            main(argv)
        assert exit_info.value.code != 0
    assert not (tmp_path / "typo.db").exists()


def test_cli_anchor_catches_newest_records_deleted(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    path, out = tmp_path / "a.db", tmp_path / "old.jsonl.gz"
    make(path).close()
    main(["archive", str(path), str(out), "--older-than-days", "1"])
    make(path).close()  # newer records, still in the database
    capsys.readouterr()
    main(["verify", str(path)])
    anchor = capsys.readouterr().out.rsplit(": ", 1)[1].strip()
    main(["verify", str(path), "--anchor", anchor])

    con = sqlite3.connect(path)
    con.execute("DELETE FROM audit_entries WHERE seq = (SELECT max(seq) FROM audit_entries)")
    con.commit()
    con.close()
    main(["verify", str(path)])  # what's left is still a valid, shorter chain
    for archives in ([], [str(out)]):
        with pytest.raises(SystemExit, match="FAILED"):
            main(["verify", str(path), *archives, "--anchor", anchor])
    with pytest.raises(SystemExit):
        main(["verify", str(path), "--anchor", "12:nothex"])
