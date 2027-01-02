"""Durable, tamper-evident audit storage, for when the trail has to outlive
the process: for example the logs an EU AI Act deployer of a high-risk system
keeps at least six months (Art. 26(6)).

`InMemoryAuditSink` (marshal_ai.audit) doesn't survive a restart at all.
`JSONLAuditSink` does, but an append-only text file gives you no defense
against someone editing or truncating it after the fact, and answering
"show me everything for principal X since June 1" means reading and
re-parsing the entire file every time. `SQLiteAuditSink` closes both
gaps using nothing but the standard library (`sqlite3`, already in every
CPython install — no new dependency, no infra to stand up):

  - durable storage that survives a process restart (a real file, real
    transactions, not a process-lifetime list);
  - indexed queries on `principal_id` and `timestamp`, the two axes
    `AuditSink.query()` already filters on;
  - a hash chain over every stored record, so an edit, deletion, or
    reorder of past entries is detectable after the fact via `verify()`
    — see that method's docstring for exactly what it proves and what it
    doesn't;
  - retention: `archive()` moves the oldest records to a compressed file
    without breaking that chain, and `verify_archive()` checks archives
    on their own and against the live database. Deleting an archive file
    is then the retention deletion.

Writers on many hosts need a server: `marshal_ai.sinks_postgres`, which
shares the chain format and verification below.

Built entirely on top of the existing `AuditSink` interface
(`marshal_ai/audit.py`) — this module subclasses it and reuses the same
`kind` discriminator + `register_entry_type` registry `JSONLAuditSink`
uses to round-trip mixed entry types, rather than inventing a second
serialization scheme.

What this deliberately does *not* claim to solve: this is *your own
process's* record of its *own* governance decisions, made tamper-evident
after the fact. It proves the log of "what Marshal decided" hasn't been
silently altered since it was written. It says nothing about, and has no
way to check, whether a model vendor Marshal routed a call to actually
honors its retention/deletion promises downstream — that's the same
scope limit `ResidencyPolicy`/`RetentionPolicy` (`marshal_ai/models.py`)
already state explicitly for the routing decision itself; this module
just makes sure the *record* of that decision can't be quietly rewritten
later.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import sqlite3
import tempfile
import threading
import time
import zlib
from collections import deque
from contextlib import contextmanager
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Iterable, Iterator, Optional, Sequence

from marshal_ai._sqlite import enable_wal
from marshal_ai.audit import AuditableEvent, AuditSink, acted_for, decode_entry, is_denied

# `decode_entry` (audit.py) turns a decoded JSON dict back into the right
# dataclass via the `kind` discriminator + `register_entry_type` registry
# — exactly the reconstruction `JSONLAuditSink.all_entries` does. Reusing
# the public function here (instead of reimplementing the same three
# lines against the private `_ENTRY_TYPES` dict, or reaching into
# audit.py's own private `_decode_entry`) keeps there being exactly one
# place, publicly reachable, that knows how to turn a `kind` string back
# into a class.

# The hash that would precede the very first record in a chain: a fixed,
# known constant, not derived from any content, so `verify()` always has
# a deterministic anchor to start hashing forward from regardless of what
# the first real record turns out to contain.
GENESIS_HASH = "0" * 64


def _canonical_json(data: dict[str, Any]) -> str:
    """The exact bytes that get hashed for a record — same
    `json.dumps(..., sort_keys=True)` convention `JSONLAuditSink` already
    uses for its on-disk lines, so a `SQLiteAuditSink` and a
    `JSONLAuditSink` fed the same entries would hash identically. Key
    order must be deterministic for the hash to be reproducible at all;
    `sort_keys=True` is what guarantees that regardless of a dataclass's
    field-declaration order.
    """
    return json.dumps(data, sort_keys=True)


def _hash_link(prev_hash: str, canonical_data: str) -> str:
    """SHA-256 over the previous record's hash plus this record's own
    canonical content — the standard hash-chain construction (the same
    idea a Merkle log or a blockchain's block-hash uses): every hash
    commits to everything written before it, so changing, deleting, or
    reordering any earlier record changes this hash and every hash after
    it. `:` is an arbitrary but fixed separator between the two
    components — its only job is making the concatenation unambiguous;
    `prev_hash` is always a fixed-length hex digest so collision risk
    from the separator choice itself is not a real concern.
    """
    return hashlib.sha256(f"{prev_hash}:{canonical_data}".encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ChainVerificationResult:
    """Result of a sink's `verify()` or of `verify_archive()` (where
    `broken_at_seq` is the record's position in the whole chain).

    `ok=True` means every stored record's hash matches a hash recomputed
    from (that record's own canonical content, the previous record's
    *stored* hash) — the chain is intact end to end, and `checked` is the
    total number of records that were walked.

    `ok=False` pinpoints the *first* record where that stops being true.
    A hash chain only proves integrity forward from a break, not backward
    past it — once one link is broken, records after it can't be trusted
    to be unaltered either (that's the entire point of chaining them),
    so `verify()` stops at the first break rather than continuing to
    report on records whose own guarantee has already been undermined.
    `broken_at_seq`/`broken_kind`/`broken_principal_id` identify the
    offending record without repeating its content — same discipline the
    audit trail itself follows: enough to locate the record and go
    inspect it directly, never a copy of what might be sensitive in it.
    """

    ok: bool
    checked: int
    broken_at_seq: Optional[int] = None
    broken_kind: Optional[str] = None
    broken_principal_id: Optional[str] = None
    reason: Optional[str] = None


@dataclass(frozen=True)
class ChainAnchor:
    """A point-in-time commitment to the chain: how many records had been
    written to it (archived ones included) and the hash of the newest one.
    A hash chain alone can't detect the newest records being deleted (what's left is still a valid, shorter
    chain) or the whole file being rolled back to an older copy. Store an
    anchor somewhere the database's own writer can't rewrite — a
    write-once bucket, a ticket, a signed message, a second system's log
    — and pass it to `verify(anchor=...)` later."""

    count: int
    head_hash: str


_GENESIS = ChainAnchor(count=0, head_hash=GENESIS_HASH)


def _verify_chain(
    rows: Iterable[Sequence[Any]],
    anchor: Optional[ChainAnchor] = None,
    checkpoints: Sequence[ChainAnchor] = (_GENESIS,),
) -> ChainVerificationResult:
    """Walk `(seq, kind, principal_id, data, prev_hash, hash)` rows, oldest
    first. `checkpoints` are the points the chain has been archived up to,
    oldest first; the rows must continue from the last one (genesis when
    nothing was ever archived). Shared by every chained sink so there is
    one definition of "intact"."""
    base = checkpoints[-1]

    def broken(checked: int, reason: str, row: Optional[Sequence[Any]] = None) -> ChainVerificationResult:
        seq, kind, principal_id = row[:3] if row else (None, None, None)
        return ChainVerificationResult(False, checked, seq, kind, principal_id, reason)

    expected_prev = base.head_hash
    checked = 0
    anchored_row: tuple[Optional[Sequence[Any]], Optional[str]] = (None, None)  # (row, its hash)
    for checked, row in enumerate(rows, start=1):
        data, stored_prev, stored_hash = row[3:6]
        if stored_prev != expected_prev:
            return broken(
                checked,
                "stored prev_hash does not match the previous record's hash "
                "— a record before this one was edited, deleted, or reordered",
                row,
            )
        if _hash_link(stored_prev, data) != stored_hash:
            return broken(
                checked,
                "stored hash does not match a hash recomputed from this "
                "record's own content — this record's data or hash was edited directly",
                row,
            )
        expected_prev = stored_hash
        if anchor is not None and base.count + checked == anchor.count:
            anchored_row = (row, stored_hash)

    if anchor is not None:
        total = base.count + checked
        if total < anchor.count:
            return broken(
                checked,
                f"chain holds {total} records but the anchor commits to {anchor.count} "
                "— the newest records were deleted, or the file was rolled back",
            )
        row = None
        if anchor.count > base.count:
            row, anchored_hash = anchored_row
        else:
            anchored_hash = {c.count: c.head_hash for c in checkpoints}.get(anchor.count)
            if anchored_hash is None:
                return broken(
                    checked,
                    "the anchored record has been archived, so this database alone cannot check it "
                    "— pass the archive files to verify_archive()",
                )
        if anchored_hash != anchor.head_hash:
            return broken(checked, "record at the anchored position has a different hash — the chain was rewritten", row)

    return ChainVerificationResult(ok=True, checked=checked)


def _where(
    principal_id: Optional[str], since: Optional[float], until: Optional[float], placeholder: str
) -> tuple[str, list[Any]]:
    """The indexed part of `AuditSink.query`, as a parameterized WHERE."""
    clauses: list[str] = []
    params: list[Any] = []
    for clause, value in (("principal_id =", principal_id), ("timestamp >=", since), ("timestamp <=", until)):
        if value is not None:
            clauses.append(f"{clause} {placeholder}")
            params.append(value)
    return (f"WHERE {' AND '.join(clauses)}" if clauses else ""), params


def _decode_rows(rows: list[Any], on_behalf_of: Optional[str] = None,
                 denied_only: bool = False) -> list[AuditableEvent]:
    """`(data,)` rows back into entries, with the filters that depend on
    the decoded entry rather than on anything indexed. Takes over `rows`,
    so each row's text is freed once decoded: a long trail needs much less
    memory."""
    for i, row in enumerate(rows):
        rows[i] = decode_entry(json.loads(row[0]))
    entries = rows
    if on_behalf_of is not None:
        entries = [e for e in entries if acted_for(e, on_behalf_of)]
    if denied_only:
        entries = [e for e in entries if is_denied(e)]
    return entries


@dataclass(frozen=True)
class ArchiveResult:
    """What `SQLiteAuditSink.archive()` did. `anchor` is the checkpoint the
    live chain now starts from — keep a copy somewhere else. `path` is
    None when nothing was old enough and no file was written."""

    count: int
    path: Optional[Path]
    anchor: ChainAnchor


def _read_archive(path: str | Path) -> Iterator[tuple[int, str, str, str]]:
    """`(position, data, prev_hash, hash)` per archived record."""
    with gzip.open(path, "rt", encoding="utf-8") as f:
        for line in f:
            record = json.loads(line)
            yield record["n"], record["data"], record["prev_hash"], record["hash"]


def _write_archive(to: Path, records: list[tuple[int, str, str, str]]) -> None:
    """Publish `records` at `to`, or raise having published nothing: written
    to a temporary file (mode 0600 — it holds what the trail holds),
    fsynced, read back and compared, then hard-linked into place, which —
    unlike a rename — refuses to replace an existing file."""
    handle, tmp = tempfile.mkstemp(dir=to.parent, prefix=f"{to.name}.", suffix=".tmp")
    try:
        with os.fdopen(handle, "wb") as raw:
            with gzip.GzipFile(filename="", mode="wb", fileobj=raw) as compressed:
                for n, data, prev_hash, record_hash in records:
                    line = {"n": n, "data": data, "prev_hash": prev_hash, "hash": record_hash}
                    compressed.write((json.dumps(line) + "\n").encode("utf-8"))
            raw.flush()
            os.fsync(raw.fileno())
        if list(_read_archive(tmp)) != records:
            raise OSError(f"archive {to} did not read back as written; nothing was removed from the database")
        os.link(tmp, to)
    finally:
        os.unlink(tmp)
    if os.name == "posix":  # make the new name durable too; Windows has no directory handle to sync
        directory = os.open(to.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)


@dataclass(eq=False)  # compared by identity: two records may read the same
class _Pending:
    """A record waiting to be committed."""

    kind: str
    timestamp: float
    principal_id: str
    data: str
    committed: bool = False


class SQLiteAuditSink(AuditSink):
    """Persists every audit entry to a local SQLite database file —
    stdlib `sqlite3`, no new dependency. Survives process restart: a new
    `SQLiteAuditSink` opened over the same path picks up exactly where
    the last one left off, hash chain included.

    Mixed entry types (retrieval + tool-call + model-call + ...,
    written by different guards sharing this sink) round-trip correctly,
    the same way `JSONLAuditSink` handles them: each row stores its
    entry's `kind` discriminator alongside the canonical JSON body, and
    reads reconstruct the right dataclass via `register_entry_type`.

    Indexed on `principal_id` and `timestamp` — the two axes
    `AuditSink.query()` filters on — so `query()` pushes those filters
    down into SQL instead of loading and reconstructing the entire table
    for every call the way `JSONLAuditSink.query()` (inherited from the
    `AuditSink` base) necessarily does.

    Thread-safe via an internal lock, and safe for several processes on
    one host writing the same file: each write reads the chain head and
    appends inside one `BEGIN IMMEDIATE` transaction, so the chain can't
    fork. SQLite file locking is not dependable on network filesystems —
    for writers on several hosts use `PostgresAuditSink`.

    `wal=True` is for a busy server with several processes writing one
    trail: writes are several times faster there, and readers don't hold
    writers up. Each commit is still synced (synchronous=FULL). The price is
    that **the database file alone is then not the whole record**: the
    newest entries can be in `<name>-wal`. To copy it as evidence, copy both
    while nothing is writing, or stop the writers, or first run
    `PRAGMA wal_checkpoint(TRUNCATE)` and check it wasn't busy; `sqlite3
    <name> ".backup copy.db"` is always complete. A copy that lacks the
    -wal file still verifies, as a shorter chain: only an `anchor()` shows
    it. The mode is stored in the file and stays for later openers.
    """

    def __init__(self, path: str | Path, wal: bool = False) -> None:
        self._path = Path(path)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._queue: "deque[_Pending]" = deque()
        # check_same_thread=False: safe because every access (read or
        # write) below is serialized through self._lock — the same
        # single-connection-plus-lock shape sqlite3's own docs recommend
        # for sharing one connection across threads.
        self._conn = sqlite3.connect(str(self._path), check_same_thread=False, isolation_level=None, timeout=30)
        # Zero freed space, including the copies b-tree rebalancing leaves
        # behind, so that records moved out by archive() are really gone.
        self._conn.execute("PRAGMA secure_delete = ON")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_entries (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                kind TEXT NOT NULL,
                timestamp REAL NOT NULL,
                principal_id TEXT NOT NULL,
                data TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                hash TEXT NOT NULL
            )
            """
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_audit_entries_principal_id "
            "ON audit_entries(principal_id)"
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_audit_entries_timestamp "
            "ON audit_entries(timestamp)"
        )
        # Empty the rollback journal after each write instead of deleting and
        # recreating it, which costs a directory sync per record. SQLite syncs
        # the emptied journal (synchronous=FULL), so a committed record is as
        # durable as before, the database is still the only file that holds
        # records, and processes using either mode can share it. A trail put
        # into WAL mode stays there.
        if wal:
            enable_wal(self._conn)
        mode = self._conn.execute("PRAGMA journal_mode").fetchone()[0]
        if mode == "delete":
            self._conn.execute("PRAGMA journal_mode=TRUNCATE")
        elif mode == "wal":
            # Some SQLite builds default to NORMAL here, which can lose the last records on power loss.
            self._conn.execute("PRAGMA synchronous=FULL")

    @contextmanager
    def _transaction(self, mode: str = "") -> Iterator[None]:
        """One snapshot for reads that must agree with each other; with
        `mode="IMMEDIATE"`, also the database's write lock."""
        with self._lock:
            self._conn.execute(f"BEGIN {mode}")
            try:
                yield
                self._conn.execute("COMMIT")
            finally:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")

    def _checkpoints(self) -> list[ChainAnchor]:
        """Genesis, then one per `archive()`. The table only exists once
        something has been archived, so opening an older database — even a
        read-only copy — changes nothing."""
        if not self._conn.execute("SELECT 1 FROM sqlite_master WHERE name = 'audit_checkpoints'").fetchone():
            return [_GENESIS]
        rows = self._conn.execute("SELECT archived, head_hash FROM audit_checkpoints ORDER BY archived")
        return [_GENESIS, *(ChainAnchor(*row) for row in rows)]

    def _head(self) -> str:
        row = self._conn.execute("SELECT hash FROM audit_entries ORDER BY seq DESC LIMIT 1").fetchone()
        return row[0] if row is not None else self._checkpoints()[-1].head_hash

    def write(self, entry: AuditableEvent) -> None:
        """Returns once the record is committed. Records that other threads
        queued while the last commit ran share the next one, so threads don't
        each wait for their own disk sync."""
        data = entry.to_dict()
        mine = _Pending(data["kind"], entry.timestamp, entry.principal_id, _canonical_json(data))
        self._queue.append(mine)
        with self._lock:
            if mine.committed:  # by the thread that held the lock before this one
                return
            # Only the lock holder takes from the queue. `mine` is missing from
            # it if a batch it was in failed.
            batch = [self._queue.popleft() for _ in range(len(self._queue))]
            if mine not in batch:
                batch.append(mine)
            try:
                self._commit(batch)
            except Exception:
                if len(batch) == 1:
                    raise
                # One bad record or a passing error must not fail the others:
                # write only our own now; each other thread still finds its
                # record uncommitted, writes it itself and sees its own error.
                self._commit([mine])

    def _commit(self, batch: "list[_Pending]") -> None:
        """Append `batch` to the chain in one transaction. The caller holds
        the lock."""
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            prev_hash = self._head()
            for record in batch:
                record_hash = _hash_link(prev_hash, record.data)
                self._conn.execute(
                    "INSERT INTO audit_entries "
                    "(kind, timestamp, principal_id, data, prev_hash, hash) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (record.kind, record.timestamp, record.principal_id, record.data, prev_hash, record_hash),
                )
                prev_hash = record_hash
            self._conn.execute("COMMIT")
        finally:
            if self._conn.in_transaction:
                self._conn.execute("ROLLBACK")
        for record in batch:
            record.committed = True

    def all_entries(self) -> list[AuditableEvent]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT data FROM audit_entries ORDER BY seq ASC"
            ).fetchall()
        return [decode_entry(json.loads(row[0])) for row in rows]

    def _entries_for_assess(self, since: float) -> list[AuditableEvent]:
        """What `health.assess` needs for a window starting at `since`,
        without decoding the whole history: every entry of its kinds from
        the window, and from before it only what can still change a report
        — the run markers and evaluations, and the newest entry per
        (kind, agent, tool or model, heartbeat result), which is enough to
        know a subject exists, when it was last seen, whether it ever
        reported outcomes and how its last heartbeat went."""
        try:
            with self._lock:
                # SQLite fills the bare columns of a max() group from the row holding the maximum.
                rows = self._conn.execute(
                    """
                    SELECT seq, data FROM audit_entries WHERE timestamp >= :since AND kind IN
                        ('agent_run', 'evaluation', 'heartbeat', 'tool_call', 'tool_outcome', 'model_call', 'model_outcome')
                    UNION ALL
                    SELECT seq, data FROM audit_entries WHERE timestamp < :since AND kind IN ('agent_run', 'evaluation')
                    UNION ALL
                    SELECT seq, data FROM (
                        SELECT seq, data, MAX(timestamp) FROM audit_entries WHERE timestamp < :since AND kind IN
                            ('heartbeat', 'tool_call', 'tool_outcome', 'model_call', 'model_outcome')
                        GROUP BY kind, principal_id,  -- one call with several paths parses each record once
                            json_extract(data, '$.tool_name', '$.logical_name', '$.model', '$.ok')
                    )
                    ORDER BY seq
                    """,
                    {"since": since},
                ).fetchall()
        except sqlite3.OperationalError:  # an SQLite that can't parse a stored NaN: read everything instead
            return self.all_entries()
        return _decode_rows([(data,) for _, data in rows])

    def query(
        self,
        *,
        principal_id: Optional[str] = None,
        since: Optional[float] = None,
        until: Optional[float] = None,
        denied_only: bool = False,
        on_behalf_of: Optional[str] = None,
    ) -> list[AuditableEvent]:
        """Same filter semantics as `AuditSink.query` (inclusive
        `since`/`until`), overridden here to push `principal_id`/
        `since`/`until` down into indexed SQL predicates instead of
        reconstructing every row in the table and filtering in Python —
        the payoff of having durable, indexed storage in the first
        place. `denied_only` stays a Python-side pass using the shared
        `is_denied()` from `marshal_ai.audit`, the same duck-typed check
        every other sink uses, since "was this a denial" depends on
        which entry type a row decodes to, not on anything indexed.
        """
        where, params = _where(principal_id, since, until, "?")
        with self._lock:
            rows = self._conn.execute(
                f"SELECT data FROM audit_entries {where} ORDER BY seq ASC",
                params,
            ).fetchall()
        return _decode_rows(rows, on_behalf_of, denied_only)

    def anchor(self) -> ChainAnchor:
        """The current `ChainAnchor` — publish it externally on a schedule."""
        with self._transaction():
            count = self._conn.execute("SELECT COUNT(*) FROM audit_entries").fetchone()[0]
            return ChainAnchor(count=self._checkpoints()[-1].count + count, head_hash=self._head())

    def _rows(self, where: str = "", params: Sequence[Any] = ()) -> list[tuple[Any, ...]]:
        return self._conn.execute(
            f"SELECT seq, kind, principal_id, data, prev_hash, hash FROM audit_entries {where} ORDER BY seq ASC",
            params,
        ).fetchall()

    def _pages(self, last: Optional[int], size: int = 5000) -> Iterator[tuple[Any, ...]]:
        """The rows up to `seq` `last`, oldest first, a page at a time: memory
        stays flat, and writers aren't blocked for the whole of a long read."""
        after: Optional[int] = None
        while last is not None:
            lower, params = ("", [last]) if after is None else ("AND seq > ?", [last, after])
            with self._lock:
                page = self._conn.execute(
                    "SELECT seq, kind, principal_id, data, prev_hash, hash FROM audit_entries "
                    f"WHERE seq <= ? {lower} ORDER BY seq ASC LIMIT {size}",
                    params,
                ).fetchall()
            if not page:
                return
            yield from page
            after = page[-1][0]

    def verify(self, anchor: Optional[ChainAnchor] = None) -> ChainVerificationResult:
        """Walk the stored chain in insertion order and identify the
        first record where the recorded chain and a freshly recomputed
        chain diverge. It covers the records present when it starts.

        For each record in turn: its stored `prev_hash` must equal the
        *previous* record's stored `hash` (catches a deleted or
        reordered record — the gap or swap breaks this link even though
        neither the missing nor the moved record is itself being
        inspected), and a hash recomputed from `_hash_link(prev_hash,
        data)` must equal the record's own stored `hash` (catches that
        record's `data` or `hash` having been edited directly). The walk
        starts from `GENESIS_HASH` — or, once `archive()` has run, from the
        last archived record's hash held in the newest checkpoint — so the
        first record is checked against a known value too.

        Deterministic: same stored rows always produce the same result,
        no wall-clock or environment dependence. Returns a structured
        result rather than raising, so a caller (e.g. a report generator
        that wants to state chain integrity as a fact in a compliance
        document) can inspect `ok` without wrapping every call in
        `try/except`.

        With `anchor` (from an earlier `anchor()` call, kept outside this
        database), also checks that the chain still reaches
        `anchor.count` records and that record number `anchor.count`
        still has `anchor.head_hash` — catching deletion of the newest
        records and rollback to an older copy, which the chain alone
        cannot. An anchor older than the last checkpoint points at a record
        that is no longer here and fails as uncheckable (unless it is
        exactly a checkpoint); `verify_archive()` checks it against the
        archive holding that record.

        A checkpoint is not a secret or a signature. Someone who can write
        the database can delete the oldest records and record a checkpoint
        for them, and that looks like an `archive()` from here: what they
        cannot do is alter anything that remains, or satisfy an anchor
        taken at or after the deleted range with different history. To
        tell a real archive from a forged one, keep each
        `ArchiveResult.anchor` (and the archive files) elsewhere.
        """
        while True:
            with self._transaction():
                checkpoints = self._checkpoints()
                last = self._conn.execute("SELECT MAX(seq) FROM audit_entries").fetchone()[0]
            result = _verify_chain(self._pages(last), anchor, checkpoints)
            with self._transaction():
                if self._checkpoints() == checkpoints:
                    return result
            # archive() removed records while they were being read: start over.

    def archive(self, before: float, to: str | Path) -> ArchiveResult:
        """Move the oldest records to a new gzip JSONL file at `to` and out
        of the database: the longest *prefix of the chain* whose timestamps
        are all `< before` (a later record with an old timestamp stays, so
        the chain is only ever cut at one point).

        The file is written, fsynced and read back before anything is
        deleted; the checkpoint and the delete are one transaction. A crash
        or error at any step leaves every record in the database, in the
        file, or both — a file published by a run that did not commit is a
        harmless copy (delete it and run again). Never overwrites a file,
        and refuses to archive a chain that does not verify. Writers may
        keep appending while it runs; it briefly blocks them to delete.
        Deleted rows are zeroed in the database (`secure_delete`), so that
        deleting the archive file later really does delete the data. A
        database first written by an earlier version may hold stale copies
        in free space, and the file does not shrink by itself: run `VACUUM`
        for either. Upgrade every writer before archiving — an older one
        that finds the table emptied would restart the chain at genesis.
        """
        to = Path(to)
        if to.exists():
            raise FileExistsError(f"{to} already exists; archives are never overwritten")
        with self._transaction():
            checkpoints = self._checkpoints()
            base = checkpoints[-1]
            keep = self._conn.execute("SELECT MIN(seq) FROM audit_entries WHERE timestamp >= ?", (before,)).fetchone()[0]
            rows = self._rows("WHERE seq <= ?", (keep,)) if keep is not None else self._rows()
        checked = _verify_chain(rows, checkpoints=checkpoints)  # includes the link to the first record kept
        if not checked.ok:
            raise ValueError(f"refusing to archive a broken chain (record {checked.broken_at_seq}): {checked.reason}")
        if keep is not None:
            rows = rows[:-1]
        if not rows:
            return ArchiveResult(0, None, base)

        to.parent.mkdir(parents=True, exist_ok=True)
        _write_archive(to, [(base.count + i, row[3], row[4], row[5]) for i, row in enumerate(rows, start=1)])

        done = ChainAnchor(base.count + len(rows), rows[-1][5])
        with self._transaction("IMMEDIATE"):
            if self._checkpoints()[-1] != base or self._rows("WHERE seq <= ?", (rows[-1][0],)) != rows:
                raise RuntimeError(f"the database changed while {to} was being written; nothing was removed")
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS audit_checkpoints "
                "(archived INTEGER PRIMARY KEY, head_hash TEXT NOT NULL, created_at REAL NOT NULL)"
            )
            self._conn.execute("INSERT INTO audit_checkpoints VALUES (?, ?, ?)", (done.count, done.head_hash, time.time()))
            self._conn.execute("DELETE FROM audit_entries WHERE seq <= ?", (rows[-1][0],))
        with self._lock:  # in WAL mode the deleted records' old pages are still in the log
            self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        return ArchiveResult(len(rows), to, done)

    def close(self) -> None:
        """Close the underlying SQLite connection. Not part of the
        `AuditSink` interface (no other sink holds a resource that needs
        releasing) — call it when you're done writing, e.g. before
        another process or another `SQLiteAuditSink` instance opens the
        same file, to make sure everything is flushed and the file isn't
        held open longer than necessary."""
        with self._lock:
            self._conn.close()

    def __len__(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) FROM audit_entries").fetchone()
        return row[0]


def verify_archive(
    path: str | Path,
    *later: str | Path,
    sink: Optional[SQLiteAuditSink] = None,
    anchor: Optional[ChainAnchor] = None,
) -> ChainVerificationResult:
    """Check archive files written by `SQLiteAuditSink.archive()`.

    One path checks that file's own chain. Several, oldest first, must also
    continue one another; with `sink`, the live database must continue from
    the last one and verify itself. `anchor` is checked wherever its record
    falls — in a file or in the database.

    Older archives may be missing (that is retention), so the first file is
    only tied to genesis if it starts there. A file that lost records from
    its end still verifies alone; joining it to what follows, or an anchor,
    catches that.
    """
    end: Optional[ChainAnchor] = None  # how far the chain has been verified
    start = 0
    checked = 0
    anchored: Optional[str] = None
    for name in (path, *later):
        records = 0
        try:
            for n, data, prev_hash, record_hash in _read_archive(name):
                if end is None:
                    start = n - 1
                    end = ChainAnchor(start, prev_hash if start else GENESIS_HASH)
                    if anchor is not None and anchor.count == start:
                        anchored = end.head_hash
                reason = None
                if n != end.count + 1 or prev_hash != end.head_hash:
                    reason = f"{name}: does not continue the chain — records or a whole archive are missing or reordered"
                elif _hash_link(prev_hash, data) != record_hash:
                    reason = f"{name}: hash does not match the record's content — the record was edited"
                if reason:
                    entry = json.loads(data)
                    return ChainVerificationResult(
                        False, checked + 1, n, entry.get("kind"), entry.get("principal_id"), reason
                    )
                end = ChainAnchor(n, record_hash)
                records += 1
                checked += 1
                if anchor is not None and anchor.count == n:
                    anchored = record_hash
        except (OSError, EOFError, zlib.error, ValueError, KeyError, TypeError, AttributeError) as exc:
            return ChainVerificationResult(
                False, checked, reason=f"{name}: unreadable archive ({type(exc).__name__}: {exc})"
            )
        if not records:
            return ChainVerificationResult(False, checked, reason=f"{name}: archive holds no records")
    assert end is not None

    if sink is not None:
        with sink._transaction():
            checkpoints = sink._checkpoints()
            rows = sink._rows()
        base = checkpoints[-1]
        if base != end:
            return ChainVerificationResult(
                False, checked, reason=(
                    f"the database starts after record {base.count} but the archives end at record {end.count} "
                    "(or a different hash) — an archive is missing, or was never committed"
                )
            )
        in_database = anchor is not None and anchor.count > base.count
        live = _verify_chain(rows, anchor if in_database else None, checkpoints)
        checked += live.checked
        if not live.ok or in_database:
            return replace(live, checked=checked)

    if anchor is not None:
        if anchored is None:
            return ChainVerificationResult(
                False, checked, reason=f"the anchored record ({anchor.count}) is not in what was given to check"
            )
        if anchored != anchor.head_hash:
            return ChainVerificationResult(
                False, checked, reason="record at the anchored position has a different hash — the chain was rewritten"
            )
    return ChainVerificationResult(ok=True, checked=checked)
