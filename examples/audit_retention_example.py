"""Audit retention: move old records out of the live trail without breaking
its hash chain, then delete them by deleting a file.

    python examples/audit_retention_example.py
"""

import tempfile
import time
from pathlib import Path

from marshal_ai.audit import AuditEntry
from marshal_ai.sinks import SQLiteAuditSink, verify_archive

with tempfile.TemporaryDirectory() as directory:
    sink = SQLiteAuditSink(Path(directory) / "audit.db")
    for age_days in (400, 300, 200, 10, 1):
        sink.write(AuditEntry(time.time() - age_days * 86400, "alice", "salary bands", 1, ["hr-1"], [], {}))

    # Keep 180 days live; everything older goes to a compressed file.
    result = sink.archive(time.time() - 180 * 86400, Path(directory) / "audit-old.jsonl.gz")
    print(f"archived {result.count}, {len(sink)} still live")
    print("keep this anchor somewhere the database's writer can't reach:", result.anchor)

    print("live chain:", sink.verify().ok)
    print("archive + live chain:", verify_archive(result.path, sink=sink, anchor=result.anchor).ok)

    result.path.unlink()  # the retention deletion
    print("after deleting the archive:", sink.verify(anchor=result.anchor).ok)
    sink.close()
