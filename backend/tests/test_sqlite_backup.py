"""Restore a SQLite backup taken while a writer has pending WAL pages."""

from contextlib import closing
import sqlite3

import pytest

from tools.sqlite_backup import snapshot


def test_restore_includes_committed_wal_and_preserves_existing_targets(tmp_path):
    source = tmp_path / "source.db"
    backup = tmp_path / "backup.db"
    restored = tmp_path / "restored.db"
    with closing(sqlite3.connect(source)) as writer:
        writer.execute("PRAGMA journal_mode=WAL")
        writer.execute("PRAGMA wal_autocheckpoint=0")
        writer.execute("CREATE TABLE audit_logs (message TEXT)")
        writer.execute("INSERT INTO audit_logs VALUES ('committed')")
        writer.commit()
        writer.execute("INSERT INTO audit_logs VALUES ('pending')")
        snapshot(source, backup)
        writer.rollback()

    snapshot(backup, restored)
    with closing(sqlite3.connect(restored)) as reader:
        assert reader.execute("SELECT message FROM audit_logs").fetchall() == [("committed",)]
    with pytest.raises(FileExistsError):
        snapshot(source, restored)
