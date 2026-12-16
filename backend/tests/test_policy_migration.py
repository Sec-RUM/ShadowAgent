"""Verify a populated database upgrades and rolls back without losing policies."""

import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

BACKEND = Path(__file__).resolve().parents[1]
PREVIOUS = "c5e1389ba741"
INSERT = (
    "INSERT INTO security_policies "
    "(name, org_id, blacklist_keyword, description, severity, scope, enabled, system_managed, created_at) "
    "VALUES (?, ?, 'draft', 'migration fixture', 'low', 'Prompt', 0, 0, CURRENT_TIMESTAMP)"
)


def run(database, *args, expect_error=False):
    result = subprocess.run(
        [sys.executable, *args], cwd=BACKEND, text=True, encoding="utf-8",
        env={**os.environ, "PYTHONUTF8": "1", "SHADOW_AGENT_DATABASE_URL": "",
             "SHADOW_AGENT_DATABASE_PATH": str(database)},
        capture_output=True, timeout=45,
    )
    assert (result.returncode != 0) == expect_error, result.stdout + result.stderr
    return result


def test_scoped_name_upgrade_and_downgrade(tmp_path):
    database = tmp_path / "policies.db"
    run(database, "-m", "alembic", "upgrade", PREVIOUS)
    with sqlite3.connect(database) as db:
        db.execute(INSERT, ("draft", 1))
        db.execute(INSERT, ("shared", None))
    run(database, "-m", "alembic", "upgrade", "head")
    run(database, "-m", "alembic", "check")
    with sqlite3.connect(database) as db:
        assert db.execute("SELECT name FROM security_policies ORDER BY id").fetchall() == [("draft",), ("shared",)]
        db.execute(INSERT, ("draft", 2))
        for values in (("draft", 2), ("shared", None)):
            with pytest.raises(sqlite3.IntegrityError):
                db.execute(INSERT, values)
    error = run(database, "-m", "alembic", "downgrade", PREVIOUS, expect_error=True)
    assert "Resolve duplicate security policy names" in error.stderr
    with sqlite3.connect(database) as db:
        assert db.execute("SELECT COUNT(*) FROM security_policies").fetchone() == (3,)
        db.execute("UPDATE security_policies SET name='draft-2' WHERE org_id=2")
    run(database, "-m", "alembic", "downgrade", PREVIOUS)
    with sqlite3.connect(database) as db:
        assert db.execute("SELECT COUNT(*) FROM security_policies").fetchone() == (3,)
        with pytest.raises(sqlite3.IntegrityError):
            db.execute(INSERT, ("draft", 3))
    # Direct startup may also perform the transition before the next Compose upgrade.
    run(database, "-c", "from database import init_database; init_database(); init_database()")
    run(database, "-m", "alembic", "upgrade", "head")
    run(database, "-m", "alembic", "check")
    with sqlite3.connect(database) as db:
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        assert db.execute("SELECT name FROM security_policies ORDER BY id").fetchall() == [
            ("draft",), ("shared",), ("draft-2",),
        ]
