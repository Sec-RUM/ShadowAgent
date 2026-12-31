"""Alembic upgrade/downgrade roundtrip on a disposable SQLite database.

Pins the rollback path: every revision must be reversible from head back to
base and re-applicable with no autogenerate drift afterwards. The PostgreSQL CI
job runs the same ``upgrade head -> check -> downgrade base -> upgrade head ->
check`` sequence against a real server.
"""

from __future__ import annotations

import os
import sqlite3
import subprocess
import sys
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1]


def _run(env: dict[str, str], *args: str) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        [sys.executable, *args],
        cwd=BACKEND,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    return result


def _tables(database: Path) -> set[str]:
    with sqlite3.connect(database) as connection:
        return {
            row[0]
            for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }


def test_alembic_downgrade_base_and_upgrade_head_roundtrip(tmp_path: Path) -> None:
    database = tmp_path / "roundtrip.db"
    env = {key: value for key, value in os.environ.items() if not key.startswith("SHADOW_AGENT_")}
    env.update(
        {
            "PYTHONUTF8": "1",
            "SHADOW_AGENT_LOAD_LOCAL_ENV": "false",
            "SHADOW_AGENT_DATABASE_URL": "",
            "SHADOW_AGENT_DATABASE_PATH": str(database),
        }
    )

    _run(env, "-m", "alembic", "upgrade", "head")
    _run(env, "-m", "alembic", "check")
    upgraded_tables = _tables(database)
    assert {
        "alert_events",
        "approval_requests",
        "audit_logs",
        "budget_policies",
        "console_users",
        "custom_rules",
        "greyband_labels",
        "intercept_logs",
        "managed_api_keys",
        "organization_memberships",
        "organizations",
        "replay_runs",
        "security_policies",
        "sso_connections",
        "tool_policies",
        "usage_records",
    } <= upgraded_tables

    _run(env, "-m", "alembic", "downgrade", "base")
    downgraded_tables = _tables(database)
    assert downgraded_tables <= {"alembic_version"}, downgraded_tables

    _run(env, "-m", "alembic", "upgrade", "head")
    _run(env, "-m", "alembic", "check")
    assert _tables(database) == upgraded_tables
