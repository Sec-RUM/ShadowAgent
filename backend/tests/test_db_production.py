"""Production schema bootstrap behavior (``SHADOW_AGENT_RUNTIME_DDL``).

On PostgreSQL the default ``auto`` mode is verify-only: the schema must be
created by ``alembic upgrade head`` and runtime never runs ``create_all`` or
lightweight DDL. These tests use disposable SQLite files in subprocesses so
the fail-fast paths are exercised without touching the shared test database.
"""

from __future__ import annotations

import os
import sqlite3
import subprocess
import sys
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1]


def _env(tmp_path: Path, filename: str, *, ddl: str | None = None) -> dict[str, str]:
    env = {key: value for key, value in os.environ.items() if not key.startswith("SHADOW_AGENT_")}
    env.update(
        {
            "PYTHONUTF8": "1",
            "SHADOW_AGENT_LOAD_LOCAL_ENV": "false",
            "SHADOW_AGENT_DATABASE_URL": "",
            "SHADOW_AGENT_DATABASE_PATH": str(tmp_path / filename),
        }
    )
    if ddl is not None:
        env["SHADOW_AGENT_RUNTIME_DDL"] = ddl
    return env


def _run(env: dict[str, str], *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, *args],
        cwd=BACKEND,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
    )


def test_runtime_ddl_mode_resolution(monkeypatch) -> None:
    from database import engine, runtime_ddl_mode, should_run_runtime_ddl

    monkeypatch.delenv("SHADOW_AGENT_RUNTIME_DDL", raising=False)
    assert runtime_ddl_mode() == "auto"
    # ``auto`` allows runtime DDL for SQLite (self-initializing development)
    # and is verify-only for PostgreSQL (Alembic-managed production).
    assert should_run_runtime_ddl() is (engine.dialect.name == "sqlite")

    monkeypatch.setenv("SHADOW_AGENT_RUNTIME_DDL", "never")
    assert should_run_runtime_ddl() is False

    monkeypatch.setenv("SHADOW_AGENT_RUNTIME_DDL", "always")
    assert should_run_runtime_ddl() is True

    monkeypatch.setenv("SHADOW_AGENT_RUNTIME_DDL", "not-a-mode")
    assert runtime_ddl_mode() == "auto"


def test_verify_mode_requires_alembic_and_accepts_migrated_schema(tmp_path: Path) -> None:
    env = _env(tmp_path, "prod.db", ddl="never")

    missing_meta = _run(
        env,
        "-c",
        "from database import init_database; init_database()",
    )
    assert missing_meta.returncode != 0
    output = missing_meta.stdout + missing_meta.stderr
    assert "not managed by Alembic" in output
    assert "alembic upgrade head" in output

    migrated = _run(env, "-m", "alembic", "upgrade", "head")
    assert migrated.returncode == 0, migrated.stdout + migrated.stderr

    verified = _run(
        env,
        "-c",
        "from database import init_database; init_database(); init_database()",
    )
    assert verified.returncode == 0, verified.stdout + verified.stderr


def test_verify_mode_rejects_schema_behind_head(tmp_path: Path) -> None:
    env = _env(tmp_path, "stale.db", ddl="never")
    previous = "c5e1389ba741"
    upgraded = _run(env, "-m", "alembic", "upgrade", previous)
    assert upgraded.returncode == 0, upgraded.stdout + upgraded.stderr

    rejected = _run(
        env,
        "-c",
        "from database import init_database; init_database()",
    )
    assert rejected.returncode != 0
    output = rejected.stdout + rejected.stderr
    assert "behind the migration head" in output
    assert "alembic upgrade head" in output


def test_auto_mode_self_initializes_sqlite(tmp_path: Path) -> None:
    env = _env(tmp_path, "dev.db", ddl="auto")
    result = _run(
        env,
        "-c",
        "from database import init_database; init_database(); init_database()",
    )
    assert result.returncode == 0, result.stdout + result.stderr
    with sqlite3.connect(tmp_path / "dev.db") as connection:
        tables = {
            row[0]
            for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
    assert {"console_users", "security_policies", "usage_records", "greyband_labels", "budget_policies"} <= tables
    assert "alembic_version" not in tables
