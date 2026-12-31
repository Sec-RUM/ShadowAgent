"""Unit tests for the PostgreSQL backup/restore drill helpers."""

from __future__ import annotations

from pathlib import Path

import pytest

from tools import pg_backup_restore as pbr


def test_libpq_url_strips_sqlalchemy_driver_suffix() -> None:
    assert (
        pbr._libpq_url("postgresql+psycopg://u:p@127.0.0.1:5432/db")
        == "postgresql://u:p@127.0.0.1:5432/db"
    )
    assert pbr._libpq_url("postgres://u:p@h/db") == "postgresql://u:p@h/db"
    assert pbr._libpq_url("postgresql://u:p@h/db") == "postgresql://u:p@h/db"


def test_sqlalchemy_url_normalizes_to_psycopg() -> None:
    assert (
        pbr._sqlalchemy_url("postgresql://u:p@h:5432/db")
        == "postgresql+psycopg://u:p@h:5432/db"
    )
    assert (
        pbr._sqlalchemy_url("postgres://u:p@h:5432/db")
        == "postgresql+psycopg://u:p@h:5432/db"
    )
    assert (
        pbr._sqlalchemy_url("postgresql+psycopg://u:p@h:5432/db")
        == "postgresql+psycopg://u:p@h:5432/db"
    )


def test_container_url_rewrites_loopback_host_only() -> None:
    rewritten = pbr._container_url("postgresql+psycopg://u:p@127.0.0.1:55432/db")
    assert rewritten == "postgresql://u:p@host.docker.internal:55432/db"
    assert rewritten.count("u:p") == 1
    remote = pbr._container_url("postgresql://u:p@db.internal:5432/db")
    assert remote == "postgresql://u:p@db.internal:5432/db"


def test_drill_refuses_same_source_and_target(tmp_path: Path) -> None:
    url = "postgresql+psycopg://shadowagent:shadowagent@127.0.0.1:55432/shadowagent"
    with pytest.raises(RuntimeError, match="same database"):
        pbr.run_drill(url, url, tmp_path / "unused.dump")


def test_backup_requires_a_client_tool_or_docker_image(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(pbr.shutil, "which", lambda _name: None)
    with pytest.raises(FileNotFoundError, match="pg_dump"):
        pbr.backup_database(
            "postgresql://u:p@127.0.0.1:5432/db",
            tmp_path / "out.dump",
            pg_bin_dir="",
            docker_image="",
        )
