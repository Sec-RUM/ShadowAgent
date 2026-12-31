"""PostgreSQL backup / restore drill for Shadow Agent.

Subcommands
-----------
``backup``   run ``pg_dump --format=custom`` for one database.
``restore``  restore a custom-format dump into an isolated target database.
``verify``   compare table set, Alembic revision, row counts and business keys
             between a source database and a restored target.
``drill``    backup -> ensure target database exists -> restore -> verify;
             exits non-zero on any mismatch.

pg_dump / pg_restore must be available either locally (``--pg-bin-dir`` or
PATH) or through Docker (``--docker-image postgres:16-alpine`` — recommended on
hosts without PostgreSQL client tools and in CI). In Docker mode the host's
``127.0.0.1`` / ``localhost`` is rewritten to ``host.docker.internal`` so the
container can reach mapped PostgreSQL ports on the host.

Usage (from ``backend/``)::

    python tools/pg_backup_restore.py drill \\
        --source-url postgresql+psycopg://user:pass@127.0.0.1:55432/shadowagent \\
        --target-url postgresql+psycopg://user:pass@127.0.0.1:55433/shadowagent_restore \\
        --backup-file /tmp/shadowagent.dump \\
        --docker-image postgres:16-alpine \\
        --create-target-db

The target database is destructive: it is overwritten by ``pg_restore
--clean --if-exists``. Always point ``--target-url`` at an isolated database;
the tool refuses to run when source and target resolve to the same host/port/
database. Exit codes: 0 = ok, 1 = verification/restore failure, 2 = usage or
environment error.
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import Engine, make_url

BACKEND = Path(__file__).resolve().parents[1]

_CRITICAL_BUSINESS_TABLES = (
    ("organizations", ("id", "slug", "name")),
    ("security_policies", ("id", "name", "blacklist_keyword", "enabled")),
    ("tool_policies", ("id", "tool_name", "allowed", "requires_admin_approval")),
)


def _libpq_url(url: str) -> str:
    """Return a libpq-compatible URI for pg_dump / pg_restore.

    SQLAlchemy's driver suffix (``postgresql+psycopg://``) is not understood by
    libpq, so the driver marker is stripped for external client tools.
    """
    cleaned = url.strip()
    if cleaned.startswith("postgres://"):
        cleaned = "postgresql://" + cleaned[len("postgres://") :]
    for prefix in ("postgresql+psycopg://", "postgresql+psycopg2://"):
        if cleaned.startswith(prefix):
            cleaned = "postgresql://" + cleaned[len(prefix) :]
            break
    return cleaned


def _sqlalchemy_url(url: str) -> str:
    """Normalize a PostgreSQL URL for SQLAlchemy (psycopg v3 driver)."""
    cleaned = url.strip()
    if cleaned.startswith("postgres://"):
        cleaned = "postgresql://" + cleaned[len("postgres://") :]
    if cleaned.startswith("postgresql://"):
        cleaned = "postgresql+psycopg://" + cleaned[len("postgresql://") :]
    return cleaned


def _container_url(url: str) -> str:
    """Rewrite loopback hosts so a Docker container can reach the host."""
    parsed = make_url(_libpq_url(url))
    host = parsed.host or ""
    if host in {"127.0.0.1", "localhost", "::1"}:
        parsed = parsed.set(host="host.docker.internal")
    # ``render_as_string(hide_password=False)`` keeps credentials intact.
    return parsed.render_as_string(hide_password=False)


def _resolve_tool(tool: str, pg_bin_dir: str) -> str:
    if pg_bin_dir:
        candidate = Path(pg_bin_dir) / (f"{tool}.exe" if sys.platform == "win32" else tool)
        if candidate.exists():
            return str(candidate)
        raise FileNotFoundError(f"{tool} not found in --pg-bin-dir {pg_bin_dir!r}")
    found = shutil.which(tool)
    if found:
        return found
    raise FileNotFoundError(
        f"{tool!r} is not on PATH. Install PostgreSQL client tools, pass --pg-bin-dir, "
        "or use --docker-image postgres:16-alpine."
    )


def _run_tool(
    tool: str,
    tool_args: list[str],
    *,
    pg_bin_dir: str,
    docker_image: str,
    mount_dir: Path | None,
    database_url: str,
) -> None:
    if docker_image:
        # File arguments are already expressed as /work/<name>; only the
        # database URL needs its loopback host rewritten for the container.
        prepared_args = [
            arg if arg != database_url else _container_url(database_url)
            for arg in tool_args
        ]
        command = [
            "docker",
            "run",
            "--rm",
            "--add-host",
            "host.docker.internal:host-gateway",
        ]
        if mount_dir is not None:
            command += ["-v", f"{mount_dir.resolve()}:/work", "-w", "/work"]
        command += [docker_image, tool, *prepared_args]
    else:
        command = [_resolve_tool(tool, pg_bin_dir), *tool_args]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if result.returncode != 0:
        raise RuntimeError(
            f"{tool} failed (exit {result.returncode}): {' '.join(command)}\n"
            f"{result.stdout[-2000:]}\n{result.stderr[-2000:]}"
        )


def backup_database(
    source_url: str,
    output_path: Path,
    *,
    pg_bin_dir: str = "",
    docker_image: str = "",
) -> Path:
    """Dump ``source_url`` in custom format to ``output_path``."""
    output_path = output_path.resolve()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    if docker_image:
        file_arg = f"/work/{output_path.name}"
        args = [
            "--format=custom",
            "--no-owner",
            "--no-privileges",
            "--file",
            file_arg,
            source_url,
        ]
        _run_tool(
            "pg_dump",
            args,
            pg_bin_dir=pg_bin_dir,
            docker_image=docker_image,
            mount_dir=output_path.parent,
            database_url=source_url,
        )
    else:
        args = [
            "--format=custom",
            "--no-owner",
            "--no-privileges",
            "--file",
            str(output_path),
            source_url,
        ]
        _run_tool(
            "pg_dump",
            args,
            pg_bin_dir=pg_bin_dir,
            docker_image="",
            mount_dir=None,
            database_url=source_url,
        )
    if not output_path.exists() or output_path.stat().st_size == 0:
        raise RuntimeError(f"pg_dump reported success but backup file is missing/empty: {output_path}")
    return output_path


def restore_database(
    target_url: str,
    input_path: Path,
    *,
    pg_bin_dir: str = "",
    docker_image: str = "",
) -> None:
    """Restore a custom-format dump into ``target_url`` (overwrites objects)."""
    input_path = input_path.resolve()
    if not input_path.exists():
        raise FileNotFoundError(f"backup file not found: {input_path}")
    common = [
        "--clean",
        "--if-exists",
        "--no-owner",
        "--no-privileges",
        "--single-transaction",
        "--exit-on-error",
    ]
    if docker_image:
        args = [*common, "--dbname", target_url, f"/work/{input_path.name}"]
        _run_tool(
            "pg_restore",
            args,
            pg_bin_dir=pg_bin_dir,
            docker_image=docker_image,
            mount_dir=input_path.parent,
            database_url=target_url,
        )
    else:
        args = [*common, "--dbname", target_url, str(input_path)]
        _run_tool(
            "pg_restore",
            args,
            pg_bin_dir=pg_bin_dir,
            docker_image="",
            mount_dir=None,
            database_url=target_url,
        )


def ensure_target_database_exists(target_url: str, *, create: bool) -> bool:
    """Ensure the database named in ``target_url`` exists (optionally create it)."""
    parsed = make_url(_sqlalchemy_url(target_url))
    database = parsed.database
    if not database or database == "postgres":
        return False
    if not parsed.drivername.startswith("postgresql"):
        raise RuntimeError("pg_backup_restore only supports PostgreSQL URLs")
    maintenance_url = parsed.set(database="postgres")
    engine = create_engine(maintenance_url, isolation_level="AUTOCOMMIT")
    try:
        with engine.connect() as connection:
            exists = connection.execute(
                text("SELECT 1 FROM pg_database WHERE datname = :name"),
                {"name": database},
            ).first()
            if exists:
                return False
            if not create:
                raise RuntimeError(
                    f"Target database {database!r} does not exist. Create it first or "
                    "pass --create-target-db."
                )
            quoted = '"' + database.replace('"', '""') + '"'
            connection.execute(text(f"CREATE DATABASE {quoted}"))
            return True
    finally:
        engine.dispose()


def _same_database(source_url: str, target_url: str) -> bool:
    source = make_url(_sqlalchemy_url(source_url))
    target = make_url(_sqlalchemy_url(target_url))
    return (
        (source.host, source.port, source.database)
        == (target.host, target.port, target.database)
    )


def _table_counts(engine: Engine) -> dict[str, dict[str, Any]]:
    tables = sorted(inspect(engine).get_table_names())
    report: dict[str, dict[str, Any]] = {}
    with engine.connect() as connection:
        for table in tables:
            quoted = engine.dialect.identifier_preparer.quote(table)
            row = connection.execute(
                text(f"SELECT COUNT(*) FROM {quoted}")
            ).scalar_one()
            info: dict[str, Any] = {"rows": int(row)}
            columns = {column["name"] for column in inspect(connection).get_columns(table)}
            if "id" in columns:
                info["max_id"] = connection.execute(
                    text(f"SELECT MAX(id) FROM {quoted}")
                ).scalar_one()
            report[table] = info
    return report


def _alembic_revision(engine: Engine, tables: set[str]) -> str | None:
    if "alembic_version" not in tables:
        return None
    with engine.connect() as connection:
        row = connection.execute(text("SELECT version_num FROM alembic_version LIMIT 1")).first()
    return str(row[0]) if row and row[0] else ""


def _business_signature(engine: Engine, table: str, columns: tuple[str, ...]) -> list[tuple[Any, ...]]:
    tables = set(inspect(engine).get_table_names())
    if table not in tables:
        return []
    preparer = engine.dialect.identifier_preparer
    cols = ", ".join(preparer.quote(column) for column in columns)
    quoted = preparer.quote(table)
    with engine.connect() as connection:
        rows = connection.execute(text(f"SELECT {cols} FROM {quoted} ORDER BY 1, 2")).all()
    return [tuple(row) for row in rows]


def verify_restore(source_url: str, target_url: str) -> dict[str, Any]:
    """Compare source and restored target; returns a report dict with ``ok``."""
    source_engine = create_engine(_sqlalchemy_url(source_url), pool_pre_ping=True)
    target_engine = create_engine(_sqlalchemy_url(target_url), pool_pre_ping=True)
    try:
        source_tables = set(inspect(source_engine).get_table_names())
        target_tables = set(inspect(target_engine).get_table_names())
        missing = sorted(source_tables - target_tables)
        unexpected = sorted(target_tables - source_tables)
        source_revision = _alembic_revision(source_engine, source_tables)
        target_revision = _alembic_revision(target_engine, target_tables)
        source_counts = _table_counts(source_engine) if not missing else {}
        target_counts = _table_counts(target_engine) if not missing else {}

        count_mismatches: dict[str, dict[str, Any]] = {}
        for table, info in source_counts.items():
            other = target_counts.get(table, {})
            if {k: other.get(k) for k in info} != info:
                count_mismatches[table] = {"source": info, "target": other}

        business_mismatches: list[str] = []
        for table, columns in _CRITICAL_BUSINESS_TABLES:
            if table not in source_tables or table not in target_tables:
                continue
            if _business_signature(source_engine, table, columns) != _business_signature(
                target_engine, table, columns
            ):
                business_mismatches.append(table)

        return {
            "ok": (
                not missing
                and not unexpected
                and source_revision == target_revision
                and not count_mismatches
                and not business_mismatches
            ),
            "source_tables": sorted(source_tables),
            "target_tables": sorted(target_tables),
            "missing_tables": missing,
            "unexpected_tables": unexpected,
            "source_revision": source_revision,
            "target_revision": target_revision,
            "source_rows": {table: info["rows"] for table, info in source_counts.items()},
            "row_mismatches": count_mismatches,
            "business_key_mismatches": business_mismatches,
        }
    finally:
        source_engine.dispose()
        target_engine.dispose()


def run_drill(
    source_url: str,
    target_url: str,
    backup_file: Path,
    *,
    pg_bin_dir: str = "",
    docker_image: str = "",
    create_target_db: bool = False,
) -> dict[str, Any]:
    if _same_database(source_url, target_url):
        raise RuntimeError("source and target database URLs resolve to the same database")
    created = ensure_target_database_exists(target_url, create=create_target_db)
    backup_database(
        source_url,
        backup_file,
        pg_bin_dir=pg_bin_dir,
        docker_image=docker_image,
    )
    restore_database(
        target_url,
        backup_file,
        pg_bin_dir=pg_bin_dir,
        docker_image=docker_image,
    )
    report = verify_restore(source_url, target_url)
    report["backup_file"] = str(backup_file)
    report["backup_bytes"] = backup_file.stat().st_size
    report["target_database_created"] = created
    return report


def _print_report(report: dict[str, Any]) -> None:
    print(f"backup file: {report.get('backup_file')} ({report.get('backup_bytes')} bytes)")
    print(f"source revision: {report.get('source_revision')} | target: {report.get('target_revision')}")
    rows = report.get("source_rows", {})
    if rows:
        print("row counts (source): " + ", ".join(f"{k}={v}" for k, v in rows.items()))
    for key in ("missing_tables", "unexpected_tables", "business_key_mismatches"):
        if report.get(key):
            print(f"{key}: {report[key]}")
    if report.get("row_mismatches"):
        print(f"row_mismatches: {report['row_mismatches']}")
    print("PG RESTORE DRILL OK" if report.get("ok") else "PG RESTORE DRILL FAILED")


def main() -> int:
    parser = argparse.ArgumentParser(description="Shadow Agent PostgreSQL backup/restore drill")
    sub = parser.add_subparsers(dest="command", required=True)

    def add_tool_options(target: argparse.ArgumentParser) -> None:
        target.add_argument("--pg-bin-dir", default="", help="Directory holding pg_dump/pg_restore")
        target.add_argument("--docker-image", default="", help="Run client tools via this image (e.g. postgres:16-alpine)")

    backup_parser = sub.add_parser("backup", help="pg_dump one database")
    backup_parser.add_argument("--database-url", required=True)
    backup_parser.add_argument("--output", required=True)
    add_tool_options(backup_parser)

    restore_parser = sub.add_parser("restore", help="pg_restore into an isolated database")
    restore_parser.add_argument("--database-url", required=True)
    restore_parser.add_argument("--input", required=True)
    add_tool_options(restore_parser)

    verify_parser = sub.add_parser("verify", help="compare source and restored database")
    verify_parser.add_argument("--source-url", required=True)
    verify_parser.add_argument("--target-url", required=True)

    drill_parser = sub.add_parser("drill", help="backup -> restore -> verify")
    drill_parser.add_argument("--source-url", required=True)
    drill_parser.add_argument("--target-url", required=True)
    drill_parser.add_argument("--backup-file", required=True)
    drill_parser.add_argument(
        "--create-target-db",
        action="store_true",
        help="Create the target database if it does not exist",
    )
    add_tool_options(drill_parser)

    args = parser.parse_args()
    try:
        if args.command == "backup":
            path = backup_database(
                args.database_url,
                Path(args.output),
                pg_bin_dir=args.pg_bin_dir,
                docker_image=args.docker_image,
            )
            print(f"backup written: {path} ({path.stat().st_size} bytes)")
            return 0
        if args.command == "restore":
            restore_database(
                args.database_url,
                Path(args.input),
                pg_bin_dir=args.pg_bin_dir,
                docker_image=args.docker_image,
            )
            print("restore completed")
            return 0
        if args.command == "verify":
            report = verify_restore(args.source_url, args.target_url)
            _print_report(report)
            return 0 if report["ok"] else 1
        if args.command == "drill":
            report = run_drill(
                args.source_url,
                args.target_url,
                Path(args.backup_file),
                pg_bin_dir=args.pg_bin_dir,
                docker_image=args.docker_image,
                create_target_db=args.create_target_db,
            )
            _print_report(report)
            return 0 if report["ok"] else 1
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
