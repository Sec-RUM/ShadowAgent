"""Copy a live SQLite database to a new, integrity-checked snapshot."""

import argparse
from contextlib import closing
import os
from pathlib import Path
import sqlite3
import tempfile


def snapshot(source: Path, target: Path) -> None:
    """Copy a consistent view, including committed writes in the WAL."""
    if target.exists():
        raise FileExistsError(target)
    fd, name = tempfile.mkstemp(prefix=".sqlite-snapshot-", dir=target.parent)
    os.close(fd)
    temporary = Path(name)
    try:
        with (
            closing(sqlite3.connect(source.resolve().as_uri() + "?mode=ro", uri=True)) as original,
            closing(sqlite3.connect(temporary)) as copy,
        ):
            original.backup(copy)
            if copy.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
                raise RuntimeError("Snapshot failed the SQLite integrity check.")
        # Publish a complete snapshot and fail if a concurrent writer claimed the destination.
        os.link(temporary, target)
    finally:
        temporary.unlink(missing_ok=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("target", type=Path)
    args = parser.parse_args()
    snapshot(args.source, args.target)
    print(f"Snapshot ready: {args.target}")
