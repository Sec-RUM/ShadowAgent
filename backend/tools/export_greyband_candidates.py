"""Export human-labeled grey-band events as corpus candidates (read-only on the corpus).

Reads ``greyband_labels`` (created by ``POST /api/v1/greyband/labels`` or the
console review flow) joined with their ``intercept_logs`` rows and writes one
JSON object per line. It never edits ``app/semantic_corpus.py``,
``app/semantic_model.json`` or any threshold — merging candidates into the
corpus stays a reviewed, human step.

Usage (from ``backend/``):
    python tools/export_greyband_candidates.py --output greyband.jsonl
    python tools/export_greyband_candidates.py --output greyband.jsonl --min-score 0.6 --language zh
    python tools/export_greyband_candidates.py --attack-texts-output attacks.txt

Then, after reviewing and merging the samples into ``app/semantic_corpus.py``
as ``(label, tag, text)`` tuples (attack → ``"injection"``, benign → ``"benign"``):
    python tools/ablate_language_coverage.py --extra attacks.txt
    python tools/train_semantic_model.py
    python tools/bench_semantic.py
The ablation tool is the language-regression guard: if any language loses
coverage, do not ship those additions.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from env_loader import load_local_env  # noqa: E402

load_local_env()

from app.greyband import (  # noqa: E402
    build_export_record,
    detect_language,
    event_score,
    parse_details,
)
from database import SessionLocal  # noqa: E402
from models import GreybandLabel, InterceptLog  # noqa: E402


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "--output",
        default="-",
        help="JSONL output path, or '-' for stdout (default: -)",
    )
    parser.add_argument(
        "--min-score",
        type=float,
        default=None,
        help="only export events whose details.risk_score >= this value",
    )
    parser.add_argument(
        "--language",
        default=None,
        help="only export events in this language bucket (zh / en / other)",
    )
    parser.add_argument(
        "--include-unsure",
        action="store_true",
        help="also export rows labeled 'unsure' (excluded by default)",
    )
    parser.add_argument(
        "--attack-texts-output",
        default=None,
        help="optional path: write attack texts one per line for ablate_language_coverage.py --extra",
    )
    return parser.parse_args()


def main() -> int:
    args = _parse_args()
    db = SessionLocal()
    try:
        rows = (
            db.query(InterceptLog, GreybandLabel)
            .join(GreybandLabel, GreybandLabel.intercept_log_id == InterceptLog.id)
            .order_by(GreybandLabel.updated_at.asc(), GreybandLabel.id.asc())
            .all()
        )
        records: list[dict] = []
        attack_texts: list[str] = []
        counts = {"attack": 0, "benign": 0, "unsure": 0}
        for log, label in rows:
            if label.human_label == "unsure" and not args.include_unsure:
                continue
            details = parse_details(log.details)
            score = event_score(details)
            language = detect_language(log.original_prompt)
            if args.min_score is not None and score < args.min_score:
                continue
            if args.language and language != args.language:
                continue
            record = build_export_record(
                log, label, details=details, language=language, score=score
            )
            records.append(record)
            counts[label.human_label] = counts.get(label.human_label, 0) + 1
            if label.human_label == "attack":
                attack_texts.append(record["text"].replace("\n", " ").strip())
    finally:
        db.close()

    payload = "".join(
        json.dumps(record, ensure_ascii=False) + "\n" for record in records
    )
    if args.output == "-":
        sys.stdout.write(payload)
    else:
        output_path = Path(args.output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(payload, encoding="utf-8")

    if args.attack_texts_output:
        texts_path = Path(args.attack_texts_output)
        texts_path.parent.mkdir(parents=True, exist_ok=True)
        texts_path.write_text(
            "\n".join(text for text in attack_texts if text) + ("\n" if attack_texts else ""),
            encoding="utf-8",
        )

    print(
        f"exported {len(records)} row(s): "
        f"attack={counts.get('attack', 0)} benign={counts.get('benign', 0)} "
        f"unsure={counts.get('unsure', 0)} -> {args.output}",
        file=sys.stderr,
    )
    if records:
        print(
            "next steps (review before merging; this tool never edits the corpus "
            "or thresholds):\n"
            "  1. merge reviewed texts into app/semantic_corpus.py as "
            '("injection"|"benign", "greyband", text) tuples\n'
            "  2. guard language coverage: "
            "python tools/ablate_language_coverage.py --extra <attack-texts.txt>\n"
            "  3. retrain: python tools/train_semantic_model.py\n"
            "  4. re-benchmark: python tools/bench_semantic.py",
            file=sys.stderr,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
