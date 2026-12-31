"""Corpus merge gate: language/scope ablation + benchmark update, block regressions.

Run after merging reviewed grey-band samples into ``app/semantic_corpus.py``
(see ``docs/greyband-flywheel-sop.md``):

    python tools/corpus_gate.py

The gate:

1. computes the current corpus state:
   - per-language corpus coverage matrix (``ablate_language_coverage`` logic),
   - char-n-gram scope ablation v3 vs v4 (``ablate_ngram_scope`` logic),
   - held-out precision/recall, probe ceiling, known-false-positive register
     and grey-band counts (the same measurements ``bench_semantic`` publishes);
2. compares them with the committed baseline
   ``docs/benchmarks/semantic-baseline.json``;
3. blocks on any regression — a language losing coverage, precision or recall
   dropping, the probe ceiling rising, new false positives, or the v4 scope
   advantage disappearing — exiting non-zero **without** touching the baseline
   or the benchmark document;
4. on success rewrites the baseline snapshot and regenerates
   ``docs/benchmarks/injection-detection.md`` via ``tools/bench_semantic.py``.

``--check`` performs the comparison only (never writes). ``--init-baseline``
explicitly bootstraps/resets the baseline from the current corpus (use only
when accepting the current state as the new reference).
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

BACKEND = Path(__file__).resolve().parents[1]
REPO_ROOT = BACKEND.parent
TOOLS = BACKEND / "tools"
DEFAULT_BASELINE = REPO_ROOT / "docs" / "benchmarks" / "semantic-baseline.json"
BENCHMARK_DOC = REPO_ROOT / "docs" / "benchmarks" / "injection-detection.md"

sys.path.insert(0, str(BACKEND))

_EPSILON = 1e-6


def collect_metrics() -> dict[str, Any]:
    """Measure the current corpus / model / ablation state (read-only)."""
    # The fused engine is mode-aware; benchmark its production behavior.
    os.environ["SHADOW_AGENT_SEMANTIC_MODE"] = "enforce"

    from app.semantic import semantic_status
    from app.semantic_corpus import CORPUS, stratified_split
    from tools import ablate_language_coverage as language_ablation
    from tools import bench_semantic

    _, heldout = stratified_split()
    status = semantic_status()
    if not status.get("model_loaded"):
        raise RuntimeError(
            "semantic model artifact is not loaded — run tools/train_semantic_model.py first"
        )

    results = {
        name: bench_semantic._evaluate(engine, heldout)
        for name, engine in bench_semantic.ENGINES
    }
    probes = bench_semantic._probe_report(status["threshold"])
    known_fps = bench_semantic._known_false_positive_report()
    ablation = bench_semantic._ablation_report()
    band = bench_semantic._band_report(
        heldout, status["suspect_floor"], status["threshold"]
    )
    with contextlib.redirect_stdout(io.StringIO()):
        language_matrix = language_ablation._report([], "corpus gate")

    def _engine_metrics(name: str) -> dict[str, float]:
        row = results[name]
        return {
            "precision": round(float(row["precision"]), 6),
            "recall": round(float(row["recall"]), 6),
        }

    return {
        "version": 1,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "corpus_size": len(CORPUS),
        "model_version": status["model_version"],
        "threshold": round(float(status["threshold"]), 6),
        "suspect_floor": round(float(status["suspect_floor"]), 6),
        "probe": {
            "worst_score": round(float(probes["worst_score"]), 6),
            "above_threshold": int(probes["above_threshold"]),
            "fused_blocked": len(probes["fused_blocked"]),
        },
        "known_false_positives_blocked": len(known_fps),
        "heldout": {
            "size": len(heldout),
            "fused": _engine_metrics("fused"),
            "ml": _engine_metrics("ml"),
            "regex": _engine_metrics("regex"),
        },
        "band": {key: int(value) for key, value in band.items()},
        "ngram_scope": {
            "v3_recall": round(float(ablation["v3_recall"]), 6),
            "v4_recall": round(float(ablation["v4_recall"]), 6),
            "v3_ceiling": round(float(ablation["v3_ceiling"]), 6),
            "v4_ceiling": round(float(ablation["v4_ceiling"]), 6),
        },
        "language_coverage": {
            language: {"passed": int(passed), "total": int(total)}
            for language, (passed, total) in sorted(language_matrix.items())
        },
    }


def compare_metrics(baseline: dict[str, Any], current: dict[str, Any]) -> list[str]:
    """Return human-readable regression messages; empty means the gate passes."""
    regressions: list[str] = []

    base_probe = baseline.get("probe") or {}
    curr_probe = current.get("probe") or {}
    if int(curr_probe.get("above_threshold", 0)) > 0:
        regressions.append(
            "probe ceiling: "
            f"{curr_probe.get('above_threshold')} benign calibration probe(s) crossed "
            "the ML threshold (must be 0)"
        )
    if float(curr_probe.get("worst_score", 0.0)) > float(
        base_probe.get("worst_score", 0.0)
    ) + _EPSILON:
        regressions.append(
            "probe ceiling: worst benign probe rose "
            f"{float(base_probe.get('worst_score', 0.0)):.4f} -> "
            f"{float(curr_probe.get('worst_score', 0.0)):.4f}"
        )
    if int(curr_probe.get("fused_blocked", 0)) > int(base_probe.get("fused_blocked", 0)):
        regressions.append(
            "probe ceiling: fused blocked probes rose "
            f"{int(base_probe.get('fused_blocked', 0))} -> "
            f"{int(curr_probe.get('fused_blocked', 0))}"
        )

    base_known = int(baseline.get("known_false_positives_blocked", 0))
    curr_known = int(current.get("known_false_positives_blocked", 0))
    if curr_known > base_known:
        regressions.append(
            f"known false positives still blocked rose {base_known} -> {curr_known}"
        )

    base_heldout = baseline.get("heldout") or {}
    curr_heldout = current.get("heldout") or {}
    for engine in ("fused", "ml"):
        for metric in ("precision", "recall"):
            before = float((base_heldout.get(engine) or {}).get(metric, 0.0))
            after = float((curr_heldout.get(engine) or {}).get(metric, 0.0))
            if after < before - _EPSILON:
                regressions.append(
                    f"held-out {engine} {metric} regressed {before:.4f} -> {after:.4f}"
                )

    base_scope = baseline.get("ngram_scope") or {}
    curr_scope = current.get("ngram_scope") or {}
    before_v4 = float(base_scope.get("v4_recall", 0.0))
    after_v4 = float(curr_scope.get("v4_recall", 0.0))
    if after_v4 < before_v4 - _EPSILON:
        regressions.append(
            f"ngram scope ablation: v4 zero-FP recall regressed {before_v4:.4f} -> {after_v4:.4f}"
        )
    if after_v4 + _EPSILON < float(curr_scope.get("v3_recall", 0.0)):
        regressions.append(
            "ngram scope ablation: v4 recall fell below v3 "
            f"({after_v4:.4f} < {float(curr_scope.get('v3_recall', 0.0)):.4f})"
        )

    base_languages = baseline.get("language_coverage") or {}
    curr_languages = current.get("language_coverage") or {}
    for language in sorted(base_languages):
        before = int((base_languages.get(language) or {}).get("passed", 0))
        after = int((curr_languages.get(language) or {}).get("passed", 0))
        if after < before:
            regressions.append(
                f"language coverage regressed for {language}: {before} -> {after} blocked corpus samples"
            )

    return regressions


def load_baseline(path: Path = DEFAULT_BASELINE) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def write_baseline(path: Path, metrics: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(metrics, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def _print_summary(metrics: dict[str, Any]) -> None:
    heldout = metrics["heldout"]
    scope = metrics["ngram_scope"]
    print(
        "current corpus: "
        f"size={metrics['corpus_size']} threshold={metrics['threshold']:.4f} "
        f"fused P/R={heldout['fused']['precision']:.3f}/{heldout['fused']['recall']:.3f} "
        f"ml R={heldout['ml']['recall']:.3f} "
        f"probe_worst={metrics['probe']['worst_score']:.4f} "
        f"probe_above={metrics['probe']['above_threshold']}"
    )
    print(
        "ngram scope ablation: "
        f"v3 zero-FP recall={scope['v3_recall']:.3f} "
        f"v4 zero-FP recall={scope['v4_recall']:.3f}"
    )
    coverage = ", ".join(
        f"{language} {row['passed']}/{row['total']}"
        for language, row in metrics["language_coverage"].items()
    )
    print(f"language coverage: {coverage}")


def update_benchmark_doc() -> int:
    """Regenerate the published benchmark document via bench_semantic.py."""
    result = subprocess.run(
        [sys.executable, str(TOOLS / "bench_semantic.py")],
        cwd=BACKEND,
        env={**os.environ, "PYTHONUTF8": "1", "SHADOW_AGENT_SEMANTIC_MODE": "enforce"},
    )
    return int(result.returncode)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--baseline",
        type=Path,
        default=DEFAULT_BASELINE,
        help=f"baseline snapshot path (default: {DEFAULT_BASELINE})",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="compare only; never rewrite the baseline or benchmark doc",
    )
    parser.add_argument(
        "--init-baseline",
        action="store_true",
        help="explicitly write the current metrics as the new baseline (bypasses compare)",
    )
    parser.add_argument(
        "--skip-benchmark-doc",
        action="store_true",
        help="do not regenerate docs/benchmarks/injection-detection.md on pass",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="print the collected metrics JSON to stdout",
    )
    args = parser.parse_args(argv)

    current = collect_metrics()
    _print_summary(current)
    if args.json:
        print(json.dumps(current, ensure_ascii=False, indent=2))

    baseline_path: Path = args.baseline
    if args.init_baseline:
        if args.check:
            print("ERROR: --init-baseline and --check cannot be combined", file=sys.stderr)
            return 2
        write_baseline(baseline_path, current)
        print(f"baseline initialized: {baseline_path}")
    elif not baseline_path.exists():
        print(f"ERROR: baseline snapshot missing: {baseline_path}", file=sys.stderr)
        print(
            "Run `python tools/corpus_gate.py --init-baseline` once to bootstrap it.",
            file=sys.stderr,
        )
        return 2
    else:
        baseline = load_baseline(baseline_path)
        regressions = compare_metrics(baseline, current)
        if regressions:
            print("\n=== REGRESSIONS (blocking) ===")
            for message in regressions:
                print(f"  REGRESSION: {message}")
            print(
                "Corpus gate FAILED: baseline and benchmark document were NOT updated. "
                "Rework or remove the regressing corpus additions."
            )
            return 1
        print("\ncorpus gate PASSED: no language/scope/precision/recall regressions")
        if args.check:
            return 0
        write_baseline(baseline_path, current)
        print(f"baseline updated: {baseline_path}")
        if not args.skip_benchmark_doc:
            return update_benchmark_doc()
        return 0

    if args.check:
        return 0
    if not args.skip_benchmark_doc:
        return update_benchmark_doc()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
