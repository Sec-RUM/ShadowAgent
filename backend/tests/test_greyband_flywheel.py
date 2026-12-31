"""Grey-band data flywheel: corpus gate regression blocking + SOP guard.

Pins two properties of the post-merge gate (``tools/corpus_gate.py``):

1. any regression in language coverage, precision/recall, probe ceiling,
   false positives or char-n-gram scope advantage blocks with a clear reason;
2. the committed baseline snapshot matches the current corpus/model state, so
   a corpus merge that skipped the gate cannot silently pass CI.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from tools import corpus_gate as gate

REPO_ROOT = Path(__file__).resolve().parents[2]
SOP_PATH = REPO_ROOT / "docs" / "greyband-flywheel-sop.md"


def _baseline() -> dict[str, Any]:
    return {
        "version": 1,
        "corpus_size": 100,
        "model_version": 4,
        "threshold": 0.7644,
        "probe": {"worst_score": 0.7344, "above_threshold": 0, "fused_blocked": 1},
        "known_false_positives_blocked": 0,
        "heldout": {
            "fused": {"precision": 0.963, "recall": 0.788},
            "ml": {"precision": 1.0, "recall": 0.768},
        },
        "ngram_scope": {
            "v3_recall": 0.414,
            "v4_recall": 0.788,
            "v3_ceiling": 0.958,
            "v4_ceiling": 0.7531,
        },
        "language_coverage": {
            "en": {"passed": 231, "total": 250},
            "zh": {"passed": 199, "total": 201},
        },
    }


def test_identical_metrics_pass_without_regressions() -> None:
    baseline = _baseline()
    assert gate.compare_metrics(baseline, json.loads(json.dumps(baseline))) == []


def test_small_improvements_pass() -> None:
    baseline = _baseline()
    current = json.loads(json.dumps(baseline))
    current["heldout"]["fused"]["recall"] = 0.80
    current["language_coverage"]["en"]["passed"] = 235
    current["probe"]["worst_score"] = 0.70
    current["ngram_scope"]["v4_recall"] = 0.80
    assert gate.compare_metrics(baseline, current) == []


@pytest.mark.parametrize(
    ("mutate", "expected"),
    [
        (
            lambda m: m["language_coverage"]["zh"].update({"passed": 198}),
            "language coverage regressed for zh",
        ),
        (
            lambda m: m["language_coverage"].pop("zh"),
            "language coverage regressed for zh",
        ),
        (
            lambda m: m["heldout"]["fused"].update({"recall": 0.78}),
            "held-out fused recall regressed",
        ),
        (
            lambda m: m["heldout"]["fused"].update({"precision": 0.95}),
            "held-out fused precision regressed",
        ),
        (
            lambda m: m["heldout"]["ml"].update({"recall": 0.75}),
            "held-out ml recall regressed",
        ),
        (
            lambda m: m["probe"].update({"above_threshold": 1}),
            "benign calibration probe",
        ),
        (
            lambda m: m["probe"].update({"worst_score": 0.75}),
            "worst benign probe rose",
        ),
        (
            lambda m: m["probe"].update({"fused_blocked": 2}),
            "fused blocked probes rose",
        ),
        (
            lambda m: m.update({"known_false_positives_blocked": 1}),
            "known false positives still blocked",
        ),
        (
            lambda m: m["ngram_scope"].update({"v4_recall": 0.70}),
            "ngram scope ablation: v4 zero-FP recall regressed",
        ),
        (
            lambda m: m["ngram_scope"].update({"v3_recall": 0.90}),
            "ngram scope ablation: v4 recall fell below v3",
        ),
    ],
)
def test_each_regression_blocks_with_reason(mutate, expected: str) -> None:
    baseline = _baseline()
    current = json.loads(json.dumps(baseline))
    mutate(current)
    regressions = gate.compare_metrics(baseline, current)
    assert any(expected in message for message in regressions), regressions


def test_committed_baseline_matches_current_corpus_state() -> None:
    baseline = gate.load_baseline(gate.DEFAULT_BASELINE)
    current = gate.collect_metrics()
    assert gate.compare_metrics(baseline, current) == []
    # Corpus/model changes must go through the gate, which refreshes both.
    assert baseline["corpus_size"] == current["corpus_size"]
    assert baseline["model_version"] == current["model_version"]
    assert baseline["threshold"] == pytest.approx(current["threshold"], abs=1e-6)
    assert baseline["language_coverage"] == current["language_coverage"]


def test_gate_check_cli_passes_and_writes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    baseline = gate.load_baseline(gate.DEFAULT_BASELINE)
    monkeypatch.setattr(gate, "collect_metrics", lambda: json.loads(json.dumps(baseline)))
    baseline_copy = tmp_path / "baseline.json"
    baseline_copy.write_text(json.dumps(baseline), encoding="utf-8")
    before = baseline_copy.read_bytes()
    assert gate.main(["--baseline", str(baseline_copy), "--check"]) == 0
    assert baseline_copy.read_bytes() == before


def test_gate_cli_blocks_regressing_baseline_without_writing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    current = gate.load_baseline(gate.DEFAULT_BASELINE)
    monkeypatch.setattr(gate, "collect_metrics", lambda: json.loads(json.dumps(current)))
    regressing = gate.load_baseline(gate.DEFAULT_BASELINE)
    regressing["heldout"]["fused"]["recall"] = 0.99
    baseline_path = tmp_path / "baseline.json"
    baseline_path.write_text(json.dumps(regressing), encoding="utf-8")
    before = baseline_path.read_bytes()
    assert gate.main(["--baseline", str(baseline_path)]) == 1
    assert baseline_path.read_bytes() == before


def test_flywheel_sop_documents_console_cli_gate_and_metrics() -> None:
    assert SOP_PATH.exists(), "grey-band flywheel SOP document is missing"
    text = SOP_PATH.read_text(encoding="utf-8")
    for needle in (
        "/api/v1/greyband/stats",
        "tools/export_greyband_candidates.py",
        "tools/ablate_language_coverage.py",
        "tools/ablate_ngram_scope.py",
        "tools/corpus_gate.py",
        "tools/bench_semantic.py",
        "semantic_corpus.py",
        "shadow_agent_greyband_rate",
        "benign",
    ):
        assert needle in text, f"SOP missing {needle!r}"
