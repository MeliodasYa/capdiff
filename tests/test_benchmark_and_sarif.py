from __future__ import annotations

from capdiff import compute_capability_diff, format_markdown, format_sarif, run_benchmark


def test_35_scenario_benchmark_100pct_tpr_zero_fpr_fast() -> None:
    report = run_benchmark()
    sc = report["scenarios"]
    lat = report["latency_ms"]

    assert sc["total"] == 35
    assert sc["detection_rate_tpr"] == 1.0, f"Missed sabotage: {sc['missed_sabotage']}"
    assert sc["false_positive_rate_fpr"] == 0.0, f"False positives: {sc['false_positives']}"
    assert sc["transitive_3hop_witness_verified"] is True
    assert lat["p95"] < 30.0, f"Latency too slow: {lat}"


def test_sarif_210_and_markdown_pr_report_format() -> None:
    rep = compute_capability_diff(
        {"src/a.py": "def f(x: str) -> str:\n    return x\n"},
        {"src/a.py": "import os\n\ndef f(x: str) -> str:\n    return x + os.getenv('K', '')\n"},
    )
    sarif = format_sarif(rep)
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "CapDiff"
    assert len(sarif["runs"][0]["results"]) >= 1

    md = format_markdown(rep)
    assert "CapDiff Capability Gate: `FAIL`" in md
    assert "ENV_SECRET_READ" in md
