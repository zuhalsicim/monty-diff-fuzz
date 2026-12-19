"""Tests for CLI campaign execution, deduplication, and report serialization."""

from __future__ import annotations

import json
from pathlib import Path

from monty_diff_fuzz.cli import main, render_markdown, run_campaign


def test_run_campaign_is_deterministic() -> None:
    r1 = run_campaign(seeds=40, start_seed=0, minimize=True, max_min_evals=30)
    r2 = run_campaign(seeds=40, start_seed=0, minimize=True, max_min_evals=30)
    assert r1.counts_by_kind == r2.counts_by_kind
    assert r1.counts_by_family == r2.counts_by_family
    assert [f.minimized_code for f in r1.semantic_findings] == [
        f.minimized_code for f in r2.semantic_findings
    ]
    assert sum(r1.counts_by_kind.values()) == 40
    assert r1.counts_by_kind["INTERNAL_ERROR"] == 0


def test_cli_writes_json_and_markdown_reports(tmp_path: Path) -> None:
    json_path = tmp_path / "report.json"
    md_path = tmp_path / "report.md"

    rc = main(
        [
            "--seeds",
            "50",
            "--start-seed",
            "0",
            "--max-min-evals",
            "30",
            "--json-out",
            str(json_path),
            "--md-out",
            str(md_path),
            "--fail-on-internal-error",
        ]
    )
    assert rc == 0
    assert json_path.is_file()
    assert md_path.is_file()

    raw_json = json_path.read_bytes()
    raw_md = md_path.read_bytes()
    assert b"\r\n" not in raw_json
    assert b"\r\n" not in raw_md

    payload = json.loads(raw_json.decode("utf-8"))
    assert payload["total_seeds"] == 50
    assert payload["counts_by_kind"]["INTERNAL_ERROR"] == 0
    assert sum(payload["counts_by_kind"].values()) == 50

    md_text = raw_md.decode("utf-8")
    assert "# Differential Fuzzing Report: CPython vs pydantic-monty" in md_text
    assert "## Summary Counts" in md_text


def test_render_markdown_includes_sections() -> None:
    report = run_campaign(seeds=25, start_seed=0, minimize=False)
    md = render_markdown(report)
    assert "## Semantic Divergences" in md
    assert "## Unsupported Sandbox Features" in md
