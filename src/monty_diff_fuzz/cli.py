"""CLI runner, deduplicator, and JSON/Markdown report generator."""

from __future__ import annotations

import argparse
import json
import platform
import time
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import pydantic_monty

from monty_diff_fuzz.generator import FAMILIES, ProgramGenerator
from monty_diff_fuzz.minimizer import minimize_case
from monty_diff_fuzz.oracle import DifferentialOracle, DifferentialResult, DivergenceKind


@dataclass(slots=True)
class DeduplicatedFinding:
    """A unique divergence signature paired with its minimized reproducer."""

    category: str
    signature: list[str]
    family: str
    occurrences: int
    example_seeds: list[int]
    original_code: str
    minimized_code: str
    cpython_outcome: str
    monty_outcome: str
    minimization_evals: int


@dataclass(slots=True)
class CampaignReport:
    """Complete deterministic campaign summary and deduplicated findings."""

    python_version: str
    monty_version: str
    platform: str
    start_seed: int
    total_seeds: int
    families: list[str]
    mutation_rate: float
    duration_secs: float
    counts_by_kind: dict[str, int]
    counts_by_family: dict[str, dict[str, int]]
    semantic_findings: list[DeduplicatedFinding]
    unsupported_findings: list[DeduplicatedFinding]

    def to_dict(self) -> dict[str, Any]:
        return {
            "python_version": self.python_version,
            "monty_version": self.monty_version,
            "platform": self.platform,
            "start_seed": self.start_seed,
            "total_seeds": self.total_seeds,
            "families": self.families,
            "mutation_rate": self.mutation_rate,
            "duration_secs": round(self.duration_secs, 3),
            "counts_by_kind": self.counts_by_kind,
            "counts_by_family": self.counts_by_family,
            "semantic_findings": [asdict(f) for f in self.semantic_findings],
            "unsupported_findings": [asdict(f) for f in self.unsupported_findings],
        }


def run_campaign(
    *,
    seeds: int = 2000,
    start_seed: int = 0,
    families: tuple[str, ...] = FAMILIES,
    mutation_rate: float = 0.25,
    timeout_secs: float = 0.5,
    minimize: bool = True,
    max_min_evals: int = 80,
    type_check: bool = False,
    isolate_cpython_process: bool = True,
) -> CampaignReport:
    """Execute a deterministic differential fuzzing campaign and deduplicate findings."""
    generator = ProgramGenerator(families=families, mutation_rate=mutation_rate)
    counts_by_kind: Counter[str] = Counter()
    counts_by_family: dict[str, Counter[str]] = {fam: Counter() for fam in families}

    # Map signature -> (first DifferentialResult, occurrence count, sample seeds)
    buckets: dict[tuple[str, str, str], tuple[DifferentialResult, int, list[int]]] = {}

    t0 = time.perf_counter()
    with DifferentialOracle(
        timeout_secs=timeout_secs,
        type_check=type_check,
        isolate_cpython_process=isolate_cpython_process,
    ) as oracle:
        for seed in range(start_seed, start_seed + seeds):
            case = generator.generate(seed)
            result = oracle.evaluate(case.code, family=case.family, seed=case.seed)
            counts_by_kind[result.kind.value] += 1
            counts_by_family[case.family][result.kind.value] += 1

            if result.is_divergence:
                sig = result.signature()
                if sig not in buckets:
                    buckets[sig] = (result, 1, [seed])
                else:
                    first_res, count, sample_seeds = buckets[sig]
                    if len(sample_seeds) < 5:
                        sample_seeds.append(seed)
                    buckets[sig] = (first_res, count + 1, sample_seeds)

        # Minimize one representative per signature and coalesce identical minimized repros
        semantic_by_code: dict[tuple[str, str], DeduplicatedFinding] = {}
        unsupported_by_code: dict[tuple[str, str], DeduplicatedFinding] = {}

        for _sig, (rep, count, sample_seeds) in sorted(
            buckets.items(), key=lambda kv: (-kv[1][1], kv[0])
        ):
            if minimize:
                min_res = minimize_case(
                    rep.code,
                    oracle,
                    initial_result=rep,
                    max_evals=max_min_evals,
                )
                min_code = min_res.minimized_code
                final_res = min_res.result
                min_evals = min_res.evaluations
            else:
                min_code = rep.code
                final_res = rep
                min_evals = 0

            target_map = semantic_by_code if final_res.is_semantic_bug else unsupported_by_code
            if final_res.kind in (
                DivergenceKind.EXCEPTION_MISMATCH,
                DivergenceKind.UNSUPPORTED_FEATURE,
                DivergenceKind.INTERNAL_ERROR,
            ):
                key = (
                    final_res.kind.value,
                    f"{final_res.cpython.kind}:{final_res.cpython.exc_type or ''}"
                    f"|{final_res.monty.kind}:{final_res.monty.exc_type or ''}:{final_res.monty.message}",
                )
            else:
                key = (final_res.kind.value, min_code)

            if key in target_map:
                existing = target_map[key]
                existing.occurrences += count
                for s in sample_seeds:
                    if len(existing.example_seeds) < 5 and s not in existing.example_seeds:
                        existing.example_seeds.append(s)
                if (min_code.count("\n"), len(min_code)) < (
                    existing.minimized_code.count("\n"),
                    len(existing.minimized_code),
                ):
                    existing.minimized_code = min_code
                    existing.original_code = rep.code
                    existing.cpython_outcome = final_res.cpython.detailed_summary()
                    existing.monty_outcome = final_res.monty.detailed_summary()
                    existing.minimization_evals = min_evals
            else:
                target_map[key] = DeduplicatedFinding(
                    category=final_res.kind.value,
                    signature=list(final_res.signature()),
                    family=rep.family,
                    occurrences=count,
                    example_seeds=list(sample_seeds),
                    original_code=rep.code,
                    minimized_code=min_code,
                    cpython_outcome=final_res.cpython.detailed_summary(),
                    monty_outcome=final_res.monty.detailed_summary(),
                    minimization_evals=min_evals,
                )

    elapsed = time.perf_counter() - t0

    semantic_list = sorted(
        semantic_by_code.values(),
        key=lambda f: (-f.occurrences, f.category, f.minimized_code),
    )
    unsupported_list = sorted(
        unsupported_by_code.values(),
        key=lambda f: (-f.occurrences, f.category, f.minimized_code),
    )

    ordered_counts = {kind.value: counts_by_kind.get(kind.value, 0) for kind in DivergenceKind}
    ordered_family_counts = {
        fam: {kind.value: counts_by_family[fam].get(kind.value, 0) for kind in DivergenceKind}
        for fam in families
    }

    return CampaignReport(
        python_version=platform.python_version(),
        monty_version=getattr(pydantic_monty, "__version__", "unknown"),
        platform=platform.platform(),
        start_seed=start_seed,
        total_seeds=seeds,
        families=list(families),
        mutation_rate=mutation_rate,
        duration_secs=elapsed,
        counts_by_kind=ordered_counts,
        counts_by_family=ordered_family_counts,
        semantic_findings=semantic_list,
        unsupported_findings=unsupported_list,
    )


def _escape_md_cell(text: str) -> str:
    single = text.replace("\n", "; ").replace("|", "\\|")
    if len(single) > 96:
        single = single[:93] + "..."
    return f"`{single}`"


def render_markdown(report: CampaignReport) -> str:
    """Render a campaign report into clean GitHub-flavored Markdown."""
    lines: list[str] = [
        "# Differential Fuzzing Report: CPython vs pydantic-monty",
        "",
        f"- CPython: `{report.python_version}`",
        f"- pydantic-monty: `{report.monty_version}`",
        f"- Seeds: `{report.start_seed}..{report.start_seed + report.total_seeds - 1}` (`{report.total_seeds}` programs)",
        f"- Mutation rate: `{report.mutation_rate}`",
        f"- Duration: `{report.duration_secs:.2f}s`",
        "",
        "## Summary Counts",
        "",
        "| Classification | Count |",
        "| :--- | ---: |",
    ]
    for kind, count in report.counts_by_kind.items():
        lines.append(f"| `{kind}` | {count} |")

    lines.extend(
        [
            "",
            "## Semantic Divergences (Minimized & Deduplicated)",
            "",
        ]
    )
    if not report.semantic_findings:
        lines.append("No semantic divergences observed in this campaign.")
    else:
        lines.extend(
            [
                "| Category | Hits | Family | Minimal Reproducer | CPython | pydantic-monty |",
                "| :--- | ---: | :--- | :--- | :--- | :--- |",
            ]
        )
        for item in report.semantic_findings:
            lines.append(
                f"| `{item.category}` | {item.occurrences} | `{item.family}` "
                f"| {_escape_md_cell(item.minimized_code)} "
                f"| {_escape_md_cell(item.cpython_outcome)} "
                f"| {_escape_md_cell(item.monty_outcome)} |"
            )

    lines.extend(
        [
            "",
            "## Unsupported Sandbox Features (Expected Gaps)",
            "",
        ]
    )
    if not report.unsupported_findings:
        lines.append("No unsupported sandbox features triggered in this campaign.")
    else:
        lines.extend(
            [
                "| Category | Hits | Family | Minimal Reproducer | CPython | pydantic-monty |",
                "| :--- | ---: | :--- | :--- | :--- | :--- |",
            ]
        )
        for item in report.unsupported_findings:
            lines.append(
                f"| `{item.category}` | {item.occurrences} | `{item.family}` "
                f"| {_escape_md_cell(item.minimized_code)} "
                f"| {_escape_md_cell(item.cpython_outcome)} "
                f"| {_escape_md_cell(item.monty_outcome)} |"
            )

    lines.append("")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="monty-diff-fuzz",
        description="Deterministic differential fuzzer comparing pydantic-monty against CPython.",
    )
    parser.add_argument("--seeds", type=int, default=2000, help="Number of seeded snippets to run.")
    parser.add_argument("--start-seed", type=int, default=0, help="Starting integer seed.")
    parser.add_argument(
        "--families",
        nargs="+",
        choices=list(FAMILIES),
        default=list(FAMILIES),
        help="Generator families to enable.",
    )
    parser.add_argument(
        "--mutation-rate",
        type=float,
        default=0.25,
        help="Probability of applying an AST mutation to each generated snippet.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=0.5,
        help="Per-snippet execution timeout in seconds.",
    )
    parser.add_argument(
        "--no-minimize",
        action="store_true",
        help="Skip automatic delta minimization of discovered divergences.",
    )
    parser.add_argument(
        "--max-min-evals",
        type=int,
        default=80,
        help="Maximum oracle evaluations per finding during delta minimization.",
    )
    parser.add_argument(
        "--type-check",
        action="store_true",
        help="Enable pydantic-monty static type checking during execution.",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Write structured JSON report to this path.",
    )
    parser.add_argument(
        "--md-out",
        type=Path,
        default=None,
        help="Write Markdown report to this path.",
    )
    parser.add_argument(
        "--fail-on-internal-error",
        action="store_true",
        help="Exit non-zero if any INTERNAL_ERROR occurs.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    report = run_campaign(
        seeds=args.seeds,
        start_seed=args.start_seed,
        families=tuple(args.families),
        mutation_rate=args.mutation_rate,
        timeout_secs=args.timeout,
        minimize=not args.no_minimize,
        max_min_evals=args.max_min_evals,
        type_check=args.type_check,
    )

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(
            json.dumps(report.to_dict(), indent=2) + "\n",
            encoding="utf-8",
            newline="\n",
        )

    md = render_markdown(report)
    if args.md_out is not None:
        args.md_out.parent.mkdir(parents=True, exist_ok=True)
        args.md_out.write_text(md, encoding="utf-8", newline="\n")

    print(
        f"Campaign complete: {report.total_seeds} seeds in {report.duration_secs:.2f}s "
        f"(pydantic-monty {report.monty_version} vs CPython {report.python_version})"
    )
    for kind, count in report.counts_by_kind.items():
        print(f"  {kind}: {count}")
    print(
        f"  Unique semantic divergences: {len(report.semantic_findings)} | "
        f"Unique unsupported features: {len(report.unsupported_findings)}"
    )

    if args.fail_on_internal_error and report.counts_by_kind.get("INTERNAL_ERROR", 0) > 0:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
