"""Tests for the automatic delta minimizer."""

from __future__ import annotations

from monty_diff_fuzz.minimizer import minimize_case
from monty_diff_fuzz.oracle import DifferentialOracle, DivergenceKind


def test_minimizer_shrinks_multiline_divergence_to_minimal_repro() -> None:
    bloated = (
        "def _fuzz_fn():\n"
        "    unused_a = 123\n"
        "    unused_b = [1, 2, 3, 4]\n"
        "    base = 2\n"
        "    exp = -1\n"
        "    mod = 5\n"
        "    return (1 + 1, pow(base, exp, mod), len(unused_b))\n"
        "_fuzz_fn()"
    )
    with DifferentialOracle(timeout_secs=0.5) as oracle:
        min_res = minimize_case(bloated, oracle, max_evals=80)

    assert min_res.result.kind == DivergenceKind.EXCEPTION_MISMATCH
    assert min_res.minimized_lines <= 2
    assert len(min_res.minimized_code) < len(bloated)
    assert "unused_a" not in min_res.minimized_code
    assert "pow(" in min_res.minimized_code


def test_minimizer_returns_unchanged_for_matching_code() -> None:
    code = "a = 1\nb = 2\na + b"
    with DifferentialOracle(timeout_secs=0.5) as oracle:
        min_res = minimize_case(code, oracle, max_evals=20)

    assert min_res.result.kind == DivergenceKind.MATCH
    assert min_res.minimized_code == code
    assert min_res.evaluations == 1
