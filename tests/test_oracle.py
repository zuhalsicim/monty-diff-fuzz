"""Unit and integration tests for the differential oracle and canonical comparator."""

from __future__ import annotations

import pytest

import monty_diff_fuzz.oracle as oracle_mod
from monty_diff_fuzz.oracle import (
    DifferentialOracle,
    DivergenceKind,
    ExecutionOutcome,
    canonicalize,
    classify_divergence,
    compare_canonical,
    format_canonical,
)


def test_canonicalize_preserves_signed_zero_and_nan() -> None:
    pos_zero = canonicalize(0.0)
    neg_zero = canonicalize(-0.0)
    assert compare_canonical(pos_zero, neg_zero) == "value_mismatch"
    assert format_canonical(neg_zero) == "-0.0"
    assert format_canonical(pos_zero) == "0.0"

    nan1 = canonicalize(float("nan"))
    nan2 = canonicalize(float("nan"))
    assert compare_canonical(nan1, nan2) == "match"


def test_canonicalize_distinguishes_bool_from_int() -> None:
    assert compare_canonical(canonicalize(True), canonicalize(1)) == "type_mismatch"
    assert compare_canonical(canonicalize([True]), canonicalize([1])) == "type_mismatch"
    assert compare_canonical(canonicalize({True: "a"}), canonicalize({1: "a"})) == "type_mismatch"
    assert compare_canonical(canonicalize({True}), canonicalize({1})) == "type_mismatch"


def test_canonicalize_handles_cycles_and_range_boundary() -> None:
    cyclic: list[object] = []
    cyclic.append(cyclic)
    node = canonicalize(cyclic)
    assert node["type"] == "list"
    assert node["items"][0]["type"] == "cycle"

    # Monty converts returned range objects to their repr string at the host boundary.
    assert compare_canonical(canonicalize(range(0, 5)), canonicalize("range(0, 5)")) == "match"
    assert (
        compare_canonical(canonicalize(range(0, 5)), canonicalize("range(0, 6)")) == "type_mismatch"
    )


def test_classify_divergence_all_categories() -> None:
    ok_int = ExecutionOutcome(kind="ok", value=canonicalize(1))
    ok_bool = ExecutionOutcome(kind="ok", value=canonicalize(True))
    ok_two = ExecutionOutcome(kind="ok", value=canonicalize(2))
    exc_val = ExecutionOutcome(kind="exception", exc_type="ValueError", message="bad value")
    exc_zero = ExecutionOutcome(kind="exception", exc_type="ZeroDivisionError", message="div0")
    exc_ni = ExecutionOutcome(kind="exception", exc_type="NotImplementedError", message="no del")
    exc_attr = ExecutionOutcome(
        kind="exception",
        exc_type="AttributeError",
        message="'range' object has no attribute 'start'",
    )
    exc_builtin = ExecutionOutcome(
        kind="exception", exc_type="NameError", message="name 'bytearray' is not defined"
    )
    internal = ExecutionOutcome(
        kind="internal_error", exc_type="MontyCrashedError", message="crash"
    )

    assert classify_divergence(ok_int, ok_int) == DivergenceKind.MATCH
    assert classify_divergence(exc_zero, exc_zero) == DivergenceKind.MATCH
    assert classify_divergence(ok_int, ok_two) == DivergenceKind.VALUE_MISMATCH
    assert classify_divergence(ok_int, ok_bool) == DivergenceKind.TYPE_MISMATCH
    assert classify_divergence(ok_int, exc_val) == DivergenceKind.EXCEPTION_MISMATCH
    assert classify_divergence(exc_zero, exc_val) == DivergenceKind.EXCEPTION_MISMATCH
    assert classify_divergence(ok_int, exc_ni) == DivergenceKind.UNSUPPORTED_FEATURE
    assert classify_divergence(ok_int, exc_attr) == DivergenceKind.UNSUPPORTED_FEATURE
    assert classify_divergence(ok_int, exc_builtin) == DivergenceKind.UNSUPPORTED_FEATURE
    assert classify_divergence(ok_int, internal) == DivergenceKind.INTERNAL_ERROR


def test_oracle_live_matches_values_exceptions_and_timeouts() -> None:
    with DifferentialOracle(timeout_secs=0.3) as oracle:
        r_ok = oracle.evaluate("x = (-7) // 3\ny = (-7) % 3\n(x, y)")
        assert r_ok.kind == DivergenceKind.MATCH
        assert r_ok.cpython.value == canonicalize((-3, 2))

        r_exc = oracle.evaluate("1 / 0")
        assert r_exc.kind == DivergenceKind.MATCH
        assert r_exc.cpython.exc_type == "ZeroDivisionError"
        assert r_exc.monty.exc_type == "ZeroDivisionError"

        r_syn = oracle.evaluate("def (")
        assert r_syn.kind == DivergenceKind.MATCH

        r_timeout = oracle.evaluate("while True:\n    pass")
        assert r_timeout.kind == DivergenceKind.MATCH
        assert r_timeout.cpython.kind == "timeout"
        assert r_timeout.monty.kind == "timeout"


def test_oracle_enter_cleans_up_monty_pool_on_worker_startup_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _boom(self: object) -> None:
        raise OSError("simulated subprocess startup failure")

    monkeypatch.setattr(oracle_mod._CPythonWorker, "start", _boom)
    oracle = DifferentialOracle(timeout_secs=0.3)
    with pytest.raises(OSError, match="simulated subprocess startup failure"):
        oracle.__enter__()

    assert oracle._pool is None
    assert oracle._cpython_worker is None
