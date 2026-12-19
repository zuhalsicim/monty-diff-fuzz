"""Verified divergence characterization tests against pydantic-monty.

Each test locks in CPython's reference behavior and characterizes a real
semantic divergence discovered by the seeded campaign against
`pydantic-monty==1.7.0`. On future Monty versions where an issue is fixed,
each case still asserts CPython's ground-truth result and zero internal errors.
"""

from __future__ import annotations

import pydantic_monty
import pytest

from monty_diff_fuzz.oracle import DifferentialOracle, DivergenceKind, canonicalize

IS_MONTY_1_7_0 = getattr(pydantic_monty, "__version__", "") == "1.7.0"


@pytest.fixture(scope="module")
def oracle() -> DifferentialOracle:
    with DifferentialOracle(timeout_secs=0.5) as runner:
        yield runner


def test_posonly_param_with_kwargs_collision(oracle: DifferentialOracle) -> None:
    code = "def f(a, /, **kw):\n    return kw\nf(1, a=2)"
    res = oracle.evaluate(code)
    assert res.cpython.kind == "ok"
    assert res.cpython.value == canonicalize({"a": 2})
    assert res.kind != DivergenceKind.INTERNAL_ERROR
    if IS_MONTY_1_7_0:
        assert res.kind == DivergenceKind.EXCEPTION_MISMATCH
        assert res.monty.exc_type == "TypeError"


def test_pow_three_arg_negative_exponent_modular_inverse(oracle: DifferentialOracle) -> None:
    res = oracle.evaluate("pow(2, -1, 5)")
    assert res.cpython.kind == "ok"
    assert res.cpython.value == canonicalize(3)
    assert res.kind != DivergenceKind.INTERNAL_ERROR
    if IS_MONTY_1_7_0:
        assert res.kind == DivergenceKind.EXCEPTION_MISMATCH
        assert res.monty.exc_type == "ValueError"


def test_large_range_bounds_beyond_ssize_t(oracle: DifferentialOracle) -> None:
    res = oracle.evaluate("10 ** 19 in range(0, 10 ** 20)")
    assert res.cpython.kind == "ok"
    assert res.cpython.value == canonicalize(True)
    assert res.kind != DivergenceKind.INTERNAL_ERROR
    if IS_MONTY_1_7_0:
        assert res.kind == DivergenceKind.EXCEPTION_MISMATCH
        assert res.monty.exc_type == "OverflowError"


@pytest.mark.parametrize(
    ("code", "expected_cpython", "expected_monty_1_7"),
    [
        ("[float('nan')] == [float('nan')]", False, True),
        ("(float('nan'),) == (float('nan'),)", False, True),
        ("float('nan') in [float('nan')]", False, True),
        ("[float('nan')].count(float('nan'))", 0, 1),
        ("float('nan') in {float('nan'): 1}", False, True),
        ("len({float('nan'): 1, float('nan'): 2})", 2, 1),
    ],
)
def test_nan_container_semantics(
    oracle: DifferentialOracle,
    code: str,
    expected_cpython: object,
    expected_monty_1_7: object,
) -> None:
    res = oracle.evaluate(code)
    assert res.cpython.kind == "ok"
    assert res.cpython.value == canonicalize(expected_cpython)
    assert res.kind != DivergenceKind.INTERNAL_ERROR
    if IS_MONTY_1_7_0:
        assert res.kind == DivergenceKind.VALUE_MISMATCH
        assert res.monty.value == canonicalize(expected_monty_1_7)


def test_custom_class_dunder_bool(oracle: DifferentialOracle) -> None:
    code = "class Box:\n    def __bool__(self):\n        return False\nbool(Box())"
    res = oracle.evaluate(code)
    assert res.cpython.kind == "ok"
    assert res.cpython.value == canonicalize(False)
    assert res.kind != DivergenceKind.INTERNAL_ERROR
    if IS_MONTY_1_7_0:
        assert res.kind == DivergenceKind.VALUE_MISMATCH
        assert res.monty.value == canonicalize(True)
