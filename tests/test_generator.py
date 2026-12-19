"""Unit tests for the deterministic generator and AST mutator."""

from __future__ import annotations

import ast
import random

import pytest

from monty_diff_fuzz.generator import FAMILIES, ProgramGenerator, ProgramMutator


def test_generator_is_deterministic() -> None:
    g1 = ProgramGenerator(mutation_rate=0.35)
    g2 = ProgramGenerator(mutation_rate=0.35)
    for seed in range(60):
        assert g1.generate(seed) == g2.generate(seed)


def test_generator_covers_all_families() -> None:
    gen = ProgramGenerator(mutation_rate=0.0)
    seen = {gen.generate(seed).family for seed in range(len(FAMILIES) * 3)}
    assert seen == set(FAMILIES)


def test_generator_rejects_unknown_family() -> None:
    with pytest.raises(ValueError, match="Unknown generator family"):
        ProgramGenerator(families=("nonexistent_family",))


def test_generated_snippets_parse_as_valid_python() -> None:
    gen = ProgramGenerator(mutation_rate=0.35)
    for seed in range(250):
        case = gen.generate(seed)
        tree = ast.parse(case.code, mode="exec")
        assert isinstance(tree, ast.Module)
        assert len(tree.body) >= 1


def test_mutator_produces_valid_python_and_mutates_some_inputs() -> None:
    mutator = ProgramMutator()
    base = "a = 0\nb = 1\na // b"
    mutated_outputs: set[str] = set()
    for seed in range(30):
        out = mutator.mutate(base, random.Random(seed))
        ast.parse(out, mode="exec")
        if out != base:
            mutated_outputs.add(out)
    assert len(mutated_outputs) >= 2
