# monty-diff-fuzz

Deterministic differential fuzzer and delta minimizer comparing `pydantic-monty` against CPython.

When a Python interpreter is re-implemented in Rust as a sandbox, small semantic differences tend to hide in numeric edge cases, container equality rules, function call binding, and exception boundaries. This tool generates seeded Python snippets across five language families, runs each snippet in both an isolated CPython worker and a `pydantic-monty` worker pool, classifies every difference, and shrinks each unique divergence into a small reproducer.

## Quickstart

```bash
pip install -e ".[dev]"
pytest -v
monty-diff-fuzz --seeds 200 --start-seed 0
```

## Architecture

- `src/monty_diff_fuzz/generator.py`: Deterministic seeded program generator and AST mutator covering five families:
  - `arithmetic_bitwise`: floor division, modulo, `divmod`, 2-arg and 3-arg `pow`, bigints, shifts, `round`, `int()` parsing, chained comparisons.
  - `floats_special`: `-0.0`, `NaN`, `Inf`, `sum` precision, rounding ties, `min`/`max`, container membership and equality with `NaN`, `complex` arithmetic.
  - `slicing_ranges`: negative steps, out-of-bounds indices, slice assignment and deletion, `range` bounds, equality, indexing, and `slice.indices`.
  - `containers_scoping`: comprehensions, walrus binding, closures, `nonlocal`, mutable defaults, positional-only parameters with `**kwargs`, starred unpacking, dict/set/frozenset operations, `class` dunder methods, and `match`/`case`.
  - `strings_bytes_exceptions`: `str` and `bytes` boundary methods, f-strings, `%` and `.format` specifiers, `try`/`except`/`else`/`finally` control flow, and evaluation order.
- `src/monty_diff_fuzz/oracle.py`: Runs each snippet in an isolated CPython subprocess worker and a `pydantic_monty.Monty` pool with explicit duration, memory, and recursion limits. Compares canonicalized results while preserving `-0.0` sign bits (`math.copysign`), `NaN` sentinels, exact types (`bool` vs `int`), and exception types. Separates semantic bugs (`VALUE_MISMATCH`, `TYPE_MISMATCH`, `EXCEPTION_MISMATCH`, `INTERNAL_ERROR`) from expected sandbox gaps (`UNSUPPORTED_FEATURE`).
- `src/monty_diff_fuzz/minimizer.py`: Multi-pass delta minimizer that unwraps synthetic helper functions, deletes redundant statements, projects composite trailing expressions, inlines single-use variables, and simplifies AST sub-expressions until a minimal reproducer remains.
- `src/monty_diff_fuzz/cli.py`: Seeded campaign runner that deduplicates findings and writes JSON and Markdown reports.

## Local Campaign Results (`pydantic-monty==1.7.0` vs CPython `3.15.2`)

Running `monty-diff-fuzz --seeds 2000 --start-seed 0` completed 2,000 deterministic snippets in 2.11s with zero internal errors. The full machine-readable output is stored in `reports/campaign_report.json` and `reports/campaign_report.md`.

| Classification | Count |
| :--- | ---: |
| `MATCH` | 1801 |
| `VALUE_MISMATCH` | 49 |
| `TYPE_MISMATCH` | 0 |
| `EXCEPTION_MISMATCH` | 43 |
| `UNSUPPORTED_FEATURE` | 107 |
| `INTERNAL_ERROR` | 0 |

### Verified Semantic Divergences (10 Minimized Reproducers, 5 Root Causes)

Every case below was discovered by the seeded campaign, shrunk by the delta minimizer, and verified directly in both CPython `3.15.2` and `pydantic-monty==1.7.0`.

| Category | Hits | Root Cause | Minimal Reproducer | CPython `3.15.2` | `pydantic-monty==1.7.0` |
| :--- | ---: | :--- | :--- | :--- | :--- |
| `EXCEPTION_MISMATCH` | 21 | PEP 570 positional-only parameter collides with `**kwargs` | `def f(a=3, /, **kw): return None; f(1, a=1)` | `None` | `TypeError: f() got some positional-only arguments passed as keyword arguments: 'a'` |
| `EXCEPTION_MISMATCH` | 19 | `range()` rejects bounds outside `ssize_t` | `range(0, 10 ** 20)` | `range(0, 100000000000000000000)` | `OverflowError: Python int too large to convert to C ssize_t` |
| `VALUE_MISMATCH` | 13 | Distinct `NaN` elements treated as equal in list equality | `[float('nan')] == [float('nan')]` | `False` | `True` |
| `VALUE_MISMATCH` | 12 | Distinct `NaN` keys collapse in dict literals | `{float('nan'): 1, float('nan'): 2}` | `{float('nan'): 1, float('nan'): 2}` | `{float('nan'): 2}` |
| `VALUE_MISMATCH` | 7 | Distinct `NaN` values counted as equal by `list.count` | `[float('nan')].count(float('nan'))` | `0` | `1` |
| `VALUE_MISMATCH` | 7 | Custom `__bool__` ignored by `bool()` on user classes | `class Box: def __bool__(self): return False; bool(Box())` | `False` | `True` |
| `VALUE_MISMATCH` | 5 | Distinct `NaN` treated as member of list | `float('nan') in [float('nan')]` | `False` | `True` |
| `VALUE_MISMATCH` | 4 | Distinct `NaN` treated as key in dict | `float('nan') in {float('nan'): 1}` | `False` | `True` |
| `EXCEPTION_MISMATCH` | 3 | 3-argument `pow()` rejects negative exponent modular inverse | `pow(1, -1, -5)` | `-4` | `ValueError: pow() 2nd argument cannot be negative when 3rd argument specified` |
| `VALUE_MISMATCH` | 1 | Distinct `NaN` elements treated as equal in tuple equality | `(float('nan'),) == (float('nan'),)` | `False` | `True` |

Separately, 107 snippets hit 7 expected unsupported sandbox features: the `del` statement (`NotImplementedError`), `float.conjugate`, `range.start`, `int.from_bytes`, and `int.to_bytes` / `bool.to_bytes` (`AttributeError`).

## Usage

Install in a virtual environment with Python 3.11 or newer:

```bash
pip install -e ".[dev]"
```

Run a 2,000-seed deterministic campaign and write JSON and Markdown reports:

```bash
monty-diff-fuzz \
  --seeds 2000 \
  --start-seed 0 \
  --json-out reports/campaign_report.json \
  --md-out reports/campaign_report.md \
  --fail-on-internal-error
```

Run tests and linters:

```bash
ruff check src tests
ruff format --check src tests
pytest -v
```

## Scope and Limits

- Targets deterministic pure-Python expression, container, scoping, exception, and numeric semantics supported by `pydantic-monty` under bounded memory, recursion, and wall-clock limits.
- C-extension modules, filesystem or network I/O, multi-threading, `async` event loops, and non-deterministic `hash()` ordering remain outside the differential oracle scope.

## License

MIT
