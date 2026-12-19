# Differential Fuzzing Report: CPython vs pydantic-monty

- CPython: `3.15.2`
- pydantic-monty: `1.7.0`
- Seeds: `0..1999` (`2000` programs)
- Mutation rate: `0.25`
- Duration: `2.11s`

## Summary Counts

| Classification | Count |
| :--- | ---: |
| `MATCH` | 1801 |
| `VALUE_MISMATCH` | 49 |
| `TYPE_MISMATCH` | 0 |
| `EXCEPTION_MISMATCH` | 43 |
| `UNSUPPORTED_FEATURE` | 107 |
| `INTERNAL_ERROR` | 0 |

## Semantic Divergences (Minimized & Deduplicated)

| Category | Hits | Family | Minimal Reproducer | CPython | pydantic-monty |
| :--- | ---: | :--- | :--- | :--- | :--- |
| `EXCEPTION_MISMATCH` | 21 | `containers_scoping` | `def f(a=3, /, **kw):;     return None; f(1, a=1)` | `None` | `TypeError: f() got some positional-only arguments passed as keyword arguments: 'a'` |
| `EXCEPTION_MISMATCH` | 19 | `slicing_ranges` | `range(0, 10 ** 20)` | `range(0, 100000000000000000000)` | `OverflowError: Python int too large to convert to C ssize_t` |
| `VALUE_MISMATCH` | 13 | `floats_special` | `[float('nan')] == [float('nan')]` | `False` | `True` |
| `VALUE_MISMATCH` | 12 | `floats_special` | `{float('nan'): 1, float('nan'): 2}` | `{float('nan'): 1, float('nan'): 2}` | `{float('nan'): 2}` |
| `VALUE_MISMATCH` | 7 | `floats_special` | `[float('nan')].count(float('nan'))` | `0` | `1` |
| `VALUE_MISMATCH` | 7 | `containers_scoping` | `class Box:;     def __init__(self, v):;         self.v = v;     def __bool__(self):;         ...` | `False` | `True` |
| `VALUE_MISMATCH` | 5 | `floats_special` | `float('nan') in [float('nan')]` | `False` | `True` |
| `VALUE_MISMATCH` | 4 | `floats_special` | `float('nan') in {float('nan'): 1}` | `False` | `True` |
| `EXCEPTION_MISMATCH` | 3 | `arithmetic_bitwise` | `pow(1, -1, -5)` | `-4` | `ValueError: pow() 2nd argument cannot be negative when 3rd argument specified` |
| `VALUE_MISMATCH` | 1 | `floats_special` | `(float('nan'),) == (float('nan'),)` | `False` | `True` |

## Unsupported Sandbox Features (Expected Gaps)

| Category | Hits | Family | Minimal Reproducer | CPython | pydantic-monty |
| :--- | ---: | :--- | :--- | :--- | :--- |
| `UNSUPPORTED_FEATURE` | 51 | `slicing_ranges` | `del [4][4:2]` | `None` | `NotImplementedError: The monty syntax parser does not yet support the 'del' statement` |
| `UNSUPPORTED_FEATURE` | 22 | `floats_special` | `0.0.conjugate()` | `0.0` | `AttributeError: 'float' object has no attribute 'conjugate'` |
| `UNSUPPORTED_FEATURE` | 14 | `slicing_ranges` | `range(2)[3:-2].start` | `2` | `AttributeError: 'range' object has no attribute 'start'` |
| `UNSUPPORTED_FEATURE` | 12 | `arithmetic_bitwise` | `int.from_bytes(b'')` | `0` | `AttributeError: type object 'int' has no attribute 'from_bytes'` |
| `UNSUPPORTED_FEATURE` | 4 | `arithmetic_bitwise` | `0 .to_bytes(8)` | `b'\x00\x00\x00\x00\x00\x00\x00\x00'` | `AttributeError: 'int' object has no attribute 'to_bytes'` |
| `UNSUPPORTED_FEATURE` | 3 | `arithmetic_bitwise` | `(-1).to_bytes(1)` | `OverflowError: can't convert negative int to unsigned` | `AttributeError: 'int' object has no attribute 'to_bytes'` |
| `UNSUPPORTED_FEATURE` | 1 | `arithmetic_bitwise` | `False .to_bytes(0)` | `b''` | `AttributeError: 'bool' object has no attribute 'to_bytes'` |
