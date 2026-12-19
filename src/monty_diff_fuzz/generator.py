"""Deterministic seeded program generator and AST mutator for differential fuzzing."""

from __future__ import annotations

import ast
import copy
import random
from dataclasses import dataclass

FAMILIES: tuple[str, ...] = (
    "arithmetic_bitwise",
    "floats_special",
    "slicing_ranges",
    "containers_scoping",
    "strings_bytes_exceptions",
)


@dataclass(frozen=True, slots=True)
class GeneratedCase:
    """A single deterministically generated Python test snippet."""

    seed: int
    family: str
    code: str
    mutated: bool = False


# ---------------------------------------------------------------------------
# Value pools for high-signal edge cases
# ---------------------------------------------------------------------------

_EDGE_INTS: tuple[str, ...] = (
    "0",
    "1",
    "-1",
    "2",
    "-2",
    "3",
    "-3",
    "5",
    "-5",
    "7",
    "-7",
    "15",
    "-15",
    "25",
    "1250",
    "-1250",
    "True",
    "False",
    "(1 << 31) - 1",
    "-(1 << 31)",
    "(1 << 63) - 1",
    "-(1 << 63)",
    "-(1 << 63) - 1",
    "1 << 64",
    "-(1 << 64)",
    "10 ** 30",
    "-(10 ** 30)",
    "(1 << 128) - 1",
)

_SMALL_INTS: tuple[str, ...] = (
    "-7",
    "-3",
    "-2",
    "-1",
    "0",
    "1",
    "2",
    "3",
    "5",
    "7",
    "True",
    "False",
)

_EDGE_FLOATS: tuple[str, ...] = (
    "0.0",
    "-0.0",
    "1.0",
    "-1.0",
    "0.5",
    "-0.5",
    "1.5",
    "-1.5",
    "2.5",
    "-2.5",
    "3.5",
    "-3.5",
    "2.675",
    "0.1",
    "0.2",
    "0.3",
    "1e100",
    "-1e100",
    "1e308",
    "-1e308",
    "1e-308",
    "5e-324",
    "float('inf')",
    "float('-inf')",
    "float('nan')",
)

_SLICE_BOUNDS: tuple[str, ...] = (
    "",
    "-100",
    "-5",
    "-3",
    "-2",
    "-1",
    "0",
    "1",
    "2",
    "3",
    "5",
    "100",
)

_SLICE_STEPS: tuple[str, ...] = ("", "-3", "-2", "-1", "0", "1", "2", "3")

_EDGE_STRS: tuple[str, ...] = (
    "''",
    "' '",
    "'  '",
    "'abc'",
    "'a  b\\tc'",
    "'a\\nb\\r\\nc\\r'",
    "'hello world'",
    '"they\'re 1st"',
    "'ß'",
    "'café'",
    "'---abc---'",
    "'aaaa'",
    "'\\t1\\t22\\t333'",
    "'0042'",
    "'-42'",
    "'+42'",
)

_EDGE_NEEDLES: tuple[str, ...] = (
    "''",
    "' '",
    "'a'",
    "'b'",
    "'aa'",
    "'z'",
    "'-'",
    "'\\n'",
)


# ---------------------------------------------------------------------------
# Family 1: arithmetic, bitwise, bigint, floor-div, modulo, power
# ---------------------------------------------------------------------------


def _gen_arithmetic_bitwise(rng: random.Random) -> str:
    variant = rng.randrange(9)

    if variant == 0:
        a = rng.choice(_EDGE_INTS)
        b = rng.choice(_EDGE_INTS)
        op = rng.choice(["//", "%", "+", "-", "*"])
        return f"a = {a}\nb = {b}\na {op} b"

    if variant == 1:
        a = rng.choice(_EDGE_INTS)
        b = rng.choice(_EDGE_INTS)
        return f"a = {a}\nb = {b}\ndivmod(a, b)"

    if variant == 2:
        # 2-arg and 3-arg pow
        if rng.random() < 0.6:
            a = rng.choice(["-7", "-2", "-1", "0", "1", "2", "3", "5", "True", "False", "10 ** 20"])
            b = rng.choice(["-3", "-2", "-1", "0", "1", "2", "3", "5", "10"])
            m = rng.choice(["-7", "-5", "-1", "0", "1", "2", "5", "7", "13", "True"])
            return f"pow({a}, {b}, {m})"
        a = rng.choice(["-2", "-1", "0", "1", "2", "10", "True", "False"])
        b = rng.choice(["-2", "-1", "0", "0.5", "-0.5", "1", "2", "3", "65"])
        if rng.random() < 0.5:
            return f"pow({a}, {b})"
        return f"({a}) ** ({b})"

    if variant == 3:
        # Bitwise ops & bounded shifts
        a = rng.choice(_EDGE_INTS)
        op = rng.choice(["&", "|", "^", "<<", ">>"])
        if op in ("<<", ">>"):
            b = rng.choice(
                ["-2", "-1", "0", "1", "2", "7", "31", "63", "64", "129", "True", "False"]
            )
        else:
            b = rng.choice(_EDGE_INTS)
        return f"a = {a}\nb = {b}\na {op} b"

    if variant == 4:
        # Unary ops & bool/int type checks
        a = rng.choice(_EDGE_INTS)
        op = rng.choice(["~", "+", "-", "abs"])
        expr = "abs(a)" if op == "abs" else f"{op}a"
        return f"a = {a}\nr = {expr}\n(r, type(r).__name__)"

    if variant == 5:
        # Integer round with ndigits
        a = rng.choice(_EDGE_INTS)
        nd = rng.choice(["None", "-3", "-2", "-1", "0", "1", "2", "True", "False"])
        return f"a = {a}\nr = round(a, {nd})\n(r, type(r).__name__)"

    if variant == 6:
        # int() parsing edge cases
        s = rng.choice(
            [
                "'0'",
                "'-0'",
                "'1_000'",
                "'  -0x10  '",
                "'0b1010'",
                "'0o755'",
                "'  +42  '",
                "'1_2_3'",
                "'__1'",
                "'1__2'",
                "''",
                "'0x'",
                "'zz'",
                "'10'",
            ]
        )
        base = rng.choice([None, 0, 2, 8, 10, 16, 36, 1, 37])
        if base is None:
            return f"int({s})"
        return f"int({s}, {base})"

    if variant == 7:
        # Bigint / int methods
        a = rng.choice(["0", "1", "-1", "255", "-256", "-(1 << 63)", "1 << 64", "True", "False"])
        choice = rng.randrange(4)
        if choice == 0:
            return f"({a}).bit_length()"
        if choice == 1:
            return f"({a}).bit_count()"
        if choice == 2:
            length = rng.choice(["0", "1", "2", "8", "16"])
            order = rng.choice(["'big'", "'little'"])
            signed = rng.choice(["True", "False"])
            return f"({a}).to_bytes({length}, {order}, signed={signed})"
        raw = rng.choice(["b''", "b'\\x00'", "b'\\xff'", "b'\\x80\\x00'", "b'\\x01\\x02'"])
        order = rng.choice(["'big'", "'little'"])
        signed = rng.choice(["True", "False"])
        return f"int.from_bytes({raw}, {order}, signed={signed})"

    # variant 8: chained comparisons mixing int, bool, float, bigint
    vals = [
        rng.choice(["-1", "0", "-0.0", "0.0", "1", "True", "False", "1.0", "2", "1 << 64", "1e20"])
        for _ in range(3)
    ]
    op1 = rng.choice(["<", "<=", "==", "!=", ">", ">="])
    op2 = rng.choice(["<", "<=", "==", "!=", ">", ">="])
    return f"({vals[0]}) {op1} ({vals[1]}) {op2} ({vals[2]})"


# ---------------------------------------------------------------------------
# Family 2: float special values, precision, rounding, NaN in containers
# ---------------------------------------------------------------------------


def _gen_floats_special(rng: random.Random) -> str:
    variant = rng.randrange(9)

    if variant == 0:
        a = rng.choice(_EDGE_FLOATS)
        b = rng.choice(_EDGE_FLOATS)
        op = rng.choice(["+", "-", "*", "/", "//", "%", "**"])
        return f"a = {a}\nb = {b}\na {op} b"

    if variant == 1:
        a = rng.choice(_EDGE_FLOATS)
        b = rng.choice(_EDGE_FLOATS)
        return f"a = {a}\nb = {b}\ndivmod(a, b)"

    if variant == 2:
        a = rng.choice(_EDGE_FLOATS)
        nd = rng.choice(["None", "-300", "-2", "-1", "0", "1", "2", "15", "300"])
        if rng.random() < 0.35:
            return f"r = round({a})\n(r, type(r).__name__)"
        return f"r = round({a}, {nd})\n(r, type(r).__name__)"

    if variant == 3:
        # sum precision / signed zero / start value
        items_pool = [
            "[1e100, 1.0, -1e100]",
            "[1e100, 1.0, -1e100, 1e-100, 1e50, -1e50]",
            "[-0.0, -0.0]",
            "[0.0, -0.0]",
            "[-0.0, 0.0]",
            "[1.0, 1e-16, -1.0]",
            "[0.1] * 10",
            "[float('nan'), 1.0]",
            "[float('inf'), float('-inf')]",
            "[]",
        ]
        items = rng.choice(items_pool)
        if rng.random() < 0.5:
            return f"sum({items})"
        start = rng.choice(["0", "0.0", "-0.0", "1.5", "True"])
        return f"sum({items}, {start})"

    if variant == 4:
        # min / max with -0.0, 0.0, nan, ints
        xs = [
            rng.choice(["0.0", "-0.0", "0", "False", "1.0", "-1.0", "float('nan')", "float('inf')"])
            for _ in range(rng.randint(2, 4))
        ]
        fn = rng.choice(["min", "max"])
        return f"{fn}([{', '.join(xs)}])"

    if variant == 5:
        # NaN and -0.0 container identity vs equality semantics
        sub = rng.randrange(10)
        if sub == 0:
            return "[float('nan')] == [float('nan')]"
        if sub == 1:
            return "(float('nan'),) == (float('nan'),)"
        if sub == 2:
            return "x = float('nan')\n([x] == [x], x in [x], float('nan') in [x])"
        if sub == 3:
            return "float('nan') in [float('nan')]"
        if sub == 4:
            return "[float('nan')].count(float('nan'))"
        if sub == 5:
            return "x = float('nan')\n([x].count(x), [x].count(float('nan')))"
        if sub == 6:
            return "len({float('nan'), float('nan')})"
        if sub == 7:
            return "x = float('nan')\n({x: 1}[x], float('nan') in {x: 1})"
        if sub == 8:
            return "len({float('nan'): 1, float('nan'): 2})"
        return "{-0.0: 'a', 0.0: 'b'}" if rng.random() < 0.5 else "{0.0: 'a', -0.0: 'b'}"

    if variant == 6:
        # float comparisons and conversions
        a = rng.choice(_EDGE_FLOATS)
        b = rng.choice([*_EDGE_FLOATS, "0", "1", "-1", "10 ** 400", "-(10 ** 400)"])
        op = rng.choice(["==", "!=", "<", "<=", ">", ">="])
        return f"({a}) {op} ({b})"

    if variant == 7:
        # float methods
        a = rng.choice(_EDGE_FLOATS)
        method = rng.choice(["is_integer", "hex", "as_integer_ratio", "conjugate"])
        return f"({a}).{method}()"

    # variant 8: complex arithmetic and comparisons
    c1 = rng.choice(
        [
            "0j",
            "-0.0j",
            "1+2j",
            "-1-2j",
            "complex(0.0, -0.0)",
            "complex(float('nan'), 1.0)",
            "complex(float('inf'), 0.0)",
        ]
    )
    c2 = rng.choice(["0", "1", "1.0", "1+0j", "1+2j", "3-4j", "0j"])
    op = rng.choice(["+", "-", "*", "/", "==", "!="])
    return f"({c1}) {op} ({c2})"


# ---------------------------------------------------------------------------
# Family 3: slicing with negative steps, out-of-bounds, ranges
# ---------------------------------------------------------------------------


def _gen_slicing_ranges(rng: random.Random) -> str:
    variant = rng.randrange(7)

    if variant == 0:
        seq = rng.choice(["[0, 1, 2, 3, 4]", "(0, 1, 2, 3, 4)", "'abcde'", "b'abcde'", "[]", "''"])
        a = rng.choice(_SLICE_BOUNDS)
        b = rng.choice(_SLICE_BOUNDS)
        c = rng.choice(_SLICE_STEPS)
        sl = f"{a}:{b}:{c}" if c != "" else f"{a}:{b}"
        return f"seq = {seq}\nseq[{sl}]"

    if variant == 1:
        # Slice assignment on mutable list
        a = rng.choice(["", "-5", "-2", "-1", "0", "1", "2", "4", "10"])
        b = rng.choice(["", "-5", "-2", "-1", "0", "1", "2", "4", "10"])
        c = rng.choice(["", "-2", "-1", "1", "2"])
        sl = f"{a}:{b}:{c}" if c != "" else f"{a}:{b}"
        repl = rng.choice(["[]", "[99]", "[99, 88]", "[99, 88, 77]", "(7, 8)"])
        return f"xs = [0, 1, 2, 3, 4]\nxs[{sl}] = {repl}\nxs"

    if variant == 2:
        # Slice deletion on mutable list
        a = rng.choice(["", "-5", "-2", "-1", "0", "1", "2", "4", "10"])
        b = rng.choice(["", "-5", "-2", "-1", "0", "1", "2", "4", "10"])
        c = rng.choice(["", "-2", "-1", "1", "2"])
        sl = f"{a}:{b}:{c}" if c != "" else f"{a}:{b}"
        return f"xs = [0, 1, 2, 3, 4]\ndel xs[{sl}]\nxs"

    if variant == 3:
        # range slicing & attributes
        start = rng.choice(["-10", "-5", "0", "2", "10"])
        stop = rng.choice(["-10", "-1", "0", "5", "10", "20"])
        step = rng.choice(["-3", "-2", "-1", "0", "1", "2", "3"])
        a = rng.choice(_SLICE_BOUNDS)
        b = rng.choice(_SLICE_BOUNDS)
        c = rng.choice(["", "-2", "-1", "1", "2"])
        sl = f"{a}:{b}:{c}" if c != "" else f"{a}:{b}"
        if rng.random() < 0.8:
            return f"r = range({start}, {stop}, {step})[{sl}]\n(list(r), len(r), bool(r))"
        return f"r = range({start}, {stop}, {step})[{sl}]\n(r.start, r.stop, r.step)"

    if variant == 4:
        # range equality, containment, indexing, reversed
        r1 = (
            rng.choice(["-5", "0", "1", "5"]),
            rng.choice(["-5", "0", "5", "10"]),
            rng.choice(["-2", "-1", "1", "2", "3"]),
        )
        r2 = (
            rng.choice(["-5", "0", "1", "5"]),
            rng.choice(["-5", "0", "5", "11"]),
            rng.choice(["-2", "-1", "1", "2", "3"]),
        )
        probe = rng.choice(["-5", "-1", "0", "1", "2", "4", "True", "False", "2.0", "'a'"])
        return (
            f"r1 = range({r1[0]}, {r1[1]}, {r1[2]})\n"
            f"r2 = range({r2[0]}, {r2[1]}, {r2[2]})\n"
            f"(r1 == r2, {probe} in r1, list(reversed(r1)))"
        )

    if variant == 5:
        # Large range bounds (no materialization into list)
        start = rng.choice(["0", "-10**18", "10**18"])
        stop = rng.choice(["10**20", "-10**20", "10**18 + 7"])
        step = rng.choice(["1", "3", "-1", "-7", "10**15"])
        idx = rng.choice(["0", "1", "-1", "5"])
        return (
            f"r = range({start}, {stop}, {step})\n"
            f"(len(r), bool(r), r[{idx}] if len(r) > 5 else None)"
        )

    # variant 6: slice.indices
    a = rng.choice(["None", "-10", "-1", "0", "2", "10"])
    b = rng.choice(["None", "-10", "-1", "0", "2", "10"])
    c = rng.choice(["None", "-2", "-1", "0", "1", "2"])
    n = rng.choice(["-1", "0", "3", "5"])
    return f"slice({a}, {b}, {c}).indices({n})"


# ---------------------------------------------------------------------------
# Family 4: comprehensions, closures, unpacking, mutable defaults, dict/set
# ---------------------------------------------------------------------------


def _gen_containers_scoping(rng: random.Random) -> str:
    variant = rng.randrange(10)

    if variant == 0:
        # Comprehension variable isolation + walrus leak
        sub = rng.randrange(3)
        if sub == 0:
            return "x = 'outer'\nres = [x * 2 for x in range(4) if x % 2 == 1]\n(res, x)"
        if sub == 1:
            return "last = -1\nres = [last := i * i for i in range(4)]\n(res, last)"
        return "res = [(i, j) for i in range(3) for j in range(i) if (i + j) % 2 == 1]\nres"

    if variant == 1:
        # Closures, late binding, and nonlocal mutation
        sub = rng.randrange(3)
        if sub == 0:
            return "fns = [lambda: i for i in range(4)]\n[f() for f in fns]"
        if sub == 1:
            return (
                "def make_counter(start):\n"
                "    n = start\n"
                "    def step(k=1):\n"
                "        nonlocal n\n"
                "        n += k\n"
                "        return n\n"
                "    return step\n"
                "c = make_counter(10)\n"
                "[c(), c(3), c(-2)]"
            )
        return (
            "def outer(x):\n"
            "    def mid(y):\n"
            "        def inner(z):\n"
            "            return (x, y, z)\n"
            "        return inner\n"
            "    return mid\n"
            "outer(1)(2)(3)"
        )

    if variant == 2:
        # Mutable default arguments & keyword/positional-only parameters
        sub = rng.randrange(2)
        if sub == 0:
            return (
                "def acc(v, box=[]):\n"
                "    box.append(v)\n"
                "    return list(box)\n"
                "(acc(1), acc(2), acc(3, []), acc(4))"
            )
        return (
            "def f(a, b=2, /, c=3, *, d=4, **kw):\n"
            "    return (a, b, c, d, sorted(kw.items()))\n"
            "f(1, 20, d=40, z=9, a=100)"
        )

    if variant == 3:
        # Starred unpacking & nested unpacking
        seq = rng.choice(["[1, 2, 3, 4]", "(1, 2)", "[1]", "[]", "'abcd'", "range(5)"])
        pat = rng.choice(
            [
                "a, *b, c",
                "*a, b",
                "a, *b",
                "a, b, *c",
                "a, b",
            ]
        )
        return f"{pat} = {seq}\n" + ("(a, b, c)" if "c" in pat else "(a, b)")

    if variant == 4:
        # Dict key equivalence (1 / True / 1.0, 0 / False / -0.0) and insertion order
        pairs = rng.sample(
            [
                ("1", "'int'"),
                ("True", "'bool'"),
                ("1.0", "'float'"),
                ("0", "'zero'"),
                ("False", "'false'"),
                ("-0.0", "'negzero'"),
                ("0.0", "'poszero'"),
            ],
            k=rng.randint(3, 5),
        )
        lit = ", ".join(f"{k}: {v}" for k, v in pairs)
        return f"d = {{{lit}}}\n[(k, type(k).__name__, v) for k, v in d.items()]"

    if variant == 5:
        # Dict merge, pop, setdefault, dict view set operations
        op = rng.choice(["merge", "views", "setdefault", "pop_order"])
        if op == "merge":
            return (
                "d1 = {'a': 1, 'b': 2}\n"
                "d2 = {'b': 20, 'c': 3}\n"
                "d3 = d1 | d2\n"
                "d1 |= [('c', 30), ('a', 10)]\n"
                "(list(d3.items()), list(d1.items()))"
            )
        if op == "views":
            return (
                "d1 = {'a': 1, 'b': 2, 'c': 3}\n"
                "d2 = {'b': 20, 'd': 4}\n"
                "(sorted(d1.keys() & d2.keys()), sorted(d1.keys() - d2.keys()), sorted(d1.keys() ^ d2.keys()))"
            )
        if op == "setdefault":
            return (
                "d = {'a': None}\n"
                "r1 = d.setdefault('a', 1)\n"
                "r2 = d.setdefault('b', 2)\n"
                "(r1, r2, list(d.items()))"
            )
        return (
            "d = {'a': 1, 'b': 2, 'c': 3}\nx = d.pop('b')\ny = d.popitem()\n(x, y, list(d.items()))"
        )

    if variant == 6:
        # Set / frozenset operations and return types
        a = rng.choice(["{1, 2, 3}", "frozenset([1, 2, 3])", "{True, 2}", "set()", "frozenset()"])
        b = rng.choice(["{2, 3, 4}", "frozenset([2, 3, 4])", "{1.0, 4}", "{1, 2, 3}"])
        op = rng.choice(["|", "&", "-", "^", "==", "<", "<=", ">", ">="])
        return f"a = {a}\nb = {b}\nr = a {op} b\n(r, type(r).__name__)"

    if variant == 7:
        # Sorting stability & key functions
        reverse = rng.choice(["True", "False"])
        return (
            "items = [('b', 2), ('a', 1), ('b', 1), ('a', 2), ('c', 0)]\n"
            f"sorted(items, key=lambda t: t[0], reverse={reverse})"
        )

    if variant == 8:
        # zip strict / enumerate / all / any
        sub = rng.randrange(3)
        if sub == 0:
            return "list(zip([1, 2], ['a', 'b', 'c'], strict=True))"
        if sub == 1:
            return "list(enumerate(['x', 'y', 'z'], start=-2))"
        return "(all([]), any([]), all([1, True, 'a']), any([0, False, '', None]))"

    # variant 9: classes, dunder methods, match/case, generator expressions
    sub = rng.randrange(4)
    if sub == 0:
        return (
            "class Box:\n"
            "    def __init__(self, v):\n"
            "        self.v = v\n"
            "    def __eq__(self, other):\n"
            "        return self.v == other\n"
            "    def __bool__(self):\n"
            "        return self.v > 0\n"
            "(Box(1) == 1, Box(1) != 1, bool(Box(0)), bool(Box(2)))"
        )
    if sub == 1:
        return (
            "class Num:\n"
            "    def __init__(self, v):\n"
            "        self.v = v\n"
            "    def __add__(self, other):\n"
            "        if isinstance(other, Num):\n"
            "            return Num(self.v + other.v)\n"
            "        return NotImplemented\n"
            "    def __radd__(self, other):\n"
            "        return Num(other + self.v)\n"
            "(10 + Num(5)).v"
        )
    if sub == 2:
        return (
            "def classify(x):\n"
            "    match x:\n"
            "        case [a, *mid, b] if a < b:\n"
            "            return ('inc', a, mid, b)\n"
            "        case {'k': v, **rest}:\n"
            "            return ('map', v, sorted(rest.items()))\n"
            "        case _:\n"
            "            return ('other', x)\n"
            "(classify([1, 2, 3, 4]), classify({'k': 9, 'b': 2, 'a': 1}), classify(0))"
        )
    return "sum(x * x for x in range(6) if x % 2 == 1)"


# ---------------------------------------------------------------------------
# Family 5: strings, bytes, formatting, exceptions, evaluation order
# ---------------------------------------------------------------------------


def _gen_strings_bytes_exceptions(rng: random.Random) -> str:
    variant = rng.randrange(9)

    if variant == 0:
        # str.replace / split / rsplit / partition / count / find
        s = rng.choice(_EDGE_STRS)
        needle = rng.choice(_EDGE_NEEDLES)
        method = rng.choice(
            ["replace", "split", "rsplit", "partition", "rpartition", "count", "find", "rfind"]
        )
        if method == "replace":
            count = rng.choice(["-2", "-1", "0", "1", "2", "10"])
            return f"({s}).replace({needle}, 'X', {count})"
        if method in ("split", "rsplit"):
            if rng.random() < 0.4:
                maxsplit = rng.choice(["-1", "0", "1", "2"])
                return f"({s}).{method}(None, {maxsplit})"
            maxsplit = rng.choice(["-1", "0", "1", "2"])
            return f"({s}).{method}({needle}, {maxsplit})"
        if method in ("partition", "rpartition"):
            return f"({s}).{method}({needle})"
        if rng.random() < 0.5:
            start = rng.choice(["-10", "-1", "0", "1", "5", "20"])
            end = rng.choice(["None", "-1", "0", "2", "10"])
            return f"({s}).{method}({needle}, {start}, {end})"
        return f"({s}).{method}({needle})"

    if variant == 1:
        # str casing, padding, splitlines, strip, prefix/suffix
        s = rng.choice(_EDGE_STRS)
        choice = rng.randrange(6)
        if choice == 0:
            keep = rng.choice(["True", "False"])
            return f"({s}).splitlines({keep})"
        if choice == 1:
            return f"(({s}).title(), ({s}).capitalize(), ({s}).swapcase(), ({s}).casefold())"
        if choice == 2:
            w = rng.choice(["-1", "0", "3", "7"])
            return f"(({s}).center({w}, '*'), ({s}).ljust({w}, '*'), ({s}).rjust({w}, '*'), ({s}).zfill({w}))"
        if choice == 3:
            tab = rng.choice(["-1", "0", "2", "4"])
            return f"({s}).expandtabs({tab})"
        if choice == 4:
            return f"(({s}).removeprefix('a'), ({s}).removesuffix('c'), ({s}).strip(' -'))"
        return f"({s}).startswith(('a', 'h', ''), 0, 5)"

    if variant == 2:
        # bytes methods and edge cases
        sub = rng.randrange(5)
        if sub == 0:
            sep = rng.choice(["'-'", "b':'", "''"])
            bpg = rng.choice(["-2", "-1", "0", "1", "2"])
            return f"b'abcdef'.hex({sep}, {bpg})"
        if sub == 1:
            h = rng.choice(["'61 62 63'", "'6162'", "'0aFF'", "'zz'", "'123'"])
            return f"bytes.fromhex({h})"
        if sub == 2:
            arg = rng.choice(["0", "3", "-1", "[65, 66, 255]", "[256]", "[-1]"])
            return f"bytes({arg})"
        if sub == 3:
            return "(b'abc'[0], b'abc'[-1], b'abc'[0:1], b'abc'[::-1])"
        return "b'a\\nb\\r\\nc'.splitlines(True)"

    if variant == 3:
        # f-string format specifiers
        val = rng.choice(
            [
                "0",
                "-0.0",
                "0.0",
                "42",
                "-42",
                "True",
                "1234.5",
                "float('nan')",
                "float('inf')",
                "'hi'",
            ]
        )
        spec = rng.choice(
            [
                "g",
                "+g",
                " g",
                ".2f",
                "010.2f",
                "#x",
                "#08x",
                "b",
                "o",
                ",",
                "_",
                ".1%",
                "^6",
                "<6",
                ">6",
            ]
        )
        return f"x = {val}\nf'{{x:{spec}}}'"

    if variant == 4:
        # str.format and % formatting
        if rng.random() < 0.5:
            val = rng.choice(["True", "False", "-0.0", "0.0", "42", "-7", "'abc'"])
            fmt = rng.choice(["'%d'", "'%i'", "'%x'", "'%#x'", "'%06.2f'", "'%g'", "'%r'", "'%s'"])
            return f"{fmt} % ({val},)"
        return "'{0:+08.2f} {1!r} {k:>5}'.format(-0.0, 'hi', k=7)"

    if variant == 5:
        # try / except / else / finally control flow
        sub = rng.randrange(4)
        if sub == 0:
            return (
                "def f():\n"
                "    try:\n"
                "        return 'try'\n"
                "    finally:\n"
                "        return 'finally'\n"
                "f()"
            )
        if sub == 1:
            return (
                "def f():\n    try:\n        1 / 0\n    finally:\n        return 'swallowed'\nf()"
            )
        if sub == 2:
            return (
                "log = []\n"
                "try:\n"
                "    log.append('try')\n"
                "    x = {'a': 1}['b']\n"
                "except LookupError as e:\n"
                "    log.append(type(e).__name__)\n"
                "else:\n"
                "    log.append('else')\n"
                "finally:\n"
                "    log.append('finally')\n"
                "log"
            )
        return (
            "log = []\n"
            "for i in range(3):\n"
            "    try:\n"
            "        log.append(('t', i))\n"
            "        if i == 1:\n"
            "            raise ValueError('boom')\n"
            "    except ValueError:\n"
            "        log.append(('e', i))\n"
            "        continue\n"
            "    else:\n"
            "        log.append(('else', i))\n"
            "    finally:\n"
            "        log.append(('f', i))\n"
            "log"
        )

    if variant == 6:
        # Evaluation order via side-effect log
        sub = rng.randrange(4)
        header = "log = []\ndef tap(k, v):\n    log.append(k)\n    return v\n"
        if sub == 0:
            return header + "r = tap('l', 10) + tap('r', 20)\n(r, log)"
        if sub == 1:
            return header + "r = tap('a', 1) < tap('b', 0) < tap('c', 2)\n(r, log)"
        if sub == 2:
            return (
                header
                + "d = {tap('k1', 'x'): tap('v1', 1), tap('k2', 'x'): tap('v2', 2)}\n(d, log)"
            )
        return (
            header
            + "def f(a, b, c=0): return (a, b, c)\nr = f(tap('p1', 1), tap('p2', 2), c=tap('kw', 3))\n(r, log)"
        )

    if variant == 7:
        # Augmented assignment on mutable element inside immutable tuple
        return (
            "t = ([1, 2],)\n"
            "err = None\n"
            "try:\n"
            "    t[0] += [3]\n"
            "except Exception as e:\n"
            "    err = type(e).__name__\n"
            "(t, err)"
        )

    # variant 8: short-circuit and/or return values + chained assignment order
    if rng.random() < 0.5:
        a = rng.choice(["0", "1", "''", "'x'", "[]", "[1]", "None", "-0.0"])
        b = rng.choice(["0", "2", "''", "'y'", "False", "True"])
        op = rng.choice(["and", "or"])
        return f"({a}) {op} ({b})"
    return "xs = [0, 1, 2]\ni = 0\ni = xs[i] = 2\n(i, xs)"


_FAMILY_GENERATORS = {
    "arithmetic_bitwise": _gen_arithmetic_bitwise,
    "floats_special": _gen_floats_special,
    "slicing_ranges": _gen_slicing_ranges,
    "containers_scoping": _gen_containers_scoping,
    "strings_bytes_exceptions": _gen_strings_bytes_exceptions,
}


# ---------------------------------------------------------------------------
# Structured AST Mutator
# ---------------------------------------------------------------------------


class _ConstantMutator(ast.NodeTransformer):
    """Mutate a small random subset of constants to high-signal edge values."""

    def __init__(self, rng: random.Random) -> None:
        self._rng = rng
        self.mutated = False

    def visit_Constant(self, node: ast.Constant) -> ast.AST:
        if self.mutated or self._rng.random() > 0.35:
            return node
        val = node.value
        if isinstance(val, bool):
            self.mutated = True
            return ast.Constant(value=1 if val else 0)
        if isinstance(val, int) and val in (0, 1):
            self.mutated = True
            replacement = self._rng.choice(
                [
                    ast.Constant(value=bool(val)),
                    ast.UnaryOp(op=ast.USub(), operand=ast.Constant(value=0.0)),
                    ast.Constant(value=float(val)),
                ]
            )
            return replacement
        if isinstance(val, float) and val == 0.0:
            self.mutated = True
            return ast.UnaryOp(op=ast.USub(), operand=ast.Constant(value=0.0))
        return node


class _BinOpMutator(ast.NodeTransformer):
    """Mutate one binary or comparison operator to a neighboring edge operator."""

    def __init__(self, rng: random.Random) -> None:
        self._rng = rng
        self.mutated = False

    def visit_BinOp(self, node: ast.BinOp) -> ast.AST:
        self.generic_visit(node)
        if self.mutated or self._rng.random() > 0.45:
            return node
        swaps: dict[type[ast.operator], list[type[ast.operator]]] = {
            ast.FloorDiv: [ast.Mod, ast.Div],
            ast.Mod: [ast.FloorDiv],
            ast.Add: [ast.Sub],
            ast.Sub: [ast.Add],
            ast.LShift: [ast.RShift],
            ast.RShift: [ast.LShift],
            ast.BitAnd: [ast.BitOr, ast.BitXor],
            ast.BitOr: [ast.BitAnd, ast.BitXor],
        }
        candidates = swaps.get(type(node.op))
        if candidates:
            self.mutated = True
            node.op = self._rng.choice(candidates)()
        return node

    def visit_Compare(self, node: ast.Compare) -> ast.AST:
        self.generic_visit(node)
        if self.mutated or not node.ops or self._rng.random() > 0.45:
            return node
        op_pool: list[ast.cmpop] = [
            ast.Eq(),
            ast.NotEq(),
            ast.Lt(),
            ast.LtE(),
            ast.Gt(),
            ast.GtE(),
        ]
        if isinstance(node.ops[0], (ast.Eq, ast.NotEq, ast.Lt, ast.LtE, ast.Gt, ast.GtE)):
            self.mutated = True
            node.ops[0] = self._rng.choice(op_pool)
        return node


class ProgramMutator:
    """Applies deterministic AST-level and structural mutations to valid Python snippets."""

    def mutate(self, code: str, rng: random.Random) -> str:
        try:
            tree = ast.parse(code, mode="exec")
        except SyntaxError:
            return code

        strategy = rng.randrange(4)
        tree_copy = copy.deepcopy(tree)

        if strategy == 0:
            mut = _ConstantMutator(rng)
            new_tree = mut.visit(tree_copy)
            if mut.mutated:
                ast.fix_missing_locations(new_tree)
                return ast.unparse(new_tree)

        if strategy == 1:
            mut_op = _BinOpMutator(rng)
            new_tree = mut_op.visit(tree_copy)
            if mut_op.mutated:
                ast.fix_missing_locations(new_tree)
                return ast.unparse(new_tree)

        if strategy == 2 and tree_copy.body and isinstance(tree_copy.body[-1], ast.Expr):
            # Wrap trailing expression in a container equality / type probe
            last_expr = ast.unparse(tree_copy.body[-1].value)
            prefix = ast.unparse(ast.Module(body=tree_copy.body[:-1], type_ignores=[]))
            wrapper = rng.choice(
                [
                    f"__v = ({last_expr})\n([__v] == [__v], type(__v).__name__)",
                    f"__v = ({last_expr})\n(__v, bool(__v))",
                    f"__v = ({last_expr})\nrepr(__v)",
                ]
            )
            return f"{prefix}\n{wrapper}" if prefix else wrapper

        # Strategy 3: execute inside a local function scope (tests local vs module bytecode)
        if tree_copy.body and isinstance(tree_copy.body[-1], ast.Expr):
            body_stmts = list(tree_copy.body[:-1])
            ret_stmt = ast.Return(value=tree_copy.body[-1].value)
            fn_def = ast.FunctionDef(
                name="_fuzz_fn",
                args=ast.arguments(
                    posonlyargs=[],
                    args=[],
                    kwonlyargs=[],
                    kw_defaults=[],
                    defaults=[],
                ),
                body=[*body_stmts, ret_stmt],
                decorator_list=[],
            )
            call_expr = ast.Expr(
                value=ast.Call(
                    func=ast.Name(id="_fuzz_fn", ctx=ast.Load()),
                    args=[],
                    keywords=[],
                )
            )
            wrapped = ast.Module(body=[fn_def, call_expr], type_ignores=[])
            ast.fix_missing_locations(wrapped)
            return ast.unparse(wrapped)

        return code


class ProgramGenerator:
    """Deterministic seeded generator cycling across all semantic families."""

    def __init__(
        self,
        *,
        families: tuple[str, ...] = FAMILIES,
        mutation_rate: float = 0.25,
    ) -> None:
        for fam in families:
            if fam not in _FAMILY_GENERATORS:
                raise ValueError(f"Unknown generator family: {fam!r}")
        self.families = families
        self.mutation_rate = mutation_rate
        self._mutator = ProgramMutator()

    def generate(self, seed: int, *, family: str | None = None) -> GeneratedCase:
        rng = random.Random(seed)
        chosen_family = family if family is not None else self.families[seed % len(self.families)]
        code = _FAMILY_GENERATORS[chosen_family](rng)
        mutated = False
        if self.mutation_rate > 0.0 and rng.random() < self.mutation_rate:
            candidate = self._mutator.mutate(code, rng)
            if candidate != code:
                code = candidate
                mutated = True
        return GeneratedCase(seed=seed, family=chosen_family, code=code, mutated=mutated)
