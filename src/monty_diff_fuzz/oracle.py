"""Differential oracle executing Python snippets in CPython and pydantic-monty."""

from __future__ import annotations

import ast
import builtins
import io
import json
import math
import os
import queue
import re
import subprocess
import sys
import threading
import warnings
from contextlib import redirect_stdout, suppress
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any, Literal

from pydantic_monty import (
    CollectString,
    Monty,
    MontyConversionError,
    MontyCrashedError,
    MontyError,
    MontyRuntimeError,
    MontySyntaxError,
    MontyTypingError,
    ResourceLimits,
)

RESULT_VAR = "__monty_diff_result__"

# Builtins intentionally omitted or unimplemented in many restricted Python sandboxes.
UNSUPPORTED_BUILTIN_NAMES: frozenset[str] = frozenset(
    {
        "__import__",
        "aiter",
        "anext",
        "ascii",
        "breakpoint",
        "bytearray",
        "classmethod",
        "compile",
        "delattr",
        "dir",
        "eval",
        "exec",
        "format",
        "getattr",
        "globals",
        "hasattr",
        "help",
        "input",
        "locals",
        "memoryview",
        "object",
        "open",
        "property",
        "setattr",
        "staticmethod",
        "super",
        "vars",
    }
)

# Pure, side-effect-free builtins allowed inside the isolated CPython worker.
_EXCLUDED_CPYTHON_BUILTINS: frozenset[str] = frozenset(
    {
        "__import__",
        "breakpoint",
        "compile",
        "copyright",
        "credits",
        "eval",
        "exec",
        "exit",
        "help",
        "input",
        "license",
        "open",
        "quit",
    }
)

_NAME_ERROR_RE = re.compile(r"name '([^']+)' is not defined")
_MAX_CANONICAL_DEPTH = 32
_MAX_INT_DIGITS = 4000


class DivergenceKind(StrEnum):
    """Classification of CPython vs pydantic-monty execution comparison."""

    MATCH = "MATCH"
    VALUE_MISMATCH = "VALUE_MISMATCH"
    TYPE_MISMATCH = "TYPE_MISMATCH"
    EXCEPTION_MISMATCH = "EXCEPTION_MISMATCH"
    UNSUPPORTED_FEATURE = "UNSUPPORTED_FEATURE"
    INTERNAL_ERROR = "INTERNAL_ERROR"


@dataclass(frozen=True, slots=True)
class ExecutionOutcome:
    """Normalized execution result from either CPython or pydantic-monty."""

    kind: Literal[
        "ok",
        "exception",
        "syntax_error",
        "typing_error",
        "conversion_error",
        "timeout",
        "internal_error",
    ]
    value: dict[str, Any] | None = None
    exc_type: str | None = None
    message: str = ""
    stdout: str = ""

    def short_summary(self) -> str:
        """Compact, deterministic summary string suitable for deduplication and reports."""
        if self.kind == "ok":
            return f"ok:{format_canonical(self.value)}"
        if self.kind in ("exception", "syntax_error", "typing_error", "conversion_error"):
            return f"{self.kind}:{self.exc_type or 'Error'}"
        return f"{self.kind}:{self.exc_type or self.message[:60]}"

    def detailed_summary(self) -> str:
        """Human-readable outcome summary including exception message when present."""
        if self.kind == "ok":
            return format_canonical(self.value)
        if self.exc_type and self.message:
            return f"{self.exc_type}: {self.message}"
        if self.exc_type:
            return self.exc_type
        return f"{self.kind}: {self.message}" if self.message else self.kind


@dataclass(frozen=True, slots=True)
class DifferentialResult:
    """Full comparison result for a single snippet."""

    code: str
    cpython: ExecutionOutcome
    monty: ExecutionOutcome
    kind: DivergenceKind
    family: str = "custom"
    seed: int | None = None

    @property
    def is_divergence(self) -> bool:
        return self.kind != DivergenceKind.MATCH

    @property
    def is_semantic_bug(self) -> bool:
        return self.kind in (
            DivergenceKind.VALUE_MISMATCH,
            DivergenceKind.TYPE_MISMATCH,
            DivergenceKind.EXCEPTION_MISMATCH,
            DivergenceKind.INTERNAL_ERROR,
        )

    def signature(self) -> tuple[str, str, str]:
        """Deduplication key: (category, cpython_outcome, monty_outcome)."""
        return (
            self.kind.value,
            self.cpython.short_summary(),
            self.monty.short_summary(),
        )


def _canon_sort_key(item: dict[str, Any]) -> str:
    return json.dumps(item, sort_keys=True, separators=(",", ":"))


def canonicalize(
    value: Any,
    *,
    _depth: int = 0,
    _seen: frozenset[int] = frozenset(),
) -> dict[str, Any]:
    """Convert a Python value into a lossless, JSON-serializable canonical tree.

    Preserves exact type identity (`bool` vs `int`), IEEE 754 `-0.0` sign bits
    via `math.copysign`, `NaN`/`Inf` sentinels, dict insertion order, and
    recursive container types.
    """
    if _depth > _MAX_CANONICAL_DEPTH:
        return {"type": "max_depth", "orig_type": type(value).__name__}

    if value is None:
        return {"type": "NoneType", "value": None}
    if value is Ellipsis:
        return {"type": "ellipsis", "value": "..."}
    if isinstance(value, bool):
        return {"type": "bool", "value": value}
    if isinstance(value, int):
        try:
            text = str(value)
        except ValueError:
            text = f"<int bit_length={value.bit_length()}>"
        if len(text) > _MAX_INT_DIGITS:
            text = f"<int len={len(text)} prefix={text[:32]} suffix={text[-32:]}>"
        return {"type": "int", "value": text}
    if isinstance(value, float):
        if math.isnan(value):
            return {"type": "float", "special": "nan"}
        if math.isinf(value):
            return {"type": "float", "special": "+inf" if value > 0 else "-inf"}
        if value == 0.0:
            sign = "-" if math.copysign(1.0, value) < 0 else "+"
            return {"type": "float", "value": "0.0", "sign": sign}
        return {"type": "float", "value": repr(value)}
    if isinstance(value, complex):
        return {
            "type": "complex",
            "real": canonicalize(value.real, _depth=_depth + 1, _seen=_seen),
            "imag": canonicalize(value.imag, _depth=_depth + 1, _seen=_seen),
        }
    if isinstance(value, str):
        return {"type": "str", "value": value}
    if isinstance(value, bytes):
        return {"type": "bytes", "hex": value.hex()}
    if isinstance(value, bytearray):
        return {"type": "bytearray", "hex": value.hex()}

    obj_id = id(value)
    if obj_id in _seen:
        return {"type": "cycle", "orig_type": type(value).__name__}

    next_seen = _seen | {obj_id}

    if isinstance(value, list):
        return {
            "type": "list",
            "items": [canonicalize(x, _depth=_depth + 1, _seen=next_seen) for x in value],
        }
    if isinstance(value, tuple):
        return {
            "type": "tuple",
            "items": [canonicalize(x, _depth=_depth + 1, _seen=next_seen) for x in value],
        }
    if isinstance(value, dict):
        return {
            "type": "dict",
            "items": [
                [
                    canonicalize(k, _depth=_depth + 1, _seen=next_seen),
                    canonicalize(v, _depth=_depth + 1, _seen=next_seen),
                ]
                for k, v in value.items()
            ],
        }
    if isinstance(value, set):
        items = [canonicalize(x, _depth=_depth + 1, _seen=next_seen) for x in value]
        items.sort(key=_canon_sort_key)
        return {"type": "set", "items": items}
    if isinstance(value, frozenset):
        items = [canonicalize(x, _depth=_depth + 1, _seen=next_seen) for x in value]
        items.sort(key=_canon_sort_key)
        return {"type": "frozenset", "items": items}

    return {"type": type(value).__name__, "repr": repr(value)}


def format_canonical(node: dict[str, Any] | None) -> str:
    """Format a canonical value tree into a concise, readable Python-like string."""
    if node is None:
        return "None"
    t = node.get("type")
    if t == "NoneType":
        return "None"
    if t == "bool":
        return repr(node["value"])
    if t == "int":
        return str(node["value"])
    if t == "float":
        if "special" in node:
            return f"float('{node['special']}')"
        if node.get("sign") == "-":
            return "-0.0"
        return str(node["value"])
    if t == "complex":
        return f"complex({format_canonical(node['real'])}, {format_canonical(node['imag'])})"
    if t == "str":
        return repr(node["value"])
    if t in ("bytes", "bytearray"):
        raw = bytes.fromhex(node["hex"])
        return repr(raw) if t == "bytes" else f"bytearray({raw!r})"
    if t == "list":
        return "[" + ", ".join(format_canonical(x) for x in node["items"]) + "]"
    if t == "tuple":
        inner = ", ".join(format_canonical(x) for x in node["items"])
        if len(node["items"]) == 1:
            inner += ","
        return f"({inner})"
    if t == "dict":
        pairs = ", ".join(f"{format_canonical(k)}: {format_canonical(v)}" for k, v in node["items"])
        return "{" + pairs + "}"
    if t == "set":
        if not node["items"]:
            return "set()"
        return "{" + ", ".join(format_canonical(x) for x in node["items"]) + "}"
    if t == "frozenset":
        inner = ", ".join(format_canonical(x) for x in node["items"])
        return f"frozenset({{{inner}}})" if inner else "frozenset()"
    if t == "ellipsis":
        return "..."
    if "repr" in node:
        rep = str(node["repr"])
        if rep.startswith(f"{t}("):
            return rep
        return f"{t}({rep})"
    return json.dumps(node, sort_keys=True)


def compare_canonical(
    cpython_val: dict[str, Any] | None,
    monty_val: dict[str, Any] | None,
) -> Literal["match", "type_mismatch", "value_mismatch"]:
    """Compare two canonicalized values, distinguishing type vs value divergences."""
    if cpython_val is None and monty_val is None:
        return "match"
    if cpython_val is None or monty_val is None:
        return "type_mismatch"

    ct = cpython_val["type"]
    mt = monty_val["type"]

    # Monty's host boundary stringifies unconvertible builtin value objects like range/slice.
    if (
        ct in ("range", "slice")
        and mt == "str"
        and cpython_val.get("repr") == monty_val.get("value")
    ):
        return "match"

    if ct != mt:
        return "type_mismatch"

    if ct in ("list", "tuple"):
        c_items = cpython_val["items"]
        m_items = monty_val["items"]
        if len(c_items) != len(m_items):
            return "value_mismatch"
        saw_value_diff = False
        for c_item, m_item in zip(c_items, m_items, strict=True):
            cmp = compare_canonical(c_item, m_item)
            if cmp == "type_mismatch":
                return "type_mismatch"
            if cmp == "value_mismatch":
                saw_value_diff = True
        return "value_mismatch" if saw_value_diff else "match"

    if ct == "dict":
        c_items = cpython_val["items"]
        m_items = monty_val["items"]
        if len(c_items) != len(m_items):
            return "value_mismatch"
        saw_value_diff = False
        for (ck, cv), (mk, mv) in zip(c_items, m_items, strict=True):
            k_cmp = compare_canonical(ck, mk)
            if k_cmp == "type_mismatch":
                return "type_mismatch"
            v_cmp = compare_canonical(cv, mv)
            if v_cmp == "type_mismatch":
                return "type_mismatch"
            if k_cmp == "value_mismatch" or v_cmp == "value_mismatch":
                saw_value_diff = True
        return "value_mismatch" if saw_value_diff else "match"

    if ct in ("set", "frozenset"):
        if cpython_val == monty_val:
            return "match"
        c_types = sorted(item["type"] for item in cpython_val["items"])
        m_types = sorted(item["type"] for item in monty_val["items"])
        if len(c_types) == len(m_types) and c_types != m_types:
            return "type_mismatch"
        return "value_mismatch"

    if ct == "complex":
        r_cmp = compare_canonical(cpython_val["real"], monty_val["real"])
        i_cmp = compare_canonical(cpython_val["imag"], monty_val["imag"])
        if r_cmp == "match" and i_cmp == "match":
            return "match"
        return "value_mismatch"

    return "match" if cpython_val == monty_val else "value_mismatch"


def _is_unsupported_monty_error(outcome: ExecutionOutcome) -> bool:
    """Detect intentional sandbox omissions vs semantic bugs in implemented features."""
    msg_lower = outcome.message.lower()
    if outcome.kind == "conversion_error":
        return True
    if outcome.kind == "syntax_error":
        return any(
            token in msg_lower
            for token in ("not implemented", "not yet implemented", "not supported", "unsupported")
        )
    if outcome.kind == "exception":
        if outcome.exc_type == "NotImplementedError":
            return True
        if outcome.exc_type == "NameError":
            m = _NAME_ERROR_RE.search(outcome.message)
            if m and m.group(1) in UNSUPPORTED_BUILTIN_NAMES:
                return True
        if outcome.exc_type == "AttributeError" and "has no attribute" in msg_lower:
            return True
        if "not implemented" in msg_lower or "not yet supported" in msg_lower:
            return True
    return False


def classify_divergence(
    cpython: ExecutionOutcome,
    monty: ExecutionOutcome,
) -> DivergenceKind:
    """Classify the comparison between CPython and pydantic-monty outcomes."""
    if monty.kind == "internal_error" or cpython.kind == "internal_error":
        return DivergenceKind.INTERNAL_ERROR

    if cpython.kind == "timeout" and monty.kind == "timeout":
        return DivergenceKind.MATCH
    if cpython.kind == "timeout" or monty.kind == "timeout":
        return DivergenceKind.INTERNAL_ERROR

    if cpython.kind == "syntax_error" and monty.kind == "syntax_error":
        return DivergenceKind.MATCH
    if monty.kind == "syntax_error" and cpython.kind != "syntax_error":
        if _is_unsupported_monty_error(monty):
            return DivergenceKind.UNSUPPORTED_FEATURE
        return DivergenceKind.EXCEPTION_MISMATCH
    if cpython.kind == "syntax_error" and monty.kind != "syntax_error":
        return DivergenceKind.EXCEPTION_MISMATCH

    if monty.kind == "conversion_error":
        return DivergenceKind.UNSUPPORTED_FEATURE
    if monty.kind == "typing_error":
        return DivergenceKind.EXCEPTION_MISMATCH

    if cpython.kind == "ok" and monty.kind == "ok":
        cmp = compare_canonical(cpython.value, monty.value)
        if cmp == "match":
            return DivergenceKind.MATCH
        if cmp == "type_mismatch":
            return DivergenceKind.TYPE_MISMATCH
        return DivergenceKind.VALUE_MISMATCH

    if cpython.kind == "exception" and monty.kind == "exception":
        if cpython.exc_type == monty.exc_type:
            return DivergenceKind.MATCH
        if _is_unsupported_monty_error(monty):
            return DivergenceKind.UNSUPPORTED_FEATURE
        return DivergenceKind.EXCEPTION_MISMATCH

    if cpython.kind == "ok" and monty.kind == "exception":
        if _is_unsupported_monty_error(monty):
            return DivergenceKind.UNSUPPORTED_FEATURE
        return DivergenceKind.EXCEPTION_MISMATCH

    # cpython raised an exception, monty returned a value
    return DivergenceKind.EXCEPTION_MISMATCH


def _safe_builtins() -> dict[str, Any]:
    return {
        name: getattr(builtins, name)
        for name in dir(builtins)
        if name not in _EXCLUDED_CPYTHON_BUILTINS
    }


def run_cpython_in_process(code: str) -> ExecutionOutcome:
    """Execute a snippet in an isolated CPython namespace matching Monty REPL semantics.

    If the trailing statement is an expression, its evaluated value is returned.
    Otherwise `None` is returned.
    """
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            tree = ast.parse(code, mode="exec")
    except SyntaxError as exc:
        return ExecutionOutcome(
            kind="syntax_error",
            exc_type=type(exc).__name__,
            message=str(exc),
        )

    if tree.body and isinstance(tree.body[-1], ast.Expr):
        tree.body[-1] = ast.Assign(
            targets=[ast.Name(id=RESULT_VAR, ctx=ast.Store())],
            value=tree.body[-1].value,
        )
        ast.fix_missing_locations(tree)

    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            compiled = compile(tree, "<cpython>", "exec")
    except SyntaxError as exc:
        return ExecutionOutcome(
            kind="syntax_error",
            exc_type=type(exc).__name__,
            message=str(exc),
        )

    namespace: dict[str, Any] = {"__builtins__": _safe_builtins()}
    buf = io.StringIO()
    try:
        with redirect_stdout(buf):
            exec(compiled, namespace)
    except Exception as exc:
        return ExecutionOutcome(
            kind="exception",
            exc_type=type(exc).__name__,
            message=str(exc),
            stdout=buf.getvalue(),
        )

    result_val = namespace.get(RESULT_VAR)
    return ExecutionOutcome(
        kind="ok",
        value=canonicalize(result_val),
        stdout=buf.getvalue(),
    )


_WORKER_SCRIPT = """
import json, sys
from monty_diff_fuzz.oracle import run_cpython_in_process

sys.setrecursionlimit(max(int(sys.argv[1]), 100))
out = sys.stdout
for raw in sys.stdin:
    code = json.loads(raw)
    if code is None:
        break
    outcome = run_cpython_in_process(code)
    out.write(json.dumps({
        "kind": outcome.kind,
        "value": outcome.value,
        "exc_type": outcome.exc_type,
        "message": outcome.message,
        "stdout": outcome.stdout,
    }) + "\\n")
    out.flush()
"""


class _CPythonWorker:
    """Managed persistent CPython subprocess enforcing hard wall-clock timeouts."""

    def __init__(self, timeout_secs: float = 0.5, recursion_limit: int = 250) -> None:
        self._timeout_secs = timeout_secs
        self._recursion_limit = recursion_limit
        self._proc: subprocess.Popen[str] | None = None
        self._queue: queue.Queue[str | None] = queue.Queue()
        self._reader: threading.Thread | None = None

    def _reader_loop(self, proc: subprocess.Popen[str], q: queue.Queue[str | None]) -> None:
        assert proc.stdout is not None
        try:
            for line in proc.stdout:
                q.put(line)
        finally:
            q.put(None)

    def start(self) -> None:
        if self._proc is not None and self._proc.poll() is None:
            return
        env = os.environ.copy()
        pkg_root = str(Path(__file__).resolve().parent.parent)
        existing_pp = env.get("PYTHONPATH", "")
        if pkg_root not in existing_pp.split(os.pathsep):
            env["PYTHONPATH"] = f"{pkg_root}{os.pathsep}{existing_pp}" if existing_pp else pkg_root
        proc = subprocess.Popen(
            [sys.executable, "-u", "-c", _WORKER_SCRIPT, str(self._recursion_limit)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            bufsize=1,
            env=env,
        )
        q: queue.Queue[str | None] = queue.Queue()
        reader = threading.Thread(target=self._reader_loop, args=(proc, q), daemon=True)
        reader.start()
        self._proc = proc
        self._queue = q
        self._reader = reader

    def close(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is None:
            return
        if proc.stdin is not None:
            try:
                proc.stdin.write("null\n")
                proc.stdin.flush()
                proc.stdin.close()
            except Exception:
                pass
        try:
            proc.wait(timeout=0.5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=0.5)

    def _restart(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is not None and proc.poll() is None:
            proc.kill()
            with suppress(subprocess.TimeoutExpired):
                proc.wait(timeout=0.5)
        self.start()

    def run(self, code: str) -> ExecutionOutcome:
        if self._proc is None or self._proc.poll() is not None:
            self.start()
        assert self._proc is not None and self._proc.stdin is not None
        try:
            self._proc.stdin.write(json.dumps(code) + "\n")
            self._proc.stdin.flush()
            try:
                line = self._queue.get(timeout=self._timeout_secs)
            except queue.Empty:
                self._restart()
                return ExecutionOutcome(
                    kind="timeout",
                    exc_type="TimeoutError",
                    message=f"CPython execution exceeded {self._timeout_secs:.2f}s",
                )
            if line is None:
                self._restart()
                return ExecutionOutcome(
                    kind="internal_error",
                    exc_type="EOFError",
                    message="CPython worker terminated unexpectedly",
                )
            data = json.loads(line)
        except Exception as exc:
            self._restart()
            return ExecutionOutcome(
                kind="internal_error",
                exc_type=type(exc).__name__,
                message=str(exc),
            )
        return ExecutionOutcome(
            kind=data["kind"],
            value=data["value"],
            exc_type=data["exc_type"],
            message=data["message"],
            stdout=data["stdout"],
        )


class DifferentialOracle:
    """Context-managed differential runner comparing CPython and pydantic-monty."""

    def __init__(
        self,
        *,
        timeout_secs: float = 0.5,
        max_memory_bytes: int = 32 * 1024 * 1024,
        max_recursion_depth: int = 200,
        type_check: bool = False,
        isolate_cpython_process: bool = True,
    ) -> None:
        self.timeout_secs = timeout_secs
        self.max_memory_bytes = max_memory_bytes
        self.max_recursion_depth = max_recursion_depth
        self.type_check = type_check
        self.isolate_cpython_process = isolate_cpython_process
        self._pool: Monty | None = None
        self._cpython_worker: _CPythonWorker | None = None

    def __enter__(self) -> DifferentialOracle:
        self._pool = Monty(
            min_processes=1,
            max_processes=1,
            request_timeout=max(self.timeout_secs + 1.0, 1.5),
            max_checkouts_per_worker=1000,
        )
        self._pool.__enter__()
        try:
            if self.isolate_cpython_process:
                self._cpython_worker = _CPythonWorker(
                    timeout_secs=self.timeout_secs,
                    recursion_limit=self.max_recursion_depth + 50,
                )
                self._cpython_worker.start()
        except BaseException as exc:
            self._cpython_worker = None
            self._pool.__exit__(type(exc), exc, exc.__traceback__)
            self._pool = None
            raise
        return self

    def __exit__(self, *args: object) -> None:
        if self._cpython_worker is not None:
            self._cpython_worker.close()
            self._cpython_worker = None
        if self._pool is not None:
            self._pool.__exit__(*args)
            self._pool = None

    def run_cpython(self, code: str) -> ExecutionOutcome:
        if self._cpython_worker is not None:
            return self._cpython_worker.run(code)
        return run_cpython_in_process(code)

    def run_monty(self, code: str) -> ExecutionOutcome:
        if self._pool is None:
            raise RuntimeError("DifferentialOracle must be used inside a `with` block")

        limits: ResourceLimits = {
            "max_feed_duration_secs": self.timeout_secs,
            "max_memory": self.max_memory_bytes,
            "max_recursion_depth": self.max_recursion_depth,
        }
        collector = CollectString()
        try:
            with self._pool.checkout(
                limits=limits,
                type_check=self.type_check,
                assert_message_annotations=False,
            ) as session:
                value = session.feed_run(code, print_callback=collector)
        except MontySyntaxError as exc:
            inner = exc.exception()
            return ExecutionOutcome(
                kind="syntax_error",
                exc_type=type(inner).__name__,
                message=str(inner),
                stdout=collector.output,
            )
        except MontyTypingError as exc:
            return ExecutionOutcome(
                kind="typing_error",
                exc_type="MontyTypingError",
                message=exc.display(),
                stdout=collector.output,
            )
        except MontyConversionError as exc:
            return ExecutionOutcome(
                kind="conversion_error",
                exc_type="MontyConversionError",
                message=str(exc),
                stdout=collector.output,
            )
        except MontyRuntimeError as exc:
            inner = exc.exception()
            exc_name = type(inner).__name__
            if exc_name == "TimeoutError":
                return ExecutionOutcome(
                    kind="timeout",
                    exc_type="TimeoutError",
                    message=str(inner),
                    stdout=collector.output,
                )
            return ExecutionOutcome(
                kind="exception",
                exc_type=exc_name,
                message=str(inner),
                stdout=collector.output,
            )
        except MontyCrashedError as exc:
            if exc.timed_out:
                return ExecutionOutcome(
                    kind="timeout",
                    exc_type="TimeoutError",
                    message=str(exc),
                    stdout=collector.output,
                )
            return ExecutionOutcome(
                kind="internal_error",
                exc_type="MontyCrashedError",
                message=str(exc),
                stdout=collector.output,
            )
        except MontyError as exc:
            return ExecutionOutcome(
                kind="internal_error",
                exc_type=type(exc).__name__,
                message=str(exc),
                stdout=collector.output,
            )
        except Exception as exc:
            return ExecutionOutcome(
                kind="internal_error",
                exc_type=type(exc).__name__,
                message=str(exc),
                stdout=collector.output,
            )

        return ExecutionOutcome(
            kind="ok",
            value=canonicalize(value),
            stdout=collector.output,
        )

    def evaluate(
        self,
        code: str,
        *,
        family: str = "custom",
        seed: int | None = None,
    ) -> DifferentialResult:
        cpython_out = self.run_cpython(code)
        monty_out = self.run_monty(code)
        kind = classify_divergence(cpython_out, monty_out)
        return DifferentialResult(
            code=code,
            cpython=cpython_out,
            monty=monty_out,
            kind=kind,
            family=family,
            seed=seed,
        )
