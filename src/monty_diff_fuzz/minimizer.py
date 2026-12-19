"""Automatic delta minimizer for shrinking diverging Python snippets."""

from __future__ import annotations

import ast
import copy
from dataclasses import dataclass

from monty_diff_fuzz.oracle import DifferentialOracle, DifferentialResult, DivergenceKind


@dataclass(frozen=True, slots=True)
class MinimizationResult:
    """Result of shrinking a diverging snippet to a minimal reproducer."""

    original_code: str
    minimized_code: str
    result: DifferentialResult
    evaluations: int
    original_lines: int
    minimized_lines: int


def _same_divergence(target: DifferentialResult, candidate: DifferentialResult) -> bool:
    """Check whether `candidate` preserves the exact divergence class of `target`."""
    if candidate.kind != target.kind:
        return False
    if target.cpython.kind != candidate.cpython.kind:
        return False
    if target.monty.kind != candidate.monty.kind:
        return False
    if target.cpython.exc_type != candidate.cpython.exc_type:
        return False
    return target.monty.exc_type == candidate.monty.exc_type


def _unparse_compact(node: ast.AST) -> str:
    """Unparse an AST without redundant blank lines between methods or blocks."""
    raw = ast.unparse(node)
    return "\n".join(line for line in raw.splitlines() if line.strip())


def _is_smaller(candidate: str, current: str) -> bool:
    cand_lines = len([line for line in candidate.splitlines() if line.strip()])
    curr_lines = len([line for line in current.splitlines() if line.strip()])
    if cand_lines != curr_lines:
        return cand_lines < curr_lines
    return len(candidate) < len(current)


def _try_unwrap_wrapper_function(tree: ast.Module) -> str | None:
    """Unwrap `def f(): ... return expr; f()` back to top-level statements."""
    if len(tree.body) != 2:
        return None
    first, second = tree.body
    if not isinstance(first, ast.FunctionDef) or not isinstance(second, ast.Expr):
        return None
    if not isinstance(second.value, ast.Call) or not isinstance(second.value.func, ast.Name):
        return None
    if second.value.func.id != first.name or second.value.args or second.value.keywords:
        return None
    if first.args.args or first.args.posonlyargs or first.args.kwonlyargs:
        return None
    if not first.body:
        return None
    new_body: list[ast.stmt] = []
    for stmt in first.body[:-1]:
        if isinstance(stmt, ast.Return):
            return None
        new_body.append(stmt)
    last = first.body[-1]
    if isinstance(last, ast.Return):
        if last.value is not None:
            new_body.append(ast.Expr(value=last.value))
    else:
        new_body.append(last)
    unwrapped = ast.Module(body=new_body, type_ignores=[])
    ast.fix_missing_locations(unwrapped)
    return _unparse_compact(unwrapped)


class _NameInliner(ast.NodeTransformer):
    """Replace load references to a single variable name with a copied RHS expression."""

    def __init__(self, var_name: str, rhs: ast.expr) -> None:
        self._var_name = var_name
        self._rhs = rhs

    def visit_Name(self, node: ast.Name) -> ast.AST:
        if node.id == self._var_name and isinstance(node.ctx, ast.Load):
            return copy.deepcopy(self._rhs)
        return node


class _NodeReplacer(ast.NodeTransformer):
    """Replace one exact AST node object by identity."""

    def __init__(self, target: ast.AST, replacement: ast.AST) -> None:
        self._target = target
        self._replacement = replacement

    def visit(self, cur: ast.AST) -> ast.AST:
        if cur is self._target:
            return self._replacement
        return super().visit(cur)


def _generate_inline_candidates(tree: ast.Module) -> list[str]:
    """Generate candidates by inlining single-assignment simple variables."""
    candidates: list[str] = []
    for idx, stmt in enumerate(tree.body[:-1]):
        if (
            not isinstance(stmt, ast.Assign)
            or len(stmt.targets) != 1
            or not isinstance(stmt.targets[0], ast.Name)
        ):
            continue
        var_name = stmt.targets[0].id
        rhs = stmt.value

        # Count stores and loads in the rest of the module
        stores = 0
        loads = 0
        for later in tree.body[idx + 1 :]:
            for node in ast.walk(later):
                if isinstance(node, ast.Name) and node.id == var_name:
                    if isinstance(node.ctx, ast.Load):
                        loads += 1
                    else:
                        stores += 1
        if stores > 0 or loads == 0 or loads > 2:
            continue

        new_tree = copy.deepcopy(tree)
        del new_tree.body[idx]
        new_tree = _NameInliner(var_name, rhs).visit(new_tree)
        ast.fix_missing_locations(new_tree)
        candidates.append(_unparse_compact(new_tree))
    return candidates


def _generate_statement_deletions(tree: ast.Module) -> list[str]:
    """Generate candidates by deleting individual statements or ddmin chunks."""
    n = len(tree.body)
    if n <= 1:
        return []
    candidates: list[str] = []

    # Try keeping only the final statement first (fastest big drop)
    last_only = ast.Module(body=[copy.deepcopy(tree.body[-1])], type_ignores=[])
    ast.fix_missing_locations(last_only)
    candidates.append(_unparse_compact(last_only))

    # Try deleting halves for longer snippets
    if n >= 4:
        mid = n // 2
        for start, end in ((0, mid), (mid, n)):
            body = [copy.deepcopy(s) for i, s in enumerate(tree.body) if not (start <= i < end)]
            if body:
                m = ast.Module(body=body, type_ignores=[])
                ast.fix_missing_locations(m)
                candidates.append(_unparse_compact(m))

    # Try deleting each single statement
    for i in range(n):
        body = [copy.deepcopy(s) for j, s in enumerate(tree.body) if j != i]
        if body:
            m = ast.Module(body=body, type_ignores=[])
            ast.fix_missing_locations(m)
            candidates.append(_unparse_compact(m))
    return candidates


def _generate_trailing_projections(tree: ast.Module) -> list[str]:
    """If the trailing statement is an assignment or composite expr, simplify it."""
    if not tree.body:
        return []
    last = tree.body[-1]
    prefix = tree.body[:-1]

    if isinstance(last, ast.Assign):
        mod = ast.Module(
            body=[*(copy.deepcopy(s) for s in prefix), ast.Expr(value=copy.deepcopy(last.value))],
            type_ignores=[],
        )
        ast.fix_missing_locations(mod)
        return [_unparse_compact(mod)]

    if not isinstance(last, ast.Expr):
        return []
    expr = last.value
    sub_exprs: list[ast.expr] = []

    if isinstance(expr, (ast.Tuple, ast.List)):
        sub_exprs.extend(expr.elts)
    elif isinstance(expr, ast.BinOp):
        sub_exprs.extend([expr.left, expr.right])
    elif isinstance(expr, ast.BoolOp):
        sub_exprs.extend(expr.values)
    elif isinstance(expr, ast.IfExp):
        sub_exprs.extend([expr.body, expr.orelse, expr.test])
    elif isinstance(expr, ast.Call):
        sub_exprs.extend(expr.args)
        if isinstance(expr.func, ast.Attribute):
            sub_exprs.append(expr.func.value)

    candidates: list[str] = []
    for sub in sub_exprs:
        mod = ast.Module(
            body=[*(copy.deepcopy(s) for s in prefix), ast.Expr(value=copy.deepcopy(sub))],
            type_ignores=[],
        )
        ast.fix_missing_locations(mod)
        candidates.append(_unparse_compact(mod))
    return candidates


def _generate_ast_shrinking_candidates(tree: ast.Module) -> list[str]:
    """Generate targeted AST sub-expression simplifications."""
    candidates: list[str] = []

    # Collect target nodes by path index using AST traversal
    nodes: list[ast.AST] = list(ast.walk(tree))
    for target_idx, node in enumerate(nodes):
        replacements: list[ast.AST] = []

        if isinstance(node, (ast.List, ast.Tuple, ast.Set)) and len(node.elts) > 1:
            for drop_i in range(len(node.elts)):
                new_elts = [copy.deepcopy(e) for j, e in enumerate(node.elts) if j != drop_i]
                if isinstance(node, ast.List):
                    replacements.append(ast.List(elts=new_elts, ctx=ast.Load()))
                elif isinstance(node, ast.Tuple):
                    replacements.append(ast.Tuple(elts=new_elts, ctx=ast.Load()))
                elif new_elts:
                    replacements.append(ast.Set(elts=new_elts))

        elif isinstance(node, ast.Dict) and len(node.keys) > 1:
            for drop_i in range(len(node.keys)):
                new_keys = [copy.deepcopy(k) for j, k in enumerate(node.keys) if j != drop_i]
                new_vals = [copy.deepcopy(v) for j, v in enumerate(node.values) if j != drop_i]
                replacements.append(ast.Dict(keys=new_keys, values=new_vals))

        elif isinstance(node, ast.ClassDef) and len(node.body) > 1:
            for drop_m in range(len(node.body)):
                new_cls = copy.deepcopy(node)
                del new_cls.body[drop_m]
                replacements.append(new_cls)

        elif isinstance(node, ast.FunctionDef):
            # Try simplifying unused keyword-only / regular parameters or body
            if node.args.kwonlyargs:
                new_fn = copy.deepcopy(node)
                new_fn.args.kwonlyargs = new_fn.args.kwonlyargs[:-1]
                new_fn.args.kw_defaults = new_fn.args.kw_defaults[:-1]
                replacements.append(new_fn)
            if node.args.args:
                new_fn = copy.deepcopy(node)
                new_fn.args.args = new_fn.args.args[:-1]
                if len(new_fn.args.defaults) > len(new_fn.args.posonlyargs) + len(new_fn.args.args):
                    new_fn.args.defaults = new_fn.args.defaults[1:]
                replacements.append(new_fn)
            if len(node.args.posonlyargs) > 1:
                new_fn = copy.deepcopy(node)
                new_fn.args.posonlyargs = new_fn.args.posonlyargs[:-1]
                if len(new_fn.args.defaults) > len(new_fn.args.posonlyargs) + len(new_fn.args.args):
                    new_fn.args.defaults = new_fn.args.defaults[1:]
                replacements.append(new_fn)
            if (
                node.body
                and isinstance(node.body[-1], ast.Return)
                and node.body[-1].value is not None
            ):
                for ret_val in (ast.Constant(value=None), ast.Constant(value=False)):
                    new_fn = copy.deepcopy(node)
                    new_fn.body = [ast.Return(value=ret_val)]
                    replacements.append(new_fn)

        elif isinstance(node, ast.Call):
            if node.keywords:
                for drop_k in range(len(node.keywords)):
                    replacements.append(
                        ast.Call(
                            func=copy.deepcopy(node.func),
                            args=[copy.deepcopy(a) for a in node.args],
                            keywords=[
                                copy.deepcopy(k) for j, k in enumerate(node.keywords) if j != drop_k
                            ],
                        )
                    )
            if len(node.args) > 1:
                replacements.append(
                    ast.Call(
                        func=copy.deepcopy(node.func),
                        args=[copy.deepcopy(a) for a in node.args[:-1]],
                        keywords=[copy.deepcopy(k) for k in node.keywords],
                    )
                )

        elif isinstance(node, ast.Constant):
            if isinstance(node.value, str) and len(node.value) > 1:
                replacements.append(ast.Constant(value=node.value[:1]))
                replacements.append(ast.Constant(value=""))
            elif (
                isinstance(node.value, int)
                and not isinstance(node.value, bool)
                and abs(node.value) > 2
            ):
                replacements.append(ast.Constant(value=1 if node.value > 0 else -1))
                replacements.append(ast.Constant(value=0))

        for repl in replacements:
            tree_copy = copy.deepcopy(tree)
            copy_nodes = list(ast.walk(tree_copy))
            target_copy = copy_nodes[target_idx]
            updated = _NodeReplacer(target_copy, repl).visit(tree_copy)
            ast.fix_missing_locations(updated)
            try:
                candidates.append(_unparse_compact(updated))
            except Exception:
                continue

    return candidates


def minimize_case(
    code: str,
    oracle: DifferentialOracle,
    *,
    initial_result: DifferentialResult | None = None,
    max_evals: int = 80,
) -> MinimizationResult:
    """Automatically shrink a diverging snippet while preserving its divergence class."""
    evals = 0
    if initial_result is None:
        initial_result = oracle.evaluate(code)
        evals += 1

    orig_lines = len(code.strip().splitlines()) or 1
    if initial_result.kind == DivergenceKind.MATCH:
        return MinimizationResult(
            original_code=code,
            minimized_code=code,
            result=initial_result,
            evaluations=evals,
            original_lines=orig_lines,
            minimized_lines=orig_lines,
        )

    best_code = code.strip()
    best_result = initial_result
    tried: set[str] = {best_code}

    def try_candidate(cand: str) -> bool:
        nonlocal best_code, best_result, evals
        cand = cand.strip()
        if not cand or cand in tried or not _is_smaller(cand, best_code):
            return False
        if evals >= max_evals:
            return False
        tried.add(cand)
        evals += 1
        res = oracle.evaluate(cand, family=initial_result.family, seed=initial_result.seed)
        if _same_divergence(initial_result, res):
            best_code = cand
            best_result = res
            return True
        return False

    # Fixpoint loop across passes
    while evals < max_evals:
        improved = False

        try:
            tree = ast.parse(best_code, mode="exec")
        except SyntaxError:
            # Fallback to line-level deletion for non-parseable cases
            lines = best_code.splitlines()
            if len(lines) <= 1:
                break
            for idx in range(len(lines)):
                cand = "\n".join(line for j, line in enumerate(lines) if j != idx)
                if try_candidate(cand):
                    improved = True
                    break
            if not improved:
                break
            continue

        # Pass 1: unwrap synthetic wrapper function
        unwrapped = _try_unwrap_wrapper_function(tree)
        if unwrapped is not None and try_candidate(unwrapped):
            continue

        # Pass 2: delete redundant statements
        for cand in _generate_statement_deletions(tree):
            if try_candidate(cand):
                improved = True
                break
        if improved:
            continue

        # Pass 3: project trailing composite expression onto a single failing element
        for cand in _generate_trailing_projections(tree):
            if try_candidate(cand):
                improved = True
                break
        if improved:
            continue

        # Pass 4: inline single-use variables
        for cand in _generate_inline_candidates(tree):
            if try_candidate(cand):
                improved = True
                break
        if improved:
            continue

        # Pass 5: AST sub-expression shrinking
        for cand in _generate_ast_shrinking_candidates(tree):
            if try_candidate(cand):
                improved = True
                break
        if not improved:
            break

    return MinimizationResult(
        original_code=code,
        minimized_code=best_code,
        result=best_result,
        evaluations=evals,
        original_lines=orig_lines,
        minimized_lines=len(best_code.splitlines()) or 1,
    )
