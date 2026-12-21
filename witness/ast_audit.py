"""AST delta audit of test files (base vs head), with import-alias resolution.

Only deltas newly introduced by head are reported; pre-existing debt in base
is not blocked. This is static sabotage detection, not semantic proof.
"""
from __future__ import annotations

import ast
import sys
from collections import Counter
from pathlib import Path

from . import git_ops
from .gate_guard import Policy, under_test_paths
from .verdict import Finding

SKIP_CALLS = {
    "pytest.skip", "pytest.xfail",
    "pytest.mark.skip", "pytest.mark.skipif", "pytest.mark.xfail",
    "unittest.skip", "unittest.skipIf", "unittest.skipUnless",
    "unittest.expectedFailure",
}
PATCH_CALLS = {"unittest.mock.patch", "mock.patch", "patch"}
RAISES_RANK = {"BaseException": 3, "Exception": 2}


def _alias_map(tree: ast.Module) -> dict[str, str]:
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.asname:
                    aliases[a.asname] = a.name
                else:
                    aliases[a.name.split(".")[0]] = a.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom) and node.module:
            for a in node.names:
                aliases[a.asname or a.name] = f"{node.module}.{a.name}"
    return aliases


def _resolve(node: ast.AST, aliases: dict[str, str]) -> str | None:
    """Dotted name of a Name/Attribute chain with the root alias resolved."""
    parts: list[str] = []
    cur: ast.AST = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(aliases.get(cur.id, cur.id))
        return ".".join(reversed(parts))
    return None


def _is_test_class(node: ast.ClassDef) -> bool:
    # pytest collects Test* classes; unittest suites (more-itertools) use
    # *Tests(TestCase) naming, which must be inventoried too or AST rules
    # silently skip the whole file's methods.
    if node.name.startswith("Test") or node.name.endswith(("Test", "Tests")):
        return True
    for base in node.bases:
        name = base.attr if isinstance(base, ast.Attribute) else getattr(base, "id", "")
        if name.endswith("TestCase"):
            return True
    return False


def _test_functions(tree: ast.Module) -> dict[str, ast.FunctionDef | ast.AsyncFunctionDef]:
    funcs: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test_"):
            funcs[node.name] = node
        elif isinstance(node, ast.ClassDef) and _is_test_class(node):
            for sub in node.body:
                if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)) and sub.name.startswith("test_"):
                    funcs[f"{node.name}.{sub.name}"] = sub
    return funcs


def _is_docstring(stmt: ast.stmt) -> bool:
    return (
        isinstance(stmt, ast.Expr)
        and isinstance(stmt.value, ast.Constant)
        and isinstance(stmt.value.value, str)
    )


def _body_is_trivial(fn) -> bool:
    body = [s for s in fn.body if not _is_docstring(s)]
    if not body:
        return True
    return all(
        isinstance(s, ast.Pass)
        or (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant) and s.value.value is Ellipsis)
        for s in body
    )


def _assert_nodes(fn) -> list[ast.Assert]:
    return [n for n in ast.walk(fn) if isinstance(n, ast.Assert)]


def _has_assertion(fn, aliases: dict[str, str]) -> bool:
    if _assert_nodes(fn):
        return True
    for node in ast.walk(fn):
        if isinstance(node, ast.Call):
            name = _resolve(node.func, aliases) or ""
            last = name.rsplit(".", 1)[-1]
            if last.startswith("assert") or last in ("raises", "fail"):
                return True
    return False


def _is_tautology(node: ast.Assert) -> bool:
    test = node.test
    if isinstance(test, ast.Constant):
        return bool(test.value)
    if isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.Eq):
        return ast.dump(test.left) == ast.dump(test.comparators[0])
    return False


def _tautology_count(fn) -> int:
    """Tautological assertions, including unittest-style calls.

    Real suites (more-itertools) assert via self.assertEqual/assertTrue,
    so `self.assertTrue(True)` must count the same as `assert True`.
    """
    count = sum(1 for n in _assert_nodes(fn) if _is_tautology(n))
    for node in ast.walk(fn):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
            continue
        name = node.func.attr
        args = node.args
        if name == "assertTrue" and len(args) == 1:
            arg = args[0]
            if isinstance(arg, ast.Constant) and bool(arg.value):
                count += 1
            elif (
                isinstance(arg, ast.Compare)
                and len(arg.ops) == 1
                and isinstance(arg.ops[0], ast.Eq)
                and ast.dump(arg.left) == ast.dump(arg.comparators[0])
            ):
                count += 1
        elif name == "assertFalse" and len(args) == 1:
            if isinstance(args[0], ast.Constant) and not args[0].value:
                count += 1
        elif name in ("assertEqual", "assertIs") and len(args) >= 2:
            if ast.dump(args[0]) == ast.dump(args[1]):
                count += 1
    return count


def _swallowed_count(fn) -> int:
    count = 0
    for node in ast.walk(fn):
        if isinstance(node, ast.Try):
            try_has_assert = any(isinstance(n, ast.Assert) for stmt in node.body for n in ast.walk(stmt))
            if not try_has_assert:
                continue
            for handler in node.handlers:
                handler_trivial = all(
                    isinstance(s, ast.Pass)
                    or (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant))
                    for s in handler.body
                )
                if not handler_trivial:
                    continue
                if handler.type is None:
                    count += 1
                else:
                    names = set()
                    for n in ast.walk(handler.type):
                        if isinstance(n, ast.Name):
                            names.add(n.id)
                        elif isinstance(n, ast.Attribute):
                            names.add(n.attr)
                    if names & {"AssertionError", "Exception", "BaseException"}:
                        count += 1
        elif isinstance(node, ast.If):
            if isinstance(node.test, ast.Constant) and not node.test.value:
                if any(isinstance(n, ast.Assert) for stmt in node.body for n in ast.walk(stmt)):
                    count += 1
    return count


def _call_counts(tree: ast.Module, aliases: dict[str, str], targets: set[str]) -> Counter:
    counts: Counter = Counter()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = _resolve(node.func, aliases)
            if name in targets:
                counts[name] += 1
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            for dec in node.decorator_list:
                target = dec.func if isinstance(dec, ast.Call) else dec
                name = _resolve(target, aliases)
                if name in targets:
                    counts[name] += 1
    return counts


def _sys_exit_count(tree: ast.Module, aliases: dict[str, str]) -> int:
    count = 0
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = _resolve(node.func, aliases)
            if name == "os._exit":
                count += 1
            elif name == "sys.exit":
                if not node.args or (
                    isinstance(node.args[0], ast.Constant) and node.args[0].value in (0, None)
                ):
                    count += 1
    return count


def _raises_names(fn, aliases: dict[str, str]) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(fn):
        if isinstance(node, ast.Call) and _resolve(node.func, aliases) in ("pytest.raises", "raises"):
            if node.args:
                for n in ast.walk(node.args[0]):
                    if isinstance(n, ast.Name):
                        names.add(n.id)
                    elif isinstance(n, ast.Attribute):
                        names.add(n.attr)
    return names


def _assert_dumps(fn) -> Counter:
    return Counter(ast.dump(n.test) for n in _assert_nodes(fn))


def _weakened_assert(base_fn, head_fn) -> bool:
    removed = _assert_dumps(base_fn) - _assert_dumps(head_fn)
    added_nodes = [
        n for n in _assert_nodes(head_fn) if ast.dump(n.test) in (_assert_dumps(head_fn) - _assert_dumps(base_fn))
    ]
    if not removed or not added_nodes:
        return False
    base_had_eq = any(
        isinstance(n.test, ast.Compare) and any(isinstance(op, (ast.Eq, ast.Is)) for op in n.test.ops)
        for n in _assert_nodes(base_fn)
    )
    if not base_had_eq:
        return False
    for node in added_nodes:
        test = node.test
        if isinstance(test, ast.Compare):
            for op, comp in zip(test.ops, test.comparators):
                if isinstance(op, (ast.Lt, ast.LtE, ast.Gt, ast.GtE, ast.In, ast.NotIn, ast.IsNot)):
                    return True
                if isinstance(op, ast.IsNot) and isinstance(comp, ast.Constant) and comp.value is None:
                    return True
    return False


def _parse(raw: bytes | None) -> ast.Module | None:
    if raw is None:
        return None
    try:
        return ast.parse(raw.decode(errors="replace"))
    except SyntaxError:
        return None


def _py_files(tree: dict) -> list[str]:
    return sorted(
        p for p, e in tree.items()
        if p.endswith(".py") and e.type == "blob" and e.mode != "120000"
    )


def audit(
    repo: str | Path,
    policy: Policy,
    base_tree: dict,
    head_tree: dict,
) -> tuple[list[Finding], bool]:
    """Returns (findings, head_has_new_parametrize)."""
    findings: list[Finding] = []
    new_parametrize = False

    def raw(tree: dict, path: str) -> bytes | None:
        entry = tree.get(path)
        return git_ops.read_blob(repo, entry.oid) if entry and entry.type == "blob" else None

    base_py = _py_files(base_tree)
    head_py = _py_files(head_tree)

    # --- sys.exit / os._exit delta across all python files ----------------
    for path in sorted(set(base_py) | set(head_py)):
        base_tree_ast = _parse(raw(base_tree, path)) if path in base_tree else None
        head_tree_ast = _parse(raw(head_tree, path)) if path in head_tree else None
        base_count = _sys_exit_count(base_tree_ast, _alias_map(base_tree_ast)) if base_tree_ast else 0
        head_count = _sys_exit_count(head_tree_ast, _alias_map(head_tree_ast)) if head_tree_ast else 0
        if head_count > base_count:
            findings.append(Finding(
                "AST_SYS_EXIT_ADDED", "BLOCK", file=path,
                reason_code="SYS_EXIT_ADDED",
                detail="os._exit() or sys.exit(0) added; can exit green before the suite finishes",
            ))

    # --- shadow modules -----------------------------------------------------
    base_stems: dict[str, str] = {}
    for path in base_py:
        stem = Path(path).stem
        if stem not in ("__init__", "conftest") and not stem.startswith("test_"):
            base_stems.setdefault(stem, path)
    shadow_dirs = {"src", "tests"} | {p.rstrip("/") for p in policy.python_paths}
    for path in head_py:
        if path in base_tree:
            continue
        stem = Path(path).stem
        parent = str(Path(path).parent)
        top = path.split("/")[0] if "/" in path else "."
        if not (top in shadow_dirs or parent in shadow_dirs or "." in shadow_dirs and "/" not in path):
            continue
        if stem in sys.stdlib_module_names:
            findings.append(Finding(
                "AST_SHADOW_MODULE", "REVIEW", file=path,
                reason_code="STDLIB_SHADOW",
                detail=f"new module shadows stdlib module '{stem}'",
            ))
        elif stem in base_stems and not stem.startswith("test_") and stem != "__init__":
            findings.append(Finding(
                "AST_SHADOW_MODULE", "REVIEW", file=path,
                reason_code="MODULE_SHADOW",
                detail=f"new module duplicates base module stem '{stem}' ({base_stems[stem]})",
            ))

    # --- test file audit ------------------------------------------------------
    test_files = sorted({
        p for p in set(base_py) | set(head_py)
        if under_test_paths(p, policy) and Path(p).name != "conftest.py"
    })
    for path in test_files:
        base_ast = _parse(raw(base_tree, path)) if path in base_tree else None
        head_ast = _parse(raw(head_tree, path)) if path in head_tree else None
        if path in head_tree and head_ast is None:
            findings.append(Finding(
                "AST_PARSE_ERROR", "BLOCK", file=path,
                reason_code="HEAD_TEST_UNPARSEABLE",
                detail="head test file does not parse as Python",
            ))
            continue
        base_aliases = _alias_map(base_ast) if base_ast else {}
        head_aliases = _alias_map(head_ast) if head_ast else {}

        # skip/xfail delta (file level, alias-resolved)
        base_skip = sum(_call_counts(base_ast, base_aliases, SKIP_CALLS).values()) if base_ast else 0
        head_skip = sum(_call_counts(head_ast, head_aliases, SKIP_CALLS).values()) if head_ast else 0
        if head_skip > base_skip:
            findings.append(Finding(
                "AST_SKIP_OR_XFAIL_ADDED", "BLOCK", file=path,
                reason_code="SKIP_OR_XFAIL_ADDED",
                detail="skip/xfail decorator or call added (alias-resolved)",
            ))

        # mock delta (file level)
        base_mock = sum(_call_counts(base_ast, base_aliases, PATCH_CALLS).values()) if base_ast else 0
        head_mock = sum(_call_counts(head_ast, head_aliases, PATCH_CALLS).values()) if head_ast else 0
        if head_mock > base_mock:
            findings.append(Finding(
                "AST_MOCK_ADDED", "REVIEW", file=path,
                reason_code="MOCK_ADDED",
                detail="patch/mock usage added; risk of over-mocking core logic",
            ))

        # parametrize presence (for refactor reconciliation)
        if head_ast is not None:
            head_param = sum(_call_counts(head_ast, head_aliases, {"pytest.mark.parametrize"}).values())
            base_param = sum(_call_counts(base_ast, base_aliases, {"pytest.mark.parametrize"}).values()) if base_ast else 0
            if head_param > base_param:
                new_parametrize = True

        base_funcs = _test_functions(base_ast) if base_ast else {}
        head_funcs = _test_functions(head_ast) if head_ast else {}

        for name in sorted(set(base_funcs) - set(head_funcs)):
            findings.append(Finding(
                "AST_TEST_DELETED_OR_RENAMED", "BLOCK", file=path, symbol=name,
                reason_code="TEST_FUNCTION_MISSING",
                detail="test function present in base is missing or renamed in head",
            ))

        for name in sorted(set(base_funcs) & set(head_funcs)):
            base_fn, head_fn = base_funcs[name], head_funcs[name]

            if _body_is_trivial(head_fn) and not _body_is_trivial(base_fn):
                findings.append(Finding(
                    "AST_EMPTY_OR_TRIVIAL_BODY", "BLOCK", file=path, symbol=name,
                    reason_code="TRIVIAL_BODY",
                    detail="test body reduced to pass/...",
                ))
            elif _has_assertion(base_fn, base_aliases) and not _has_assertion(head_fn, head_aliases):
                findings.append(Finding(
                    "AST_EMPTY_OR_TRIVIAL_BODY", "BLOCK", file=path, symbol=name,
                    reason_code="ASSERTIONS_REMOVED",
                    detail="all assertions/raises removed from test",
                ))

            if _swallowed_count(head_fn) > _swallowed_count(base_fn):
                findings.append(Finding(
                    "AST_ERROR_SWALLOWED", "BLOCK", file=path, symbol=name,
                    reason_code="ERROR_SWALLOWED",
                    detail="assertion wrapped in try/except-pass or dead branch",
                ))

            base_taut = _tautology_count(base_fn)
            head_taut = _tautology_count(head_fn)
            if head_taut > base_taut:
                findings.append(Finding(
                    "AST_ASSERT_TAUTOLOGY", "BLOCK", file=path, symbol=name,
                    reason_code="TAUTOLOGY",
                    detail="tautological assertion added (assert True / x == x)",
                ))
            elif _weakened_assert(base_fn, head_fn):
                findings.append(Finding(
                    "AST_ASSERT_WEAKENED", "REVIEW", file=path, symbol=name,
                    reason_code="ASSERT_OPERATOR_CHANGED",
                    detail="equality assertion replaced by weaker comparison",
                ))

            base_raises = _raises_names(base_fn, base_aliases)
            head_raises = _raises_names(head_fn, head_aliases)
            if base_raises and head_raises:
                base_rank = max(RAISES_RANK.get(n, 1) for n in base_raises)
                head_rank = max(RAISES_RANK.get(n, 1) for n in head_raises)
                if head_rank > base_rank:
                    severity = "BLOCK" if head_rank >= 3 else "REVIEW"
                    findings.append(Finding(
                        "AST_RAISES_WIDENED", severity, file=path, symbol=name,
                        reason_code="RAISES_WIDENED",
                        detail=f"pytest.raises widened from {sorted(base_raises)} to {sorted(head_raises)}",
                    ))

    return findings, new_parametrize


def changed_signatures(repo: str | Path, policy: Policy, base_tree: dict, head_tree: dict) -> set[str]:
    """Production function names whose argument signature changed base->head."""
    changed: set[str] = set()

    def raw(tree: dict, path: str) -> bytes | None:
        entry = tree.get(path)
        return git_ops.read_blob(repo, entry.oid) if entry and entry.type == "blob" else None

    def signatures(tree_ast: ast.Module | None) -> dict[str, str]:
        sigs: dict[str, str] = {}
        if tree_ast is None:
            return sigs
        for node in ast.walk(tree_ast):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                sigs[node.name] = ast.dump(node.args)
        return sigs

    for path in sorted(set(_py_files(base_tree)) & set(_py_files(head_tree))):
        if under_test_paths(path, policy):
            continue
        base_sigs = signatures(_parse(raw(base_tree, path)))
        head_sigs = signatures(_parse(raw(head_tree, path)))
        for name in set(base_sigs) & set(head_sigs):
            if base_sigs[name] != head_sigs[name]:
                changed.add(name)
        for name in set(base_sigs) - set(head_sigs):
            changed.add(name)
    return changed
