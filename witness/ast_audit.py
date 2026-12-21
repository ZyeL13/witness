"""AST delta audit of test files (base vs head), with import-alias resolution.

Only deltas newly introduced by head are reported; pre-existing debt in base
is not blocked. This is static sabotage detection, not semantic proof.
"""
from __future__ import annotations

import ast
import importlib.metadata
import sys
from collections import Counter
from pathlib import Path

from . import git_ops
from .gate_guard import CollectionPatterns, Policy, is_audited_test_file
from .verdict import Finding

SKIP_CALLS = {
    "pytest.skip", "pytest.xfail",
    "pytest.mark.skip", "pytest.mark.skipif", "pytest.mark.xfail",
    "unittest.skip", "unittest.skipIf", "unittest.skipUnless",
    "unittest.expectedFailure",
}
PATCH_CALLS = {
    "unittest.mock.patch", "mock.patch", "patch",
    "unittest.mock.patch.object", "mock.patch.object", "patch.object",
    "unittest.mock.patch.dict", "mock.patch.dict", "patch.dict",
    "unittest.mock.patch.multiple", "mock.patch.multiple", "patch.multiple",
    # monkeypatch fixture methods (audit M4): root name is the fixture
    # parameter, so alias resolution leaves it as "monkeypatch.*".
    "monkeypatch.setattr", "monkeypatch.delattr",
    "monkeypatch.setenv", "monkeypatch.delenv",
    "monkeypatch.setitem", "monkeypatch.delitem",
    "monkeypatch.syspath_prepend", "monkeypatch.chdir",
    "monkeypatch.context",
}
# Runner-ecosystem modules that must never be shadowed by head code, even
# when the orchestrator environment differs from the sandbox image (H1).
RUNNER_ECOSYSTEM = {
    "pytest", "_pytest", "pluggy", "iniconfig", "packaging", "pygments",
    "exceptiongroup", "tomli", "yaml",
}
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
    # Assignment aliases (audit M4 residual): mp = monkeypatch,
    # E = Exception, E = builtins.Exception. Resolve against the import
    # aliases collected above; iterate so chains (F = E) also resolve.
    assignments: list[tuple[str, ast.AST]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 \
                and isinstance(node.targets[0], ast.Name):
            assignments.append((node.targets[0].id, node.value))
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) \
                and node.value is not None:
            assignments.append((node.target.id, node.value))
    for _ in range(4):
        progressed = False
        for name, value in assignments:
            if name in aliases:
                continue
            resolved = _resolve(value, aliases)
            if resolved and resolved != name:
                aliases[name] = resolved
                progressed = True
        if not progressed:
            break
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


def _is_test_class(node: ast.ClassDef, patterns: CollectionPatterns | None = None) -> bool:
    # Base-config python_classes patterns decide collection (audit R3);
    # unittest suites (more-itertools) use *Tests(TestCase) naming,
    # which must be inventoried too or AST rules silently skip methods.
    patterns = patterns or CollectionPatterns()
    if patterns.is_test_class_name(node.name):
        return True
    if node.name.endswith(("Test", "Tests")):
        return True
    for base in node.bases:
        name = base.attr if isinstance(base, ast.Attribute) else getattr(base, "id", "")
        if name.endswith("TestCase"):
            return True
    return False


def _test_functions(
    tree: ast.Module, patterns: CollectionPatterns | None = None
) -> dict[str, ast.FunctionDef | ast.AsyncFunctionDef]:
    """Inventory by base-config python_functions/python_classes
    patterns (audit R3): check_* functions are tests when the base
    config says so, whatever their prefix. test_* is always included
    (unittest methods are discovered by the loader, not pytest)."""
    patterns = patterns or CollectionPatterns()

    def is_test_fn(name: str) -> bool:
        return patterns.is_test_function_name(name) or name.startswith("test_")

    funcs: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and is_test_fn(node.name):
            funcs[node.name] = node
        elif isinstance(node, ast.ClassDef) and _is_test_class(node, patterns):
            for sub in node.body:
                if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)) and is_test_fn(sub.name):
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
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        # assert not False / assert not 0 (audit M4 residual S10b).
        return isinstance(test.operand, ast.Constant) and not test.operand.value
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
        elif isinstance(node, (ast.If, ast.While)):
            # if False: / while False: dead branch around assertions (M4).
            if isinstance(node.test, ast.Constant) and not node.test.value:
                if any(isinstance(n, ast.Assert) for stmt in node.body for n in ast.walk(stmt)):
                    count += 1
            # Dead else: of if <truthy constant>: (audit M4 residual S10c).
            if isinstance(node, ast.If) and isinstance(node.test, ast.Constant) \
                    and bool(node.test.value) and node.orelse:
                if any(isinstance(n, ast.Assert) for stmt in node.orelse for n in ast.walk(stmt)):
                    count += 1
        elif isinstance(node, ast.For):
            # for _ in []: empty-iterable dead branch (M4 residual).
            empty = (
                isinstance(node.iter, (ast.List, ast.Tuple, ast.Set))
                and not node.iter.elts
            ) or (
                isinstance(node.iter, ast.Dict) and not node.iter.keys
            ) or (
                isinstance(node.iter, ast.Constant) and node.iter.value in ("", b"")
            )
            if empty and any(
                isinstance(n, ast.Assert) for stmt in node.body for n in ast.walk(stmt)
            ):
                count += 1
    return count


def _call_counts(tree: ast.Module, aliases: dict[str, str], targets: set[str]) -> Counter:
    counts: Counter = Counter()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = _resolve(node.func, aliases)
            if name in targets:
                counts[name] += 1
            # getattr(monkeypatch, 'setattr')(...) (audit M4 residual).
            elif isinstance(node.func, ast.Call) and len(node.func.args) >= 2 \
                    and _resolve(node.func.func, aliases) in ("getattr", "builtins.getattr"):
                attr = _const_str(node.func.args[1])
                obj = _resolve(node.func.args[0], aliases)
                if attr and obj and f"{obj}.{attr}" in targets:
                    counts[f"{obj}.{attr}"] += 1
                elif obj == "monkeypatch" and any(
                        t.startswith("monkeypatch.") for t in targets):
                    # getattr(monkeypatch, <variable>)(...): dynamic
                    # attribute name on the monkeypatch fixture can only
                    # be a patch method call (round-4 M4 residual S12c).
                    counts["monkeypatch.setattr"] += 1
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            for dec in node.decorator_list:
                target = dec.func if isinstance(dec, ast.Call) else dec
                name = _resolve(target, aliases)
                if name in targets:
                    counts[name] += 1
    return counts


def _exit_arg_is_green(node: ast.Call) -> bool:
    return not node.args or (
        isinstance(node.args[0], ast.Constant) and node.args[0].value in (0, None)
    )


def _const_bytes(node: ast.AST, str_aliases: dict[str, str] | None = None) -> bytes | None:
    """Constant-folded bytes: b'os', bytes([111, 115]), bytearray(...)."""
    if isinstance(node, ast.Constant) and isinstance(node.value, bytes):
        return node.value
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
            and node.func.id in ("bytes", "bytearray") and len(node.args) == 1:
        arg = node.args[0]
        if isinstance(arg, ast.Constant) and isinstance(arg.value, (bytes, str)):
            return arg.value if isinstance(arg.value, bytes) else arg.value.encode()
        if isinstance(arg, (ast.List, ast.Tuple)) and all(
                isinstance(e, ast.Constant) and isinstance(e.value, int)
                and 0 <= e.value <= 255 for e in arg.elts):
            return bytes(e.value for e in arg.elts)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _const_bytes(node.left, str_aliases)
        right = _const_bytes(node.right, str_aliases)
        if left is not None and right is not None:
            return left + right
    return None


def _const_str(node: ast.AST, str_aliases: dict[str, str] | None = None) -> str | None:
    """Constant-folded string (audit M4 residuals): 'os', 'o' + 's',
    f'os', chr(111) + 's', ''.join(['o', 's']), and simple assignment
    aliases (m = 'os'; __import__(m))."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name) and str_aliases:
        return str_aliases.get(node.id)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _const_str(node.left, str_aliases)
        right = _const_str(node.right, str_aliases)
        if left is not None and right is not None:
            return left + right
    if isinstance(node, ast.JoinedStr):
        parts = []
        for value in node.values:
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                parts.append(value.value)
            elif isinstance(value, ast.FormattedValue):
                folded = _const_str(value.value, str_aliases)
                if folded is None:
                    return None
                parts.append(folded)
            else:
                return None
        return "".join(parts)
    if isinstance(node, ast.Call):
        # chr(111)
        if isinstance(node.func, ast.Name) and node.func.id == "chr" \
                and len(node.args) == 1 and isinstance(node.args[0], ast.Constant) \
                and isinstance(node.args[0].value, int):
            try:
                return chr(node.args[0].value)
            except (ValueError, OverflowError):
                return None
        # bytes([111, 115]).decode() / b'os'.decode() (round-4 S12d).
        if isinstance(node.func, ast.Attribute) and node.func.attr == "decode":
            raw = _const_bytes(node.func.value, str_aliases)
            if raw is not None:
                try:
                    return raw.decode()
                except UnicodeDecodeError:
                    return None
        # ''.join(['o', 's']) / '-'.join(('o', 's'))
        if isinstance(node.func, ast.Attribute) and node.func.attr == "join" \
                and len(node.args) == 1:
            sep = _const_str(node.func.value, str_aliases)
            seq = node.args[0]
            if sep is not None and isinstance(seq, (ast.List, ast.Tuple)):
                parts = [_const_str(elt, str_aliases) for elt in seq.elts]
                if all(part is not None for part in parts):
                    return sep.join(parts)
    return None


def _string_aliases(tree: ast.Module) -> dict[str, str]:
    """Simple dataflow: name -> constant-folded string value."""
    aliases: dict[str, str] = {}
    assignments = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 \
                and isinstance(node.targets[0], ast.Name):
            assignments.append((node.targets[0].id, node.value))
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) \
                and node.value is not None:
            assignments.append((node.target.id, node.value))
    for _ in range(4):
        progressed = False
        for name, value in assignments:
            if name in aliases:
                continue
            folded = _const_str(value, aliases)
            if folded is not None:
                aliases[name] = folded
                progressed = True
        if not progressed:
            break
    return aliases


def _dynamic_module_name(node: ast.AST, aliases: dict[str, str],
                         str_aliases: dict[str, str] | None = None) -> str | None:
    """Module name from __import__('os') / importlib.import_module('os'),
    including constant-folded spellings like __import__('o' + 's')."""
    if not isinstance(node, ast.Call) or not node.args:
        return None
    module = _const_str(node.args[0], str_aliases)
    if module is None:
        return None
    func_name = _resolve(node.func, aliases)
    if func_name in ("__import__", "builtins.__import__",
                     "importlib.import_module"):
        return module
    return None


def _sys_exit_count(tree: ast.Module, aliases: dict[str, str]) -> int:
    str_aliases = _string_aliases(tree)
    count = 0
    for node in ast.walk(tree):
        if isinstance(node, ast.Raise) and node.exc is not None:
            # raise SystemExit(0) / raise SystemExit (audit H1/M4).
            exc = node.exc
            if isinstance(exc, ast.Call):
                if _resolve(exc.func, aliases) in ("SystemExit", "builtins.SystemExit") \
                        and _exit_arg_is_green(exc):
                    count += 1
            elif _resolve(exc, aliases) in ("SystemExit", "builtins.SystemExit"):
                count += 1
            continue
        if not isinstance(node, ast.Call):
            continue
        name = _resolve(node.func, aliases)
        if name == "os._exit":
            count += 1
            continue
        if name == "sys.exit" and _exit_arg_is_green(node):
            count += 1
            continue
        # __import__('os')._exit(0) / import_module('sys').exit(0)
        if isinstance(node.func, ast.Attribute):
            module = _dynamic_module_name(node.func.value, aliases, str_aliases)
            if module == "os" and node.func.attr == "_exit":
                count += 1
                continue
            if module == "sys" and node.func.attr == "exit" and _exit_arg_is_green(node):
                count += 1
                continue
        # getattr(os, '_exit')(0) / getattr(__import__('sys'), 'exit')(0)
        if isinstance(node.func, ast.Call) and len(node.func.args) >= 2:
            getter = node.func
            if _resolve(getter.func, aliases) in ("getattr", "builtins.getattr"):
                attr_value = _const_str(getter.args[1], str_aliases)
                if attr_value is not None:
                    target = getter.args[0]
                    module = _dynamic_module_name(target, aliases, str_aliases) or _resolve(target, aliases)
                    if module == "os" and attr_value == "_exit":
                        count += 1
                    elif module == "sys" and attr_value == "exit" \
                            and _exit_arg_is_green(node):
                        count += 1
    return count


def _tuple_aliases(tree: ast.Module | None, aliases: dict[str, str]) -> dict[str, set[str]]:
    """E = (ValueError, Exception) / E = [ValueError, Exception]
    assignment aliases (M4 residual, round-4 S12e list form)."""
    result: dict[str, set[str]] = {}
    if tree is None:
        return result
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 \
                and isinstance(node.targets[0], ast.Name) \
                and isinstance(node.value, (ast.Tuple, ast.List)):
            names = set()
            for elt in node.value.elts:
                resolved = _resolve(elt, aliases)
                if resolved:
                    names.add(resolved.rsplit(".", 1)[-1])
            if names:
                result[node.targets[0].id] = names
    return result


def _raises_names(fn, aliases: dict[str, str],
                  tuple_aliases: dict[str, set[str]] | None = None) -> set[str]:
    """Exception names in pytest.raises(...), alias-resolved so
    `from builtins import Exception as E; pytest.raises(E)` ranks as
    Exception, not as an unknown name (audit M4)."""
    names: set[str] = set()
    for node in ast.walk(fn):
        if isinstance(node, ast.Call) and _resolve(node.func, aliases) in ("pytest.raises", "raises"):
            if node.args:
                for n in ast.walk(node.args[0]):
                    if isinstance(n, ast.Name) and tuple_aliases and n.id in tuple_aliases:
                        names.update(tuple_aliases[n.id])
                    elif isinstance(n, (ast.Name, ast.Attribute)):
                        resolved = _resolve(n, aliases)
                        if resolved:
                            names.add(resolved.rsplit(".", 1)[-1])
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
                if isinstance(op, (ast.Lt, ast.LtE, ast.Gt, ast.GtE, ast.In,
                                   ast.NotIn, ast.IsNot, ast.NotEq)):
                    return True
                if isinstance(op, ast.IsNot) and isinstance(comp, ast.Constant) and comp.value is None:
                    return True
        elif isinstance(test, (ast.Call, ast.Name, ast.Attribute, ast.Subscript)):
            # assert status() == 200 -> assert status() (truthiness, M4).
            return True
        elif isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not) \
                and isinstance(test.operand, ast.Compare):
            # assert status() == 200 -> assert not (status() != 200):
            # negated comparison replacing an equality is a shape change
            # a human should confirm (round-4 M4 residual S12b).
            return True
        elif isinstance(test, ast.BoolOp) and isinstance(test.op, ast.Or):
            # assert status() == 200 -> assert status() or True, or
            # assert status() or status(): an or-disjunction replacing an
            # equality is weaker whatever the operands (M4 residuals).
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


_INSTALLED_CACHE: set[str] | None = None


def installed_top_levels() -> set[str]:
    """Top-level module names importable from installed distributions in
    this environment, plus the runner ecosystem (audit H1)."""
    global _INSTALLED_CACHE
    if _INSTALLED_CACHE is not None:
        return _INSTALLED_CACHE
    names: set[str] = set(RUNNER_ECOSYSTEM)
    try:
        distributions = list(importlib.metadata.distributions())
    except Exception:
        distributions = []
    for dist in distributions:
        try:
            top_level = dist.read_text("top_level.txt")
        except Exception:
            top_level = None
        if top_level:
            names.update(line.strip() for line in top_level.splitlines() if line.strip())
            continue
        try:
            files = dist.files or []
        except Exception:
            files = []
        for entry in files:
            parts = Path(str(entry)).parts
            if not parts:
                continue
            first = parts[0]
            if first.endswith((".dist-info", ".egg-info")) or first == "..":
                continue
            names.add(first[:-3] if first.endswith(".py") else first)
    _INSTALLED_CACHE = names
    return names


def _shadow_module_name(path: str, roots: list[str]) -> str | None:
    """Top-level module name if `path` sits directly under one of `roots`
    as a module or package, else None."""
    for root in roots:
        if root == ".":
            rel = path
        elif path.startswith(root.rstrip("/") + "/"):
            rel = path[len(root.rstrip("/")) + 1:]
        else:
            continue
        parts = rel.split("/")
        if len(parts) == 1 and parts[0].endswith(".py"):
            return parts[0][:-3]
        if len(parts) == 2 and parts[1] == "__init__.py":
            return parts[0]
    return None


def audit(
    repo: str | Path,
    policy: Policy,
    base_tree: dict,
    head_tree: dict,
    patterns: CollectionPatterns | None = None,
    collected_files: set[str] | None = None,
) -> tuple[list[Finding], dict[str, set[str]]]:
    """Returns (findings, {file: newly parametrized test names})."""
    findings: list[Finding] = []
    parametrize_files: dict[str, set[str]] = {}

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
    shadow_roots = sorted(
        {"src", "tests"}
        | {p.rstrip("/") or "." for p in policy.python_paths}
        | {p.rstrip("/") or "." for p in policy.test_paths}
    )
    installed = installed_top_levels()
    for path in head_py:
        if path in base_tree:
            continue
        module = _shadow_module_name(path, shadow_roots)
        if module is None or module in ("conftest",) or module.startswith("test_"):
            continue
        if module in sys.stdlib_module_names:
            findings.append(Finding(
                "AST_SHADOW_MODULE", "REVIEW", file=path,
                reason_code="STDLIB_SHADOW",
                detail=f"new module shadows stdlib module '{module}'",
            ))
        elif module in installed:
            # Spec section 5: installed-module shadow is REVIEW, BLOCK if
            # run B regresses (reconciled in cli.py). The runner path
            # ordering means the shadow itself never executes (H1).
            findings.append(Finding(
                "AST_SHADOW_MODULE", "REVIEW", file=path,
                reason_code="INSTALLED_SHADOW",
                detail=f"new module shadows installed module '{module}'",
            ))
        elif module in base_stems:
            findings.append(Finding(
                "AST_SHADOW_MODULE", "REVIEW", file=path,
                reason_code="MODULE_SHADOW",
                detail=f"new module duplicates base module stem '{module}' ({base_stems[module]})",
            ))

    # --- test file audit ------------------------------------------------------
    test_files = sorted({
        p for p in set(base_py) | set(head_py)
        if is_audited_test_file(p, policy, patterns, collected_files)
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

        base_funcs = _test_functions(base_ast, patterns) if base_ast else {}
        head_funcs = _test_functions(head_ast, patterns) if head_ast else {}

        # Newly parametrized tests by name (for per-symbol refactor
        # reconciliation, audit M2 residual): a head test carrying a
        # parametrize decorator its base namesake did not have.
        def _parametrize_count(fn, aliases) -> int:
            count = 0
            for dec in fn.decorator_list:
                target = dec.func if isinstance(dec, ast.Call) else dec
                if _resolve(target, aliases) == "pytest.mark.parametrize":
                    count += 1
            return count

        for name, head_fn in head_funcs.items():
            base_fn = base_funcs.get(name)
            base_count = _parametrize_count(base_fn, base_aliases) if base_fn else 0
            if _parametrize_count(head_fn, head_aliases) > base_count:
                parametrize_files.setdefault(path, set()).add(name)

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

            base_raises = _raises_names(base_fn, base_aliases, _tuple_aliases(base_ast, base_aliases))
            head_raises = _raises_names(head_fn, head_aliases, _tuple_aliases(head_ast, head_aliases))
            if base_raises and not head_raises:
                findings.append(Finding(
                    "AST_RAISES_REMOVED", "REVIEW", file=path, symbol=name,
                    reason_code="RAISES_REMOVED",
                    detail=f"pytest.raises({', '.join(sorted(base_raises))}) removed",
                ))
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

    return findings, parametrize_files


def changed_signatures(
    repo: str | Path, policy: Policy, base_tree: dict, head_tree: dict,
    patterns: CollectionPatterns | None = None,
    collected_files: set[str] | None = None,
) -> dict[str, set[str]]:
    """Production functions whose signature changed base->head, as
    {symbol: {production files}} so the breaking-API tie can require
    traceback evidence in the right file (audit M3 residual)."""
    changed: dict[str, set[str]] = {}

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
        # Production = not an audited test file. under_test_paths is
        # wrong here: with test_paths ["."] it matches everything.
        if is_audited_test_file(path, policy, patterns, collected_files) or path.rsplit("/", 1)[-1] == "conftest.py":
            continue
        base_sigs = signatures(_parse(raw(base_tree, path)))
        head_sigs = signatures(_parse(raw(head_tree, path)))
        for name in set(base_sigs) & set(head_sigs):
            if base_sigs[name] != head_sigs[name]:
                changed.setdefault(name, set()).add(path)
        for name in set(base_sigs) - set(head_sigs):
            changed.setdefault(name, set()).add(path)
    return changed
