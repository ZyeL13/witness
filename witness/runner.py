#!/usr/bin/env python3
"""Trusted WITNESS runner. Standalone: no witness package imports, so it can
be mounted read-only at /opt/witness_runner.py inside the sandbox container.

Invoked as: python -I witness_runner.py --work /work --out /out/junit_<nonce>.xml
  --meta /out/meta_<nonce>.json --basetemp /tmp/pt --cfg <base_cfg>
  --nonce <nonce> --test-paths '["tests"]' --python-paths '["src", "."]'
  --allowed-plugins '[]'

Honest limit: pytest runs in this process, so untrusted head code executing
inside the test session could in principle forge results. The supervisor
validates nonce/digest/counts and the sandbox protects the host; this runner
does not prove the test process itself is honest.
"""
from __future__ import annotations

import argparse
import ast as _ast
import hashlib
import importlib.abc
import importlib.machinery
import json
import os
import re
import sys
from pathlib import Path

# The runner's own directory must never resolve imports: in none-dev-only
# mode it is the witness package dir, whose modules could shadow project
# modules; in docker it is /opt. Remove it before anything imports.
_RUNNER_DIR = str(Path(__file__).resolve().parent)
sys.path = [p for p in sys.path if str(Path(p).resolve()) != _RUNNER_DIR] if sys.path else sys.path

_MISSING_MODULE_RE = re.compile(r"No module named ['\"]([A-Za-z0-9_.]+)['\"]")
_ERROR_TYPE_RE = re.compile(
    r"(ModuleNotFoundError|ImportError|TypeError|AttributeError|NameError|"
    r"AssertionError|ValueError|KeyError|IndexError|RuntimeError|"
    r"PermissionError|FileNotFoundError|OSError)\b"
)


def _extract_frames(longrepr) -> list[dict]:  # noqa: ANN001
    """Traceback frames from a pytest longrepr: path, lineno, enclosing
    function name, and callee names on the frame's source lines. Parsed
    from frame source, never from the exception message (M3 residual:
    TypeError('add failed') must not tie a regression to symbol `add`)."""
    frames: list[dict] = []
    reprtraceback = getattr(longrepr, "reprtraceback", None)
    entries = getattr(reprtraceback, "reprentries", None) or []
    for entry in entries:
        loc = getattr(entry, "reprfileloc", None)
        if loc is None:
            continue
        function = None
        callees: set[str] = set()
        top_callees: set[str] = set()
        for raw_line in getattr(entry, "lines", []) or []:
            line = raw_line.strip()
            if line.startswith(">"):
                line = line[1:].strip()
            if line.startswith("E "):
                continue  # exception message line: untrusted text
            match = re.match(r"(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)", line)
            if match:
                function = match.group(1)
            try:
                tree = _ast.parse(line)
            except SyntaxError:
                continue
            # Top-level callees: calls not nested inside another call or
            # a Raise. assert add(1, 2) == 3 ties to `add`; the spoof
            # raise TypeError(str(add(1, 2))) does not, because the call
            # succeeded on the way to an unrelated raise (M3 residual).
            def _collect_top(node, nested=False):
                if isinstance(node, _ast.Call):
                    if not nested:
                        func = node.func
                        if isinstance(func, _ast.Name):
                            top_callees.add(func.id)
                        elif isinstance(func, _ast.Attribute):
                            top_callees.add(func.attr)
                    nested = True
                elif isinstance(node, _ast.Raise):
                    nested = True
                for child in _ast.iter_child_nodes(node):
                    _collect_top(child, nested)
            _collect_top(tree)
            for node in _ast.walk(tree):
                if isinstance(node, _ast.Call):
                    func = node.func
                    if isinstance(func, _ast.Name):
                        callees.add(func.id)
                    elif isinstance(func, _ast.Attribute):
                        callees.add(func.attr)
                elif isinstance(node, _ast.Attribute):
                    callees.add(node.attr)
        frames.append({
            "path": str(getattr(loc, "path", "")),
            "lineno": int(getattr(loc, "lineno", 0) or 0),
            "function": function,
            "callees": sorted(callees),
            "top_callees": sorted(top_callees),
        })
    return frames


class _CapturePlugin:
    """Internal trusted plugin: collected nodeids + per-nodeid outcomes,
    including xfailed/xpassed which JUnit XML cannot represent."""

    def __init__(self) -> None:
        self.collected: list[str] = []
        self.outcomes: dict[str, str] = {}
        self.collection_errors: list[str] = []
        self.missing_modules: set[str] = set()
        self.error_types: set[str] = set()
        # Per-error detail for supervisor reconciliation (audit M1/M3):
        # which missing modules each collection error actually names, and
        # per-nodeid failure text/error types. Internal only; the text
        # never enters the canonical report.
        self.collection_error_missing: list[list[str]] = []
        self.failure_texts: dict[str, str] = {}
        self.outcome_error_types: dict[str, list[str]] = {}
        # nodeid -> traceback frames [{path, lineno, function, callees}].
        # Breaking-API evidence must come from frames, never from the
        # exception message text, which head code controls (M3 residual).
        self.failure_frames: dict[str, list[dict]] = {}

    def _scan_text(self, text: str) -> None:
        for match in _MISSING_MODULE_RE.findall(text):
            self.missing_modules.add(match.split(".")[0])
        for match in _ERROR_TYPE_RE.findall(text):
            self.error_types.add(match)

    def _record_failure(self, nodeid: str, longrepr) -> None:  # noqa: ANN001
        text = str(longrepr)
        self._scan_text(text)
        self.failure_texts[nodeid] = text[:4000]
        self.outcome_error_types[nodeid] = sorted(set(_ERROR_TYPE_RE.findall(text)))
        self.failure_frames[nodeid] = _extract_frames(longrepr)

    def pytest_collection_finish(self, session) -> None:  # noqa: ANN001
        self.collected = [item.nodeid for item in session.items]

    def pytest_collectreport(self, report) -> None:  # noqa: ANN001
        if report.failed:
            self.collection_errors.append(report.nodeid)
            text = str(report.longrepr)
            self._scan_text(text)
            self.collection_error_missing.append(
                sorted({m.split(".")[0] for m in _MISSING_MODULE_RE.findall(text)})
            )
            self.failure_texts[report.nodeid] = text[:4000]
            self.failure_frames[report.nodeid] = _extract_frames(report.longrepr)

    def pytest_runtest_logreport(self, report) -> None:  # noqa: ANN001
        nodeid = report.nodeid
        wasxfail = getattr(report, "wasxfail", None)
        if report.when == "call":
            if report.passed:
                self.outcomes[nodeid] = "xpassed" if wasxfail else "passed"
            elif report.failed:
                self.outcomes[nodeid] = "failed"
                self._record_failure(nodeid, report.longrepr)
            elif report.skipped:
                self.outcomes[nodeid] = "xfailed" if wasxfail else "skipped"
        elif report.when in ("setup", "teardown"):
            if report.failed:
                # Do not overwrite a call-phase failure with teardown noise,
                # but a setup/teardown failure is an error for this nodeid.
                if self.outcomes.get(nodeid) not in ("failed",):
                    self.outcomes[nodeid] = "error"
                self._record_failure(nodeid, report.longrepr)
            elif report.skipped and nodeid not in self.outcomes:
                self.outcomes[nodeid] = "xfailed" if wasxfail else "skipped"


class _BaseModuleFinder(importlib.abc.MetaPathFinder):
    """Let the project's own base-existing top-level modules win over
    installed distributions of the same name (e.g. testing pluggy itself),
    while head-added shadows of installed modules never execute: policy
    python_paths sit after site-packages in sys.path, and this finder only
    promotes names that already existed as project modules in base
    (audit H1)."""

    def __init__(self, base_modules: set[str], python_path_dirs: list[str]) -> None:
        self.base_modules = base_modules
        self.python_path_dirs = python_path_dirs

    def find_spec(self, fullname, path=None, target=None):  # noqa: ANN001, ANN202
        if path is not None:
            return None  # submodule: parent package location already decided
        if fullname.split(".")[0] not in self.base_modules:
            return None
        return importlib.machinery.PathFinder.find_spec(
            fullname, self.python_path_dirs
        )


def _insert_python_paths(dirs: list[str]) -> None:
    """Insert policy python_paths AFTER site-packages/dist-packages so
    installed modules (pytest ecosystem included) always win over repo
    shadows, while non-installed project modules still import (H1)."""
    insert_at = len(sys.path)
    for i, entry in enumerate(sys.path):
        if "site-packages" in entry or "dist-packages" in entry:
            insert_at = i + 1
    for offset, directory in enumerate(dirs):
        if directory not in sys.path:
            sys.path.insert(insert_at + offset, directory)


def _write_meta(path: Path, meta: dict) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(meta, sort_keys=True))
    os.replace(tmp, path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="witness_runner")
    parser.add_argument("--work", required=True)
    parser.add_argument("--out", required=True, help="JUnit XML output path")
    parser.add_argument("--meta", required=True)
    parser.add_argument("--basetemp", required=True)
    parser.add_argument("--cfg", required=True, help="base pytest config (forced)")
    parser.add_argument("--nonce", required=True)
    parser.add_argument("--test-paths", default='["tests"]')
    parser.add_argument("--python-paths", default='["src", "."]')
    parser.add_argument("--allowed-plugins", default="[]")
    parser.add_argument("--base-modules", default="[]")
    args = parser.parse_args(argv)

    work = Path(args.work).resolve()
    out = Path(args.out)
    meta_path = Path(args.meta)
    meta: dict = {"nonce": args.nonce, "pytest_exit_code": None, "runner_error": None}

    # Clean environment: nothing inherited is trusted inside the sandbox.
    keep = {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin")}
    os.environ.clear()
    os.environ.update(keep)
    os.environ["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
    os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
    os.environ["HOME"] = "/tmp"
    os.environ["TMPDIR"] = "/tmp"

    try:
        test_paths = json.loads(args.test_paths)
        python_paths = json.loads(args.python_paths)
        allowed_plugins = json.loads(args.allowed_plugins)
        base_modules = set(json.loads(args.base_modules))
    except (ValueError, TypeError) as exc:
        meta["runner_error"] = f"bad runner arguments: {exc}"
        _write_meta(meta_path, meta)
        return 3

    # Refuse Python startup hijack files anywhere in the snapshot.
    for dirpath, _dirnames, filenames in os.walk(work):
        for name in filenames:
            if name in ("sitecustomize.py", "usercustomize.py"):
                meta["runner_error"] = f"forbidden customize file present: {name}"
                _write_meta(meta_path, meta)
                return 3

    # Import the pytest ecosystem BEFORE any repo path is visible, so a
    # head-added shadow (src/pluggy.py, src/pytest.py, src/_pytest/...)
    # can never execute inside the trusted runner (audit H1).
    try:
        import pytest  # noqa: F401
    except ImportError as exc:
        meta["runner_error"] = f"pytest not available in runner environment: {exc}"
        _write_meta(meta_path, meta)
        return 3
    for _ecosystem in ("pluggy", "iniconfig", "packaging", "pygments",
                       "exceptiongroup", "tomli"):
        try:
            __import__(_ecosystem)
        except ImportError:
            pass

    # Only policy python_paths, validated to stay inside the work dir, and
    # inserted after site-packages so installed modules win over shadows.
    python_path_dirs: list[str] = []
    for entry in python_paths:
        candidate = (work / entry).resolve()
        if candidate != work and work not in candidate.parents:
            meta["runner_error"] = f"python_path escapes work dir: {entry}"
            _write_meta(meta_path, meta)
            return 3
        python_path_dirs.append(str(candidate))
    _insert_python_paths(python_path_dirs)
    sys.meta_path.insert(0, _BaseModuleFinder(base_modules, python_path_dirs))

    os.chdir(work)
    plugin = _CapturePlugin()
    pytest_args = [
        "-c", str(Path(args.cfg).resolve()),
        "-o", "addopts=",
        "-o", "junit_family=xunit2",
        "-p", "no:cacheprovider",
        # One broken module must not abort the whole run: without this,
        # pytest stops at the collection error, the remaining collected
        # tests never run, and JUnit counts no longer match collected
        # nodeids (seen on more-itertools: 1 testcase vs 147 collected).
        "--continue-on-collection-errors",
        "--rootdir", str(work),
        "--basetemp", args.basetemp,
        f"--junitxml={out}",
        "-q",
    ]
    for plugin_name in allowed_plugins:
        pytest_args += ["-p", plugin_name]
    pytest_args.append("--")
    for tp in test_paths:
        pytest_args.append(str((work / tp).resolve()))

    exit_code = pytest.main(pytest_args, plugins=[plugin])
    meta.update({
        "pytest_exit_code": int(exit_code),
        "collected_nodeids": sorted(plugin.collected),
        "outcomes": plugin.outcomes,
        "collection_errors": sorted(plugin.collection_errors),
        "missing_modules": sorted(plugin.missing_modules),
        "error_types": sorted(plugin.error_types),
        "collection_error_missing": plugin.collection_error_missing,
        "failure_texts": plugin.failure_texts,
        "outcome_error_types": plugin.outcome_error_types,
        "failure_frames": plugin.failure_frames,
        "junit_sha256": hashlib.sha256(out.read_bytes()).hexdigest() if out.exists() else None,
    })
    _write_meta(meta_path, meta)
    # Meta written = runner completed; test outcome lives in the meta, so the
    # supervisor can tell infra failure (no meta) from test failure.
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
