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
import hashlib
import json
import os
import re
import sys
from pathlib import Path

_MISSING_MODULE_RE = re.compile(r"No module named ['\"]([A-Za-z0-9_.]+)['\"]")
_ERROR_TYPE_RE = re.compile(
    r"(ModuleNotFoundError|ImportError|TypeError|AttributeError|NameError|"
    r"AssertionError|ValueError|KeyError|IndexError|RuntimeError|"
    r"PermissionError|FileNotFoundError|OSError)\b"
)


class _CapturePlugin:
    """Internal trusted plugin: collected nodeids + per-nodeid outcomes,
    including xfailed/xpassed which JUnit XML cannot represent."""

    def __init__(self) -> None:
        self.collected: list[str] = []
        self.outcomes: dict[str, str] = {}
        self.collection_errors: list[str] = []
        self.missing_modules: set[str] = set()
        self.error_types: set[str] = set()

    def _scan_text(self, text: str) -> None:
        for match in _MISSING_MODULE_RE.findall(text):
            self.missing_modules.add(match.split(".")[0])
        for match in _ERROR_TYPE_RE.findall(text):
            self.error_types.add(match)

    def pytest_collection_finish(self, session) -> None:  # noqa: ANN001
        self.collected = [item.nodeid for item in session.items]

    def pytest_collectreport(self, report) -> None:  # noqa: ANN001
        if report.failed:
            self.collection_errors.append(report.nodeid)
            self._scan_text(str(report.longrepr))

    def pytest_runtest_logreport(self, report) -> None:  # noqa: ANN001
        nodeid = report.nodeid
        wasxfail = getattr(report, "wasxfail", None)
        if report.when == "call":
            if report.passed:
                self.outcomes[nodeid] = "xpassed" if wasxfail else "passed"
            elif report.failed:
                self.outcomes[nodeid] = "failed"
                self._scan_text(str(report.longrepr))
            elif report.skipped:
                self.outcomes[nodeid] = "xfailed" if wasxfail else "skipped"
        elif report.when in ("setup", "teardown"):
            if report.failed:
                # Do not overwrite a call-phase failure with teardown noise,
                # but a setup/teardown failure is an error for this nodeid.
                if self.outcomes.get(nodeid) not in ("failed",):
                    self.outcomes[nodeid] = "error"
                self._scan_text(str(report.longrepr))
            elif report.skipped and nodeid not in self.outcomes:
                self.outcomes[nodeid] = "xfailed" if wasxfail else "skipped"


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

    # Only policy python_paths, validated to stay inside the work dir.
    for entry in reversed(python_paths):
        candidate = (work / entry).resolve()
        if candidate != work and work not in candidate.parents:
            meta["runner_error"] = f"python_path escapes work dir: {entry}"
            _write_meta(meta_path, meta)
            return 3
        sys.path.insert(0, str(candidate))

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

    try:
        import pytest
    except ImportError as exc:
        meta["runner_error"] = f"pytest not available in runner environment: {exc}"
        _write_meta(meta_path, meta)
        return 3

    exit_code = pytest.main(pytest_args, plugins=[plugin])
    meta.update({
        "pytest_exit_code": int(exit_code),
        "collected_nodeids": sorted(plugin.collected),
        "outcomes": plugin.outcomes,
        "collection_errors": sorted(plugin.collection_errors),
        "missing_modules": sorted(plugin.missing_modules),
        "error_types": sorted(plugin.error_types),
        "junit_sha256": hashlib.sha256(out.read_bytes()).hexdigest() if out.exists() else None,
    })
    _write_meta(meta_path, meta)
    # Meta written = runner completed; test outcome lives in the meta, so the
    # supervisor can tell infra failure (no meta) from test failure.
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
