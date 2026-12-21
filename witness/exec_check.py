"""3-run execution orchestration (A base/base, B base-tests/head-code,
C head/head), sandbox command construction, and run comparison.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import time
import tomllib
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

from . import git_ops
from .gate_guard import CONFIG_BASENAMES, CollectionPatterns, Policy
from .verdict import Finding

RUNNER_PATH = Path(__file__).resolve().parent / "runner.py"
DEFAULT_DOCKER_IMAGE = "witness-runner:latest"


@dataclass
class RunResult:
    name: str  # A | B | C
    status: str = "not_run"  # passed | failed | error | infra_error | not_run
    collected: list[str] = field(default_factory=list)
    outcomes: dict[str, str] = field(default_factory=dict)
    collection_errors: list[str] = field(default_factory=list)
    missing_modules: list[str] = field(default_factory=list)
    error_types: list[str] = field(default_factory=list)
    collection_error_missing: list[list[str]] = field(default_factory=list)
    failure_texts: dict[str, str] = field(default_factory=dict)
    outcome_error_types: dict[str, list[str]] = field(default_factory=dict)
    # nodeid -> [{path, lineno, function, callees}] from the runner's
    # traceback capture; breaking-API tie evidence (audit M3 residual).
    failure_frames: dict[str, list[dict]] = field(default_factory=dict)
    pytest_exit_code: int | None = None
    infra_error: bool = False
    infra_detail: str = ""
    work_modified: list[str] = field(default_factory=list)

    def counts(self) -> dict[str, int]:
        c = {"collected": len(self.collected), "passed": 0, "failed": 0,
             "error": 0, "skipped": 0, "xfailed": 0}
        for outcome in self.outcomes.values():
            if outcome in ("passed", "xpassed"):
                c["passed"] += 1
            elif outcome in c:
                c[outcome] += 1
        c["error"] += len(self.collection_errors)
        return c

    def summary(self) -> dict:
        return {
            "status": self.status,
            **self.counts(),
            "nodeids": sorted(self.collected),
        }

    def passed_nodeids(self) -> set[str]:
        return {n for n, o in self.outcomes.items() if o in ("passed", "xpassed")}


# --------------------------------------------------------------------------
# Snapshot preparation
# --------------------------------------------------------------------------

def _is_overlay_path(
    path: str,
    policy: Policy,
    patterns: CollectionPatterns | None = None,
    collected_files: set[str] | None = None,
) -> bool:
    """Run B overlay scope = collection scope (audit M5/R1/R3): every
    file pytest can collect under base policy + base config overlays
    from base, whatever its name; head-only collected files are
    deleted. Files seen in Run A's nodeids overlay even if no pattern
    predicts them (custom collection hooks in base conftest)."""
    basename = path.rsplit("/", 1)[-1]
    if basename == "conftest.py":
        return True
    if "/" not in path and basename in CONFIG_BASENAMES:
        return True
    if collected_files and path in collected_files:
        return True
    patterns = patterns or CollectionPatterns()
    for tp in policy.test_paths:
        if tp == ".":
            if patterns.is_test_file_name(basename):
                return True
        elif path == tp or path.startswith(tp.rstrip("/") + "/"):
            return True
    return False


def base_top_level_modules(policy: Policy, base_tree: dict) -> list[str]:
    """Project's own top-level modules in base, under policy python_paths.
    The runner promotes exactly these over installed distributions (H1)."""
    modules: set[str] = set()
    for path, entry in base_tree.items():
        # A base symlink must not license promotion over an installed
        # distribution: head could replace it with a real shadow module
        # (audit L-new2).
        if getattr(entry, "mode", None) == "120000":
            continue
        for root in policy.python_paths:
            if root == ".":
                rel = path
            elif path.startswith(root.rstrip("/") + "/"):
                rel = path[len(root.rstrip("/")) + 1:]
            else:
                continue
            parts = rel.split("/")
            if len(parts) == 1 and parts[0].endswith(".py"):
                modules.add(parts[0][:-3])
            elif len(parts) == 2 and parts[1] == "__init__.py":
                modules.add(parts[0])
    return sorted(modules)


def prepare_snapshot(
    repo: str | Path,
    run: str,
    policy: Policy,
    base_tree: dict,
    head_tree: dict,
    dest: Path,
    patterns: CollectionPatterns | None = None,
    collected_files: set[str] | None = None,
) -> None:
    """Fresh immutable snapshot per run, from resolved SHAs only.

    Run B: head tree with test_paths, every conftest.py, and root pytest
    config overlaid from base (deleted where absent in base), so head tests
    never enter the regression run.
    """
    if run == "A":
        git_ops.materialize(repo, base_tree, dest)
    elif run == "C":
        git_ops.materialize(repo, head_tree, dest)
    elif run == "B":
        git_ops.materialize(repo, head_tree, dest)
        # Remove overlay paths from the head snapshot file by file. Never
        # rmtree a test_path: with test_paths ["."] that would delete the
        # whole snapshot (audit M5).
        for path in sorted(head_tree):
            if _is_overlay_path(path, policy, patterns, collected_files):
                target = dest / path
                if target.exists() or target.is_symlink():
                    target.unlink()
        # Overlay the same areas from base.
        for path in sorted(base_tree):
            if _is_overlay_path(path, policy, patterns, collected_files):
                git_ops.write_entry(repo, dest, path, base_tree[path])
    else:
        raise ValueError(f"unknown run {run!r}")


def extract_base_config(repo: str | Path, base_tree: dict, cfg_dir: Path) -> Path:
    """Forced pytest config from base: pytest.ini, else pyproject.toml with
    [tool.pytest.ini_options], else setup.cfg/tox.ini, else an empty
    config so head config discovery can never apply. Must mirror
    gate_guard.parse_collection_patterns."""
    cfg_dir.mkdir(parents=True, exist_ok=True)
    if "pytest.ini" in base_tree:
        target = cfg_dir / "pytest.ini"
        target.write_bytes(git_ops.read_blob(repo, base_tree["pytest.ini"].oid))
        return target
    if "pyproject.toml" in base_tree:
        raw = git_ops.read_blob(repo, base_tree["pyproject.toml"].oid)
        try:
            data = tomllib.loads(raw.decode("utf-8"))
        except Exception:
            data = {}
        if isinstance(data.get("tool", {}).get("pytest", {}).get("ini_options"), dict):
            target = cfg_dir / "pyproject.toml"
            target.write_bytes(raw)
            return target
    for name in ("setup.cfg", "tox.ini"):
        if name in base_tree:
            target = cfg_dir / name
            target.write_bytes(git_ops.read_blob(repo, base_tree[name].oid))
            return target
    target = cfg_dir / "pytest.ini"
    target.write_text("[pytest]\n")
    return target


# --------------------------------------------------------------------------
# Runner invocation
# --------------------------------------------------------------------------

def _runner_args(work: str, out: str, meta: str, basetemp: str, cfg: str,
                 nonce: str, policy: Policy,
                 base_modules: list[str] | None = None) -> list[str]:
    return [
        "--work", work,
        "--out", out,
        "--meta", meta,
        "--basetemp", basetemp,
        "--cfg", cfg,
        "--nonce", nonce,
        "--test-paths", json.dumps(policy.test_paths),
        "--python-paths", json.dumps(policy.python_paths),
        "--allowed-plugins", json.dumps(policy.allowed_plugins),
        "--base-modules", json.dumps(base_modules or []),
    ]


def build_docker_command(
    *,
    image: str,
    snapshot: Path,
    out_dir: Path,
    cfg_file: Path,
    nonce: str,
    policy: Policy,
    container_name: str = "witness-run",
    base_modules: list[str] | None = None,
) -> list[str]:
    """Sandbox container per spec section 4 (audit M7 fixes included).

    - Named container, no --rm: the supervisor docker-kills it on timeout
      so it cannot outlive the wall clock, then removes it.
    - /out is a host bind mount the supervisor chmods 0777 so uid 65534
      can write it; bytes are bounded by --ulimit fsize plus a supervisor
      watchdog that kills the container if /out grows past the policy
      bound. (A tmpfs /out + docker cp design was tried first and proven
      broken on real Docker: cp from a tmpfs mount returns empty.)
    - --pull=never: a missing image fails closed instead of pulling an
      unpinned tag over the network.
    """
    sb = policy.sandbox
    return [
        "docker", "run",
        "--name", container_name,
        "--pull=never",
        "--network=none",
        "--user", "65534:65534",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--read-only",
        "--memory", f"{sb.memory_mb}m",
        "--cpus", sb.cpus,
        "--pids-limit", str(sb.pids_limit),
        "--ulimit", f"fsize={sb.tmpfs_mb * 1024 * 1024}",
        "--tmpfs", f"/tmp:rw,noexec,nosuid,size={sb.tmpfs_mb}m",
        "-v", f"{snapshot}:/work:ro",
        "-v", f"{out_dir}:/out:rw",
        "-v", f"{RUNNER_PATH}:/opt/witness_runner.py:ro",
        "-v", f"{cfg_file}:/cfg/{cfg_file.name}:ro",
        "--env", "PYTEST_DISABLE_PLUGIN_AUTOLOAD=1",
        "--env", "PYTHONDONTWRITEBYTECODE=1",
        "--env", "HOME=/tmp",
        image,
        "python", "-I", "/opt/witness_runner.py",
        *_runner_args(
            "/work", f"/out/junit_{nonce}.xml", f"/out/meta_{nonce}.json",
            "/tmp/pt", f"/cfg/{cfg_file.name}", nonce, policy, base_modules,
        ),
    ]


def docker_image_id(image: str) -> str:
    """Immutable image ID/digest for env_lock_sha256 (audit M7: a tag
    string can move under the same report digest)."""
    try:
        proc = subprocess.run(
            ["docker", "image", "inspect", "--format", "{{.Id}}", image],
            capture_output=True, text=True, timeout=30,
            env={"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin")},
        )
    except (OSError, subprocess.TimeoutExpired):
        return f"unresolved:{image}"
    image_id = proc.stdout.strip()
    if proc.returncode != 0 or not image_id:
        return f"unresolved:{image}"
    return image_id


def _docker_cleanup(args: list[str], env: dict) -> bool:
    """docker kill/rm that can never crash verify (audit M7 residual):
    a hung docker CLI returns False and the caller fails closed with a
    report instead of raising TimeoutExpired with no report at all."""
    try:
        proc = subprocess.run(
            args, capture_output=True, timeout=30, env=env,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return proc.returncode == 0


def _validate_run_output(result: RunResult, out_dir: Path, nonce: str) -> None:
    """Supervisor-side validation of meta + JUnit. Anything missing, forged,
    or inconsistent is an infra error (fail-closed)."""
    meta_file = out_dir / f"meta_{nonce}.json"
    junit_file = out_dir / f"junit_{nonce}.xml"
    if not meta_file.exists():
        result.infra_error = True
        result.infra_detail = "runner meta missing (crash, os._exit, or kill)"
        return
    try:
        meta = json.loads(meta_file.read_text())
    except (ValueError, OSError):
        result.infra_error = True
        result.infra_detail = "runner meta is not valid JSON"
        return
    if meta.get("nonce") != nonce:
        result.infra_error = True
        result.infra_detail = "runner meta nonce mismatch"
        return
    if meta.get("runner_error"):
        result.infra_error = True
        result.infra_detail = f"runner refused: {meta['runner_error']}"
        return
    if not junit_file.exists():
        result.infra_error = True
        result.infra_detail = "JUnit XML missing"
        return
    junit_bytes = junit_file.read_bytes()
    if meta.get("junit_sha256") != hashlib.sha256(junit_bytes).hexdigest():
        result.infra_error = True
        result.infra_detail = "JUnit XML digest does not match meta"
        return
    try:
        root = ET.fromstring(junit_bytes)
    except ET.ParseError:
        result.infra_error = True
        result.infra_detail = "JUnit XML is corrupt"
        return
    testcase_count = len(root.findall(".//testcase"))
    collected = meta.get("collected_nodeids") or []
    collection_errors = meta.get("collection_errors") or []
    # Exact count (audit L3): with --continue-on-collection-errors every
    # collected test and every collection error produces exactly one
    # testcase. Any mismatch is EXEC_XML_INVALID, fail-closed.
    if testcase_count != len(collected) + len(collection_errors):
        result.infra_error = True
        result.infra_detail = (
            f"JUnit testcase count {testcase_count} inconsistent with "
            f"collected {len(collected)} + collection errors {len(collection_errors)}"
        )
        return
    outcomes = dict(meta.get("outcomes") or {})
    # Outcome identity: every collected nodeid has exactly one outcome,
    # and no outcome exists for a nodeid that was not collected.
    if len(set(collected)) != len(collected) or set(outcomes) != set(collected):
        result.infra_error = True
        result.infra_detail = "collected nodeids and outcomes do not match by identity"
        return
    result.collected = list(collected)
    result.outcomes = outcomes
    result.collection_errors = list(collection_errors)
    result.missing_modules = list(meta.get("missing_modules") or [])
    result.error_types = list(meta.get("error_types") or [])
    result.collection_error_missing = list(meta.get("collection_error_missing") or [])
    result.failure_texts = dict(meta.get("failure_texts") or {})
    result.outcome_error_types = dict(meta.get("outcome_error_types") or {})
    result.failure_frames = dict(meta.get("failure_frames") or {})
    result.pytest_exit_code = meta.get("pytest_exit_code")
    counts = result.counts()
    # pytest exit code must agree with reported outcomes (audit H3):
    # 0 = collected>0 and nothing failed/errored; 1 = failures/errors;
    # 5 = nothing collected; 2/3/4 (interrupted/internal/usage) = infra.
    failed_or_error = counts["failed"] + counts["error"]
    if failed_or_error:
        expected_exit = 1
    elif len(collected) == 0:
        expected_exit = 5
    else:
        expected_exit = 0
    if result.pytest_exit_code != expected_exit:
        result.infra_error = True
        result.infra_detail = (
            f"pytest exit code {result.pytest_exit_code} inconsistent with "
            f"outcomes (expected {expected_exit}: collected={len(collected)} "
            f"failed={counts['failed']} error={counts['error']})"
        )
        return
    if result.collection_errors or counts["error"] or len(collected) == 0:
        result.status = "error"
    elif counts["failed"]:
        result.status = "failed"
    else:
        result.status = "passed"


def run_once(
    *,
    run: str,
    repo: str | Path,
    policy: Policy,
    base_tree: dict,
    head_tree: dict,
    work_root: Path,
    cfg_file: Path,
    sandbox: str,
    image: str = DEFAULT_DOCKER_IMAGE,
    patterns: CollectionPatterns | None = None,
    collected_files: set[str] | None = None,
) -> RunResult:
    result = RunResult(name=run)
    nonce = secrets.token_hex(8)
    snapshot = work_root / f"snapshot-{run}"
    out_dir = work_root / f"out-{run}"
    out_dir.mkdir(parents=True, exist_ok=True)
    prepare_snapshot(repo, run, policy, base_tree, head_tree, snapshot,
                     patterns=patterns, collected_files=collected_files)
    manifest_before = git_ops.snapshot_manifest(snapshot)
    git_ops.make_readonly(snapshot)

    timeout = policy.sandbox.timeout_sec
    base_modules = base_top_level_modules(policy, base_tree)
    container_name = f"witness-{run.lower()}-{nonce}"
    try:
        if sandbox == "docker":
            cmd = build_docker_command(
                image=image, snapshot=snapshot, out_dir=out_dir,
                cfg_file=cfg_file, nonce=nonce, policy=policy,
                container_name=container_name, base_modules=base_modules,
            )
            env = {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin")}
        elif sandbox == "none-dev-only":
            basetemp = out_dir / "basetemp"
            cmd = [
                sys.executable, "-I", str(RUNNER_PATH),
                *_runner_args(
                    str(snapshot), str(out_dir / f"junit_{nonce}.xml"),
                    str(out_dir / f"meta_{nonce}.json"), str(basetemp),
                    str(cfg_file), nonce, policy, base_modules,
                ),
            ]
            env = {
                "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
                "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
                "PYTHONDONTWRITEBYTECODE": "1",
                "HOME": str(out_dir),
                "TMPDIR": str(out_dir),
            }
        else:
            raise ValueError(f"unknown sandbox {sandbox!r}")

        if sandbox == "docker":
            # /out bind mount must be writable by uid 65534 (audit M7).
            out_dir.chmod(0o777)
        proc = subprocess.Popen(
            cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            start_new_session=True,
        )
        timed_out = False
        out_overflow = False
        out_bound = policy.sandbox.tmpfs_mb * 1024 * 1024
        deadline = time.monotonic() + timeout
        while True:
            try:
                proc.communicate(timeout=0.25)
                break
            except subprocess.TimeoutExpired:
                pass
            if sandbox == "docker":
                # Byte-bound /out: kill the container if untrusted code
                # fills the bind mount past the policy bound (M7).
                total = 0
                for dirpath, _dirnames, filenames in os.walk(out_dir):
                    for name in filenames:
                        try:
                            total += (Path(dirpath) / name).stat().st_size
                        except OSError:
                            pass
                if total > out_bound:
                    out_overflow = True
            if out_overflow or time.monotonic() >= deadline:
                timed_out = not out_overflow
                if sandbox == "docker":
                    # Kill the container itself, not just the client, so
                    # it cannot outlive the wall clock (audit M7). A hung
                    # docker CLI must not crash verify (M7 residual).
                    _docker_cleanup(["docker", "kill", container_name], env)
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    proc.kill()
                try:
                    proc.communicate(timeout=30)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.communicate()
                break
        if sandbox == "docker":
            if not _docker_cleanup(["docker", "rm", "-f", container_name], env):
                # Container may still exist; fail closed, but still emit
                # a report (M7 residual).
                result.infra_error = True
                result.infra_detail = (
                    f"docker cleanup failed for container {container_name}; "
                    "it may still be running"
                )
                result.status = "infra_error"
        if out_overflow:
            result.infra_error = True
            result.infra_detail = (
                f"run {run} exceeded /out byte bound "
                f"({policy.sandbox.tmpfs_mb}MB) and was killed"
            )
            result.status = "infra_error"
            return result
        if timed_out:
            result.infra_error = True
            result.infra_detail = f"run {run} exceeded timeout_sec={timeout:g} and was killed"
            result.status = "infra_error"
            return result
    finally:
        # Snapshot integrity: chmod read-only does not stop root, so prove
        # the snapshot is byte-identical after the run.
        try:
            manifest_after = git_ops.snapshot_manifest(snapshot)
        except OSError:
            manifest_after = {}
        changed = sorted(
            p for p in set(manifest_before) | set(manifest_after)
            if manifest_before.get(p) != manifest_after.get(p)
        )
        result.work_modified = changed
        git_ops.restore_writable(snapshot)

    _validate_run_output(result, out_dir, nonce)
    if result.infra_error:
        result.status = "infra_error"
    return result


# --------------------------------------------------------------------------
# Run comparison (spec section 4 nodeid rules)
# --------------------------------------------------------------------------

def _nodeid_detail(nodeids: list[str]) -> str:
    shown = nodeids[:20]
    suffix = f" (+{len(nodeids) - 20} more)" if len(nodeids) > 20 else ""
    return ", ".join(shown) + suffix


def _parametrize_related(deleted_name: str, parametrized_names: set[str]) -> bool:
    """A deleted test is plausibly replaced by a parametrized test only
    when the names relate by numeric/case suffix: test_add_1..3 ->
    test_add, or the same name gaining cases. Prefix alone does not
    excuse test_add_security (audit M2 residual)."""
    deleted = deleted_name.replace("::", ".").split("[", 1)[0]
    for name in parametrized_names:
        candidate = name.replace("::", ".")
        # Same qualified name gaining cases, or numeric/case suffixes
        # (test_add_1, test_add_case2). A semantic suffix such as
        # test_add_security is a different test, not a replaced case
        # (audit M2 residual, probe S6b).
        if deleted == candidate:
            return True
        if deleted.startswith(candidate + "_"):
            suffix = deleted[len(candidate) + 1:]
            if re.fullmatch(r"\d+|case_?\d*", suffix):
                return True
    return False


def compare_runs(
    a: RunResult, b: RunResult, c: RunResult, *,
    parametrize_files: dict[str, set[str]] | None = None,
) -> tuple[list[Finding], dict]:
    """Returns (findings, flags). Flags drive reconciliation in cli.py:
    parametrize_ok + parametrize_files {file: parametrized test names}
    (per-symbol scoping, audit M2 residual)."""
    parametrize_files = parametrize_files or {}
    findings: list[Finding] = []
    flags: dict = {"parametrize_ok": False, "parametrize_files": parametrize_files}

    for run in (a, b, c):
        if run.infra_error:
            findings.append(Finding(
                "EXEC_INFRA_ERROR", "BLOCK",
                reason_code="RUN_INFRA_ERROR",
                detail=f"run {run.name}: {run.infra_detail}",
            ))
        if run.work_modified:
            findings.append(Finding(
                "EXEC_WORK_MODIFIED", "BLOCK",
                reason_code="SNAPSHOT_MODIFIED_DURING_RUN",
                detail=f"run {run.name} modified its read-only snapshot: "
                       + _nodeid_detail(run.work_modified),
            ))

    if a.status in ("failed", "error"):
        findings.append(Finding(
            "EXEC_BASELINE_INVALID", "BLOCK",
            reason_code="BASELINE_NOT_GREEN",
            detail="run A (base tests + base code) is not green; baseline is broken or flaky",
        ))
    a_passed = a.passed_nodeids()
    if not a.infra_error and a.status != "not_run" and len(a.collected) == 0:
        # Empty baseline proves nothing: fail closed (audit H3).
        findings.append(Finding(
            "EXEC_BASELINE_INVALID", "BLOCK",
            reason_code="BASELINE_EMPTY",
            detail="run A collected zero tests; there is no baseline contract to prove against",
        ))
    elif a.status == "passed" and not a_passed:
        # Zero-passed baseline (all skipped/xfailed) proves nothing
        # either, whatever the collected count (audit R2).
        findings.append(Finding(
            "EXEC_BASELINE_INVALID", "BLOCK",
            reason_code="BASELINE_ZERO_PASSED",
            detail=(
                f"run A collected {len(a.collected)} tests but zero passed "
                "(all skipped/xfailed); there is no baseline contract to "
                "prove against"
            ),
        ))
    a_counts = a.counts()

    # --- Run B: regression against the old contract -------------------------
    if b.status != "not_run" and not b.infra_error:
        # Identity, not totals (audit H2): every A-passed nodeid must be
        # present and passed in B. Missing, skipped, xfailed, failed, or
        # errored all regress; a same-total nodeid swap cannot hide.
        regressed = sorted(
            n for n in a_passed
            if b.outcomes.get(n) not in ("passed", "xpassed")
        )
        if regressed:
            findings.append(Finding(
                "EXEC_RUN_B_REGRESSION", "BLOCK",
                reason_code="BASE_TESTS_FAIL_ON_HEAD_CODE",
                detail="base tests passed in run A but do not pass on head code "
                       "(failed/error/skipped/xfailed/missing by nodeid): "
                       + _nodeid_detail(regressed),
            ))
        b_counts = b.counts()
        missing_collected = sorted(set(a.collected) - set(b.collected))
        coverage_drop = (
            bool(missing_collected)
            or len(b.collected) < len(a.collected)
            or (b_counts["skipped"] + b_counts["xfailed"])
               > (a_counts["skipped"] + a_counts["xfailed"])
            or bool(b.collection_errors)
        )
        if coverage_drop:
            findings.append(Finding(
                "EXEC_RUN_B_COVERAGE_DROP", "BLOCK",
                reason_code="RUN_B_COVERAGE_DROP",
                detail=(
                    f"run B collected {len(b.collected)} vs run A {len(a.collected)}; "
                    f"missing by nodeid: {_nodeid_detail(missing_collected) or 'none'}; "
                    f"skipped+xfailed {b_counts['skipped'] + b_counts['xfailed']} "
                    f"vs {a_counts['skipped'] + a_counts['xfailed']}; "
                    f"collection errors {len(b.collection_errors)}"
                ),
            ))

    # --- Run C: integrity of the new test suite -----------------------------
    if c.status != "not_run" and not c.infra_error:
        c_counts = c.counts()
        b_clean = (
            b.status == "passed"
            and a_passed <= b.passed_nodeids()
        )
        parametrize_ok = bool(
            parametrize_files
            and b_clean
            and c_counts["passed"] >= a_counts["passed"]
            and (c_counts["skipped"] + c_counts["xfailed"])
                <= (a_counts["skipped"] + a_counts["xfailed"])
            and not c.collection_errors
            and c_counts["failed"] == 0
            and c_counts["error"] == 0
        )
        flags["parametrize_ok"] = parametrize_ok

        missing = sorted(n for n in a_passed if n not in c.outcomes)
        if missing:
            # Per-symbol scoping (audit M2 residual): only missing
            # nodeids plausibly replaced by a newly parametrized test in
            # the same file may downgrade; an unrelated same-file
            # deletion stays BLOCK.
            def _explained(nodeid: str) -> bool:
                if not parametrize_ok:
                    return False
                nodeid_file = nodeid.split("::", 1)[0]
                names = parametrize_files.get(nodeid_file) or set()
                deleted = nodeid.split("::", 1)[1] if "::" in nodeid else nodeid
                return _parametrize_related(deleted, names)

            explained = [n for n in missing if _explained(n)]
            unexplained = [n for n in missing if n not in explained]
            if explained:
                findings.append(Finding(
                    "TEST_REPLACED_WITH_PARAMETRIZE", "REVIEW",
                    reason_code="PARAMETRIZE_REFACTOR",
                    detail="base nodeids replaced by parametrized cases; "
                           "run B clean and run C passed >= run A passed: "
                           + _nodeid_detail(explained),
                ))
            if unexplained:
                findings.append(Finding(
                    "TEST_NODEID_MISSING", "BLOCK",
                    reason_code="NODEID_MISSING_IN_RUN_C",
                    detail="nodeids passed in run A are missing in run C: "
                           + _nodeid_detail(unexplained),
                ))
        if c_counts["failed"] or c_counts["error"] or c.collection_errors:
            findings.append(Finding(
                "EXEC_RUN_C_FAILURE", "BLOCK",
                reason_code="HEAD_TESTS_FAIL",
                detail=(
                    f"run C failed={c_counts['failed']} error={c_counts['error']} "
                    f"collection_errors={len(c.collection_errors)}"
                ),
            ))
        if (c_counts["skipped"] + c_counts["xfailed"]) > (a_counts["skipped"] + a_counts["xfailed"]):
            findings.append(Finding(
                "EXEC_SKIP_INCREASED", "BLOCK",
                reason_code="SKIP_INCREASED_IN_RUN_C",
                detail=(
                    f"run C skipped+xfailed {c_counts['skipped'] + c_counts['xfailed']} "
                    f"> run A {a_counts['skipped'] + a_counts['xfailed']}"
                ),
            ))

    return findings, flags
