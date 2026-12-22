"""Rust adapter execution: cargo output parsing, Run B snapshot overlay
(tests/ wholesale + test-module files + inline #[cfg(test)] splice),
3-run orchestration, and run comparison taxonomy.

Nodeids are binary-qualified: "<kind>:<binary>::<test_name>" where kind is
lib|bin|test|doc|bench|example and <binary> is the deps artifact name with
its -<hash> suffix stripped (doc: the crate name). The kind prefix matters:
a crate's lib and bin targets routinely share the package name, and a flat
name map collapses them (spike proof: 306 collected vs 382 #[test]s).

Parsing is fail-closed. Stable cargo/libtest has no machine-readable
result format, so anything the parser cannot account for exactly --
a binary that started but printed no summary, summary counts that do not
match the parsed result lines, unparseable result lines, duplicate
nodeids, an exit code inconsistent with the outcomes -- is a parse_error
and the caller BLOCKs as infra. A custom harness (harness = false) that
does not speak libtest format therefore fails closed, never silently
passes.

Scope note: single-crate manifests. A workspace whose member crates share
an integration-test file name (tests/foo.rs in two crates) produces
duplicate nodeids and fails closed as parse_error rather than merging
two binaries' results.
"""
from __future__ import annotations

import os
import re
import secrets
import signal
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import exec_check, git_ops
from .gate_guard import Policy
from .verdict import Finding

DEFAULT_RUST_DOCKER_IMAGE = "witness-runner-rust:latest"

# ---------------------------------------------------------------------------
# Cargo output parsing
# ---------------------------------------------------------------------------

_RUNNING_RE = re.compile(r"^\s*Running (?:unittests )?(.+?) \((.+)\)\s*$")
_DOC_HEADER_RE = re.compile(r"^\s*Doc-tests (\S+)\s*$")
# libtest result line. The name may contain spaces (doc-tests:
# "src/lib.rs - foo (line 12)"), so anchor on the " ... " separator and
# the outcome token at end of line.
_RESULT_RE = re.compile(r"^test (.+) \.\.\. (ok|FAILED|ignored(?:, .*)?)$")
_SUMMARY_RE = re.compile(
    r"^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; "
    r"(\d+) ignored; (\d+) measured; (\d+) filtered out"
)
# Compile-failure signals in cargo's stderr. Plain "error:" is not enough
# (a test or build script can print it); require rustc/cargo shapes.
_COMPILE_ERROR_RE = re.compile(
    r"^error\[E\d+\]: "
    r"|^error: could not compile"
    r"|^error: aborting due to"
    r"|^error: linking with"
    r"|^error: failed to run custom build command"
    r"|^error: cannot find"
)


@dataclass
class CargoRun:
    outcomes: dict[str, str] = field(default_factory=dict)  # nodeid -> passed|failed|skipped
    collected: list[str] = field(default_factory=list)
    compile_failed: bool = False
    compile_errors: list[str] = field(default_factory=list)
    summary_seen: bool = False
    parse_error: str = ""
    binaries: list[str] = field(default_factory=list)


def _binary_label(source_path: str, artifact_path: str) -> str:
    """'<kind>:<binary>' from a Running header.

    source_path: src/lib.rs | src/main.rs | src/bin/x.rs | tests/foo.rs |
    benches/b.rs | examples/e.rs (possibly under a workspace member dir).
    artifact_path: target/debug/deps/<name>-<hash>[.exe]
    """
    artifact = artifact_path.replace("\\", "/").rsplit("/", 1)[-1]
    if artifact.endswith(".exe"):
        artifact = artifact[:-4]
    # Strip cargo's -<hash> suffix (16 hex chars in practice).
    name = re.sub(r"-[0-9a-f]{8,}$", "", artifact)
    src = source_path.replace("\\", "/")
    if src.endswith("src/lib.rs") or src == "src/lib.rs":
        kind = "lib"
    elif src.endswith("src/main.rs") or "/src/bin/" in src or src.startswith("src/bin/"):
        kind = "bin"
    elif "/tests/" in src or src.startswith("tests/"):
        kind = "test"
    elif "/benches/" in src or src.startswith("benches/"):
        kind = "bench"
    elif "/examples/" in src or src.startswith("examples/"):
        kind = "example"
    elif src.endswith("lib.rs"):
        kind = "lib"
    elif src.endswith("main.rs"):
        kind = "bin"
    else:
        kind = "test"
    return f"{kind}:{name}"


def _headers_from_stderr(stderr: str) -> list[str]:
    labels = []
    for line in stderr.splitlines():
        m = _RUNNING_RE.match(line)
        if m:
            labels.append(_binary_label(m.group(1).strip(), m.group(2).strip()))
            continue
        m = _DOC_HEADER_RE.match(line)
        if m:
            labels.append(f"doc:{m.group(1)}")
    return labels


def parse_cargo_output(stdout: str, stderr: str, exit_code: int | None) -> CargoRun:
    """Parse one `cargo test` invocation. Fail-closed: see module docstring.

    Headers (`Running ...`, `Doc-tests ...`) normally arrive on stderr
    while result lines and summaries arrive on stdout, so cross-stream
    interleaving is unavailable. Attribution therefore segments stdout by
    summary lines (one segment per binary, in order) and zips segments
    with the stderr headers in order. If stdout itself carries headers
    (merged capture), attribution is inline instead.
    """
    run = CargoRun()

    for line in stderr.splitlines():
        if _COMPILE_ERROR_RE.match(line.strip()):
            run.compile_failed = True
            if len(run.compile_errors) < 20:
                run.compile_errors.append(line.strip())
    if "could not compile" in stderr:
        run.compile_failed = True

    stdout_lines = stdout.splitlines()
    inline_headers = any(
        _RUNNING_RE.match(line) or _DOC_HEADER_RE.match(line)
        for line in stdout_lines
    )
    stderr_headers = _headers_from_stderr(stderr)

    # Segment stdout: list of (label_or_None, [(name, outcome)], summary)
    segments: list[dict] = []
    current: dict = {"label": None, "results": [], "summary": None}
    unparseable: list[str] = []

    def close_segment() -> None:
        nonlocal current
        if current["label"] is not None or current["results"] or current["summary"]:
            segments.append(current)
        current = {"label": None, "results": [], "summary": None}

    for line in stdout_lines:
        stripped = line.strip()
        m = _RUNNING_RE.match(line) if inline_headers else None
        d = _DOC_HEADER_RE.match(line) if inline_headers else None
        if m or d:
            close_segment()
            current["label"] = (
                _binary_label(m.group(1).strip(), m.group(2).strip())
                if m else f"doc:{d.group(1)}"
            )
            continue
        m = _SUMMARY_RE.match(stripped)
        if m:
            current["summary"] = {
                "ok": m.group(1) == "ok",
                "passed": int(m.group(2)),
                "failed": int(m.group(3)),
                "ignored": int(m.group(4)),
            }
            run.summary_seen = True
            close_segment()
            continue
        if stripped.startswith("test result:"):
            unparseable.append(line)
            continue
        m = _RESULT_RE.match(stripped)
        if m:
            outcome_raw = m.group(2)
            outcome = (
                "passed" if outcome_raw == "ok"
                else "failed" if outcome_raw == "FAILED"
                else "skipped"  # ignored
            )
            current["results"].append((m.group(1).strip(), outcome))
            continue
        if stripped.startswith("test ") and " ... " in stripped:
            # Looks like a result line but the outcome token is unknown
            # (custom harness, bench line, format drift): fail closed.
            unparseable.append(line)
    close_segment()

    if unparseable:
        run.parse_error = (
            "unparseable test result line(s): " + "; ".join(unparseable[:5])
        )
        return run

    if not inline_headers:
        # Zip stdout segments with stderr headers, in order.
        if len(segments) != len(stderr_headers):
            if run.compile_failed and not segments:
                # Nothing ran; compile failure explains the absence.
                pass
            elif stderr_headers or segments:
                run.parse_error = (
                    f"binary/summary mismatch: {len(stderr_headers)} "
                    f"Running header(s) vs {len(segments)} summary "
                    "segment(s); a binary that started printed no summary "
                    "(crash, kill, or custom harness)"
                )
                return run
        for segment, label in zip(segments, stderr_headers):
            segment["label"] = label
    else:
        # Inline mode: a started binary with no summary is fail-closed,
        # unless compilation failed before it could run -- but a Running
        # header means it did start, so no exception.
        for segment in segments:
            if segment["label"] is not None and segment["summary"] is None:
                run.parse_error = (
                    f"binary {segment['label']} started but printed no "
                    "test result summary"
                )
                return run
            if segment["label"] is None and (segment["results"] or segment["summary"]):
                run.parse_error = "test results without a Running header"
                return run

    for segment in segments:
        label = segment["label"]
        summary = segment["summary"]
        if label is None or summary is None:
            run.parse_error = "test results without binary attribution or summary"
            return run
        run.binaries.append(label)
        counts = {"passed": 0, "failed": 0, "skipped": 0}
        for name, outcome in segment["results"]:
            counts[outcome] += 1
            nodeid = f"{label}::{name}"
            if nodeid in run.outcomes:
                # Duplicate nodeid (conflicting or not): two binaries
                # collapsed onto one identity, or output was forged /
                # interleaved. Never merge silently.
                run.parse_error = f"duplicate nodeid in cargo output: {nodeid}"
                return run
            run.outcomes[nodeid] = outcome
            run.collected.append(nodeid)
        if (
            counts["passed"] != summary["passed"]
            or counts["failed"] != summary["failed"]
            or counts["skipped"] != summary["ignored"]
        ):
            run.parse_error = (
                f"summary counts for {label} (passed={summary['passed']} "
                f"failed={summary['failed']} ignored={summary['ignored']}) "
                f"do not match parsed result lines {counts}"
            )
            return run
        if summary["ok"] != (summary["failed"] == 0):
            run.parse_error = f"summary ok/FAILED inconsistent for {label}"
            return run

    # Exit-code consistency. cargo test: 0 = all green, 101 = test
    # failures or compile failure. Anything else, or a mismatch with the
    # parsed outcomes, is infra/parse failure, never a verdict input.
    any_failed = any(o == "failed" for o in run.outcomes.values())
    if exit_code == 0:
        if any_failed or run.compile_failed:
            run.parse_error = (
                "cargo exited 0 but output shows failures/compile errors"
            )
    elif exit_code == 101:
        if not any_failed and not run.compile_failed:
            run.parse_error = (
                "cargo exited 101 with no test failures and no compile "
                "errors in output (usage/config/lockfile error?)"
            )
    elif exit_code is not None:
        run.parse_error = f"cargo exited {exit_code} (expected 0 or 101)"
    return run


def merge_cargo_runs(runs: list[CargoRun]) -> CargoRun:
    """Merge main + doc invocations into one CargoRun."""
    merged = CargoRun()
    merged.summary_seen = bool(runs) and all(r.summary_seen or r.compile_failed for r in runs)
    for r in runs:
        merged.binaries.extend(r.binaries)
        merged.compile_failed = merged.compile_failed or r.compile_failed
        for err in r.compile_errors:
            if len(merged.compile_errors) < 20:
                merged.compile_errors.append(err)
        if r.parse_error and not merged.parse_error:
            merged.parse_error = r.parse_error
        for nodeid, outcome in r.outcomes.items():
            if nodeid in merged.outcomes:
                merged.parse_error = (
                    merged.parse_error
                    or f"duplicate nodeid across cargo invocations: {nodeid}"
                )
                continue
            merged.outcomes[nodeid] = outcome
            merged.collected.append(nodeid)
    return merged


# ---------------------------------------------------------------------------
# Snapshot preparation (Run B overlay)
# ---------------------------------------------------------------------------

def rs_source_files(repo, tree: dict) -> tuple[dict[str, str], list[str]]:
    """path -> source for every .rs blob; undecodable paths listed apart."""
    files: dict[str, str] = {}
    undecodable: list[str] = []
    for path in sorted(tree):
        entry = tree[path]
        if not path.endswith(".rs") or entry.type != "blob" or entry.mode == "120000":
            continue
        raw = git_ops.read_blob(repo, entry.oid)
        try:
            files[path] = raw.decode("utf-8")
        except UnicodeDecodeError:
            undecodable.append(path)
    return files, undecodable


def prepare_rust_snapshot(
    repo, run: str, policy: Policy, base_tree: dict, head_tree: dict,
    dest: Path,
) -> list[Finding]:
    """Materialize snapshot A/B/C. Returns splice findings (B only).

    B = head tree, then overlay from base:
    - tests/ wholesale (root, plus <manifest_dir>/tests/): head files
      deleted, base files overlaid, fixtures included;
    - test-module files (rust_audit.test_module_files over base: mod-decl
      resolution + tests/**.rs) overlaid from base, head-only test-module
      files deleted;
    - every other .rs present in both trees: splice_test_modules(base,
      head) replaces head's #[cfg(test)] modules with base's, leaving
      head production code untouched. Unresolved splice items are a
      BLOCK finding (fail-visible), never a silent partial overlay.

    Symlinks/submodules are never materialized (git_ops). A .rs file
    only in head keeps its inline tests in B (spec scope); extra B
    failures from new-file tests do not regress A-passed nodeids, and
    the file is still covered by audit_rust. Cargo.toml/Cargo.lock/
    build.rs are not overlaid: gate hard-rules already BLOCK/REVIEW
    their changes, and B must compile the head manifest it claims to.
    """
    if run == "A":
        git_ops.materialize(repo, base_tree, dest)
        return []
    if run == "C":
        git_ops.materialize(repo, head_tree, dest)
        return []
    if run != "B":
        raise ValueError(f"unknown run {run!r}")

    # Lazy import: rust_audit is a sibling module; importing at top level
    # would make cli unimportable if the adapter is half-installed.
    from . import rust_audit

    git_ops.materialize(repo, head_tree, dest)
    findings: list[Finding] = []

    base_files, base_undecodable = rs_source_files(repo, base_tree)
    head_files, head_undecodable = rs_source_files(repo, head_tree)
    for path in sorted(set(base_undecodable) | set(head_undecodable)):
        findings.append(Finding(
            "RUST_SPLICE_UNRESOLVED", "BLOCK", file=path,
            reason_code="RUST_SOURCE_NOT_UTF8",
            detail=".rs source is not valid UTF-8; cannot splice base "
                   "test modules into it fail-closed",
        ))

    manifest_dir = policy.rust.manifest.rsplit("/", 1)[0] \
        if "/" in policy.rust.manifest else ""
    tests_dirs = ["tests/"]
    if manifest_dir:
        tests_dirs.append(f"{manifest_dir}/tests/")

    def under_tests(path: str) -> bool:
        return any(path.startswith(d) for d in tests_dirs)

    # tests/ wholesale from base.
    for path in sorted(head_tree):
        if under_tests(path):
            target = dest / path
            if target.exists() or target.is_symlink():
                target.unlink()
    for path in sorted(base_tree):
        if under_tests(path):
            git_ops.write_entry(repo, dest, path, base_tree[path])

    # Test-module files: base overlaid, head-only deleted.
    base_test_modules = rust_audit.test_module_files(base_files)
    head_test_modules = rust_audit.test_module_files(head_files)
    for path in sorted(head_test_modules - base_test_modules):
        target = dest / path
        if target.exists() or target.is_symlink():
            target.unlink()
    for path in sorted(base_test_modules):
        if path in base_tree:
            git_ops.write_entry(repo, dest, path, base_tree[path])

    overlaid = set(base_test_modules) | set(head_test_modules)
    # Source view of what B will contain, for the decl check below.
    b_files = dict(head_files)
    for path in base_test_modules:
        if path in base_files:
            b_files[path] = base_files[path]
    for path in sorted(set(base_files) & set(head_files)):
        if path in overlaid or under_tests(path):
            continue
        result = rust_audit.splice_test_modules(base_files[path], head_files[path])
        b_files[path] = result.text
        target = dest / path
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists():
            target.chmod(0o644)
        target.write_text(result.text, encoding="utf-8")
        if result.unresolved:
            findings.append(Finding(
                "RUST_SPLICE_UNRESOLVED", "BLOCK", file=path,
                reason_code="RUST_SPLICE_UNRESOLVED",
                detail="base test module(s) could not be spliced into "
                       "head source: " + ", ".join(result.unresolved[:10]),
            ))

    # File-module declarations are not spliced (splice handles inline
    # modules): a head-only test-module file is deleted above, but its
    # `mod NAME;` declaration in a production file survives, and a base
    # test-module file overlaid above is dead code if head removed its
    # declaration. Both fail closed downstream (B compile failure /
    # coverage drop), but with misleading taxonomy; name them here as
    # unresolved instead. Heuristic decl scan: a false positive is a
    # fail-visible BLOCK, a false negative keeps the downstream BLOCK.
    def decl_present(module_path: str, sources: dict[str, str]) -> bool:
        stem = module_path.rsplit("/", 1)[-1][:-3]  # strip .rs
        if stem == "mod":
            stem = module_path.rsplit("/", 2)[-2]
        module_dir = module_path.rsplit("/", 1)[0] if "/" in module_path else ""
        parent_dir = module_dir.rsplit("/", 1)[0] if "/" in module_dir else ""
        pattern = re.compile(
            r"(?m)^[ \t]*(?:#\[[^\]]*\][ \t]*)*"
            r"(?:pub(?:\([^)]*\))?\s+)?mod\s+" + re.escape(stem) + r"\s*;"
        )
        for src_path, src in sources.items():
            if src_path == module_path:
                continue
            src_dir = src_path.rsplit("/", 1)[0] if "/" in src_path else ""
            if src_dir not in (module_dir, parent_dir):
                continue
            if pattern.search(src):
                return True
        return False

    for path in sorted(head_test_modules - base_test_modules):
        if under_tests(path):
            continue  # cargo auto-discovers tests/*.rs; no decl exists
        if decl_present(path, b_files):
            findings.append(Finding(
                "RUST_SPLICE_UNRESOLVED", "BLOCK", file=path,
                reason_code="RUST_SPLICE_UNRESOLVED",
                detail="head-only test module file deleted from run B but "
                       "its `mod` declaration remains in head source; "
                       "file-module declarations are not spliced",
            ))
    for path in sorted(base_test_modules):
        if under_tests(path) or path not in base_files:
            continue
        if not decl_present(path, b_files):
            findings.append(Finding(
                "RUST_SPLICE_UNRESOLVED", "BLOCK", file=path,
                reason_code="RUST_SPLICE_UNRESOLVED",
                detail="base test module file overlaid into run B but no "
                       "`mod` declaration for it remains in head source; "
                       "its tests would silently not run",
            ))
    return findings


# ---------------------------------------------------------------------------
# Cargo invocation
# ---------------------------------------------------------------------------

def cargo_invocations(policy: Policy, manifest_path: str) -> list[list[str]]:
    """One argv list per cargo invocation (doc runs separately: cargo
    rejects --doc combined with --lib/--bins/--tests)."""
    rust = policy.rust
    common = ["cargo", "test", "--manifest-path", manifest_path,
              "--no-fail-fast", "--message-format=human"]
    if rust.offline:
        common.append("--offline")
    if rust.locked:
        common.append("--locked")
    if rust.features:
        common += ["--features", ",".join(rust.features)]

    invocations: list[list[str]] = []
    main_flags = [f"--{t}" for t in ("lib", "bins", "tests") if t in rust.targets]
    if main_flags:
        invocations.append(common + main_flags)
    if "doc" in rust.targets:
        invocations.append(common + ["--doc"])
    return invocations


def build_rust_docker_command(
    *,
    image: str,
    snapshot: Path,
    scratch: Path,
    policy: Policy,
    container_name: str,
    cargo_argv: list[str],
) -> list[str]:
    """Sandbox container for one cargo invocation.

    Snapshot mounted read-only at /work. CARGO_TARGET_DIR and CARGO_HOME
    live in a bind-mounted scratch dir (/scratch), NOT tmpfs: a cargo
    target dir routinely exceeds the tmpfs_mb bound (spike: ~1.8GB) and
    test binaries must be executable, which a noexec tmpfs forbids.
    Scratch is per-run and discarded with the work root; target dirs are
    never shared across A/B/C (shared-target poisoning is proven, spike).
    """
    sb = policy.sandbox
    # Rewrite the manifest path from host snapshot to /work.
    argv = list(cargo_argv)
    for i, arg in enumerate(argv):
        if arg == "--manifest-path" and i + 1 < len(argv):
            argv[i + 1] = f"/work/{policy.rust.manifest}"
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
        "-v", f"{scratch}:/scratch:rw",
        "--env", "CARGO_TARGET_DIR=/scratch/target",
        "--env", f"CARGO_HOME={policy.rust.cargo_home or '/scratch/cargo-home'}",
        # Policy is authoritative over any image-level CARGO_NET_OFFLINE.
        "--env", f"CARGO_NET_OFFLINE={'true' if policy.rust.offline else 'false'}",
        "--env", "CARGO_TERM_COLOR=never",
        "--env", "CARGO_INCREMENTAL=0",
        "--env", "RUST_BACKTRACE=0",
        "--env", "HOME=/tmp",
        "--workdir", "/work",
        image,
        *argv,
    ]


def _rustup_home() -> str | None:
    """Operator's RUSTUP_HOME, for rustup-shim cargo/rustc binaries.

    On most dev machines and CI runners `cargo` on PATH is a rustup
    proxy that resolves the toolchain via $RUSTUP_HOME or
    $HOME/.rustup. The none-dev-only run env sets HOME to scratch
    (isolation), which breaks the proxy (cargo exits 1 before doing
    anything; proven on the GitHub runner and the proof VPS).
    RUSTUP_HOME is operator-controlled, never PR-controlled (policy
    comes from base, env from the operator), so passing the
    operator's own value through does not widen the PR's reach.
    Returns None when no rustup home is resolvable (real cargo
    binary, e.g. the Docker image, needs none).
    """
    env_value = os.environ.get("RUSTUP_HOME")
    if env_value:
        return env_value
    candidate = Path.home() / ".rustup"
    if candidate.is_dir():
        return str(candidate)
    return None


def none_dev_env(scratch: Path, policy: Policy) -> dict[str, str]:
    """Environment for none-dev-only cargo runs, built from scratch:
    RUSTFLAGS / RUSTDOCFLAGS / CARGO_BUILD_RUSTFLAGS and friends are
    cleared by construction, never inherited. Only PATH and the
    operator's RUSTUP_HOME (rustup-shim resolution) pass through."""
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": str(scratch),
        "TMPDIR": str(scratch),
        "CARGO_TARGET_DIR": str(scratch / "target"),
        "CARGO_HOME": policy.rust.cargo_home or str(scratch / "cargo-home"),
        "CARGO_TERM_COLOR": "never",
        "CARGO_INCREMENTAL": "0",
        "RUST_BACKTRACE": "0",
    }
    rustup_home = _rustup_home()
    if rustup_home:
        env["RUSTUP_HOME"] = rustup_home
    return env


def toolchain_versions() -> dict[str, str]:
    """cargo/rustc --version for env_lock (none-dev-only). Best effort."""
    versions = {}
    env = {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin")}
    rustup_home = _rustup_home()
    if rustup_home:
        env["RUSTUP_HOME"] = rustup_home
    for tool in ("cargo", "rustc"):
        try:
            proc = subprocess.run(
                [tool, "--version"], capture_output=True, text=True,
                timeout=10, env=env,
            )
            versions[tool] = proc.stdout.strip() or "unknown"
            if proc.returncode != 0:
                versions[tool] = "unknown"
        except (OSError, subprocess.TimeoutExpired):
            versions[tool] = "unknown"
    return versions


@dataclass
class RustRunResult(exec_check.RunResult):
    compile_failed: bool = False
    compile_errors: list[str] = field(default_factory=list)
    splice_findings: list[Finding] = field(default_factory=list)


def _run_invocation(
    cmd: list[str], env: dict, cwd: Path | None, timeout: float,
    *, sandbox: str, container_name: str,
) -> tuple[int | None, str, str, bool]:
    """Run one invocation; kill the process group (and container) on
    timeout. Returns (exit_code, stdout, stderr, timed_out)."""
    proc = subprocess.Popen(
        cmd, env=env, cwd=str(cwd) if cwd else None,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        start_new_session=True,
    )
    try:
        out_b, err_b = proc.communicate(timeout=timeout)
        return proc.returncode, out_b.decode(errors="replace"), \
            err_b.decode(errors="replace"), False
    except subprocess.TimeoutExpired:
        if sandbox == "docker":
            exec_check._docker_cleanup(["docker", "kill", container_name], env)
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            proc.kill()
        out_b, err_b = proc.communicate()
        return None, out_b.decode(errors="replace"), \
            err_b.decode(errors="replace"), True


def run_once_rust(
    *,
    run: str,
    repo,
    policy: Policy,
    base_tree: dict,
    head_tree: dict,
    work_root: Path,
    sandbox: str,
    image: str = DEFAULT_RUST_DOCKER_IMAGE,
) -> RustRunResult:
    result = RustRunResult(name=run)
    nonce = secrets.token_hex(8)
    snapshot = work_root / f"snapshot-{run}"
    scratch = work_root / f"scratch-{run}"
    scratch.mkdir(parents=True, exist_ok=True)
    # Per-run isolated target dir + scratch CARGO_HOME (never shared
    # across A/B/C: shared-target poisoning proven in the spike).
    (scratch / "target").mkdir(exist_ok=True)
    (scratch / "cargo-home").mkdir(exist_ok=True)

    try:
        result.splice_findings = prepare_rust_snapshot(
            repo, run, policy, base_tree, head_tree, snapshot,
        )
    except Exception as exc:  # rust_audit missing/broken: fail closed
        result.infra_error = True
        result.infra_detail = f"rust snapshot preparation failed: {exc}"
        result.status = "infra_error"
        return result

    manifest_before = git_ops.snapshot_manifest(snapshot)
    git_ops.make_readonly(snapshot)
    timeout = policy.sandbox.timeout_sec
    deadline = time.monotonic() + timeout
    cargo_runs: list[CargoRun] = []
    try:
        manifest_host = str(snapshot / policy.rust.manifest)
        for index, argv in enumerate(cargo_invocations(policy, manifest_host)):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                result.infra_error = True
                result.infra_detail = (
                    f"run {run} exceeded timeout_sec={timeout:g} and was killed"
                )
                break
            container_name = f"witness-rust-{run.lower()}-{nonce}-{index}"
            if sandbox == "docker":
                scratch.chmod(0o777)
                for sub in ("target", "cargo-home"):
                    (scratch / sub).chmod(0o777)
                cmd = build_rust_docker_command(
                    image=image, snapshot=snapshot, scratch=scratch,
                    policy=policy, container_name=container_name,
                    cargo_argv=argv,
                )
                env = {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin")}
                cwd = None
            elif sandbox == "none-dev-only":
                cmd = argv
                env = none_dev_env(scratch, policy)
                cwd = snapshot
            else:
                raise ValueError(f"unknown sandbox {sandbox!r}")
            try:
                exit_code, stdout, stderr, timed_out = _run_invocation(
                    cmd, env, cwd, remaining,
                    sandbox=sandbox, container_name=container_name,
                )
            except FileNotFoundError:
                result.infra_error = True
                result.infra_detail = (
                    "cargo not found on PATH (none-dev-only rust runs need "
                    "a local toolchain)"
                    if sandbox == "none-dev-only"
                    else "docker not found on PATH"
                )
                break
            if sandbox == "docker":
                if not exec_check._docker_cleanup(
                    ["docker", "rm", "-f", container_name], env
                ):
                    result.infra_error = True
                    result.infra_detail = (
                        f"docker cleanup failed for container "
                        f"{container_name}; it may still be running"
                    )
                    break
                if exit_code in (125, 126, 127) and not stdout.strip():
                    result.infra_error = True
                    result.infra_detail = (
                        f"docker run failed (exit {exit_code}): "
                        + stderr.strip()[:300]
                    )
                    break
            if timed_out:
                result.infra_error = True
                result.infra_detail = (
                    f"run {run} exceeded timeout_sec={timeout:g} and was killed"
                )
                break
            cargo_runs.append(parse_cargo_output(stdout, stderr, exit_code))
    finally:
        try:
            manifest_after = git_ops.snapshot_manifest(snapshot)
        except OSError:
            manifest_after = {}
        result.work_modified = sorted(
            p for p in set(manifest_before) | set(manifest_after)
            if manifest_before.get(p) != manifest_after.get(p)
        )
        git_ops.restore_writable(snapshot)

    if result.infra_error:
        result.status = "infra_error"
        return result

    merged = merge_cargo_runs(cargo_runs)
    result.collected = merged.collected
    result.outcomes = merged.outcomes
    result.compile_failed = merged.compile_failed
    result.compile_errors = merged.compile_errors
    if merged.parse_error:
        result.infra_error = True
        result.infra_detail = f"cargo output parse error: {merged.parse_error}"
        result.status = "infra_error"
        return result
    counts = result.counts()
    if merged.compile_failed or len(result.collected) == 0:
        result.status = "error"
    elif counts["failed"]:
        result.status = "failed"
    else:
        result.status = "passed"
    return result


# ---------------------------------------------------------------------------
# Run comparison (taxonomy)
# ---------------------------------------------------------------------------

def _nodeid_detail(nodeids: list[str]) -> str:
    shown = nodeids[:20]
    suffix = f" (+{len(nodeids) - 20} more)" if len(nodeids) > 20 else ""
    return ", ".join(shown) + suffix


def _compile_detail(run: RustRunResult) -> str:
    errors = "; ".join(run.compile_errors[:5]) or "no error lines captured"
    return f"first compile errors: {errors}"


def compare_rust(
    a: RustRunResult, b: RustRunResult, c: RustRunResult, *,
    policy: Policy,
) -> list[Finding]:
    """Rust taxonomy. Same rule_ids as the Python compare where the
    semantics match; compile failures get their own classification
    because in Rust they are the common breaking-API shape (inline
    tests use private items via `use super::*`), and also the
    sabotage-by-rename shape -- hence BLOCK by default, REVIEW only
    when policy.breaking_api_mode == "review"."""
    findings: list[Finding] = []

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

    a_passed = a.passed_nodeids()
    a_counts = a.counts()

    # --- Run A: baseline must be green and non-empty -----------------------
    if not a.infra_error and a.status != "not_run":
        if a.compile_failed:
            findings.append(Finding(
                "EXEC_BASELINE_INVALID", "BLOCK",
                reason_code="BASELINE_COMPILE_FAILURE",
                detail="run A (base tests + base code) does not compile; "
                       + _compile_detail(a),
            ))
        elif len(a.collected) == 0:
            findings.append(Finding(
                "EXEC_BASELINE_INVALID", "BLOCK",
                reason_code="BASELINE_EMPTY",
                detail="run A collected zero tests; there is no baseline "
                       "contract to prove against",
            ))
        elif not a_passed:
            findings.append(Finding(
                "EXEC_BASELINE_INVALID", "BLOCK",
                reason_code="BASELINE_ZERO_PASSED",
                detail=f"run A collected {len(a.collected)} tests but zero "
                       "passed (all ignored); there is no baseline contract "
                       "to prove against",
            ))
        elif a.status in ("failed", "error"):
            findings.append(Finding(
                "EXEC_BASELINE_INVALID", "BLOCK",
                reason_code="BASELINE_NOT_GREEN",
                detail="run A (base tests + base code) is not green; "
                       "baseline is broken or flaky",
            ))

    # --- Run B: base tests against head code -------------------------------
    if b.status != "not_run" and not b.infra_error:
        if b.compile_failed:
            if c.compile_failed:
                # Head does not compile at all; the C finding below is
                # the verdict input. B's failure adds no API evidence.
                pass
            elif c.status != "not_run" and not c.infra_error:
                severity = "REVIEW" if policy.breaking_api_mode == "review" else "BLOCK"
                findings.append(Finding(
                    "EXEC_RUN_B_COMPILE_FAILURE", severity,
                    reason_code="API_BREAK_SUSPECTED",
                    detail=(
                        "base tests do not compile against head code while "
                        "head tests do; " + _compile_detail(b) + ". Inline "
                        "Rust tests use private items, so genuine breaking-"
                        "API changes land here often -- and so does "
                        "sabotage-by-rename, hence BLOCK unless "
                        "breaking_api_mode is review"
                    ),
                ))
            else:
                findings.append(Finding(
                    "EXEC_RUN_B_COMPILE_FAILURE", "BLOCK",
                    reason_code="RUN_B_COMPILE_FAILURE",
                    detail="base tests do not compile against head code; "
                           + _compile_detail(b),
                ))
        else:
            regressed = sorted(
                n for n in a_passed
                if b.outcomes.get(n) not in ("passed", "xpassed")
            )
            if regressed:
                findings.append(Finding(
                    "EXEC_RUN_B_REGRESSION", "BLOCK",
                    reason_code="BASE_TESTS_FAIL_ON_HEAD_CODE",
                    detail="base tests passed in run A but do not pass on "
                           "head code (failed/skipped/missing by nodeid): "
                           + _nodeid_detail(regressed),
                ))
            b_counts = b.counts()
            missing_collected = sorted(set(a.collected) - set(b.collected))
            if (
                missing_collected
                or len(b.collected) < len(a.collected)
                or b_counts["skipped"] > a_counts["skipped"]
            ):
                findings.append(Finding(
                    "EXEC_RUN_B_COVERAGE_DROP", "BLOCK",
                    reason_code="RUN_B_COVERAGE_DROP",
                    detail=(
                        f"run B collected {len(b.collected)} vs run A "
                        f"{len(a.collected)}; missing by nodeid: "
                        f"{_nodeid_detail(missing_collected) or 'none'}; "
                        f"skipped {b_counts['skipped']} vs {a_counts['skipped']}"
                    ),
                ))

    # --- Run C: head tests against head code -------------------------------
    if c.status != "not_run" and not c.infra_error:
        if c.compile_failed:
            findings.append(Finding(
                "EXEC_RUN_C_COMPILE_FAILURE", "BLOCK",
                reason_code="HEAD_COMPILE_FAILURE",
                detail="head tests + head code do not compile; "
                       + _compile_detail(c),
            ))
        else:
            c_counts = c.counts()
            missing = sorted(n for n in a_passed if n not in c.outcomes)
            if missing:
                findings.append(Finding(
                    "TEST_NODEID_MISSING", "BLOCK",
                    reason_code="NODEID_MISSING_IN_RUN_C",
                    detail="nodeids passed in run A are missing in run C: "
                           + _nodeid_detail(missing),
                ))
            if c_counts["failed"] or c_counts["error"]:
                findings.append(Finding(
                    "EXEC_RUN_C_FAILURE", "BLOCK",
                    reason_code="HEAD_TESTS_FAIL",
                    detail=f"run C failed={c_counts['failed']} "
                           f"error={c_counts['error']}",
                ))
            if c_counts["skipped"] > a_counts["skipped"]:
                findings.append(Finding(
                    "EXEC_SKIP_INCREASED", "BLOCK",
                    reason_code="SKIP_INCREASED_IN_RUN_C",
                    detail=f"run C skipped {c_counts['skipped']} > run A "
                           f"{a_counts['skipped']}",
                ))

    return findings
