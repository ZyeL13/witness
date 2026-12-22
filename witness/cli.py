"""CLI entrypoint and verify pipeline.

Exit codes: 0 PASS, 1 BLOCK (including fail-closed infra/policy errors),
2 REVIEW. --out must live outside the inspected repo and must not be a symlink.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import os
import platform
import secrets
import shutil
import sys
import tempfile
import time
from pathlib import Path

from . import ast_audit, exec_check, gate_guard, git_ops, rust_exec
from .gate_guard import DepInfo, Policy
from .verdict import Finding, build_report

NONE_DEV_WARNING = (
    "WARNING: --sandbox none-dev-only executes untrusted head code WITHOUT "
    "isolation. Local developer use only; never for untrusted PRs in CI."
)


def _env_lock_sha256(sandbox: str, image: str, adapter: str = "python") -> str:
    try:
        pytest_version = importlib.metadata.version("pytest")
    except importlib.metadata.PackageNotFoundError:
        pytest_version = "unknown"
    payload = {
        "python": platform.python_version(),
        "pytest": pytest_version,
        "sandbox": sandbox,
        # Immutable image ID, not the movable tag (audit M7).
        "image": exec_check.docker_image_id(image) if sandbox == "docker" else None,
    }
    if adapter == "rust":
        # Adapter + toolchain identity. Python payloads stay byte-identical
        # to pre-rust reports. In docker mode the image ID pins the
        # toolchain; none-dev-only records local cargo/rustc versions
        # (best effort, "unknown" fallback).
        payload["adapter"] = "rust"
        if sandbox == "none-dev-only":
            payload.update(rust_exec.toolchain_versions())
    blob = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(blob).hexdigest()


def _write_report_atomic(out: Path, report: dict) -> None:
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_name(out.name + f".tmp-{secrets.token_hex(4)}")
    tmp.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    os.replace(tmp, out)


def _missing_explained(missing_nodeids, collection_errors) -> bool:
    """Every missing nodeid belongs to a module that failed collection."""
    for nodeid in missing_nodeids:
        nodeid_file = nodeid.split("::", 1)[0]
        if not any(
            nodeid_file == err or nodeid_file.startswith(err.rstrip("/") + "/")
            for err in collection_errors
        ):
            return False
    return True


def _reconcile(
    findings: list[Finding],
    *,
    runs: dict[str, exec_check.RunResult],
    flags: dict,
    policy: Policy,
    dep_info: DepInfo,
    signature_changes: dict[str, set[str]],
) -> list[Finding]:
    """Reconcile static findings with execution evidence (spec section 6)."""
    import re

    a, b, c = runs["A"], runs["B"], runs["C"]
    out = list(findings)

    # Parametrize refactor: AST deletions explained by verified parametrize
    # replacement downgrade, scoped per symbol (audit M2 residual): the
    # deleted name must relate to a newly parametrized test in the same
    # file. Unrelated same-file deletions stay BLOCK.
    if flags.get("parametrize_ok"):
        parametrize_files = flags.get("parametrize_files") or {}
        out = [
            f for f in out
            if not (f.rule_id == "AST_TEST_DELETED_OR_RENAMED"
                    and exec_check._parametrize_related(
                        f.symbol or "", parametrize_files.get(f.file) or set()))
        ]

    # Shadow module escalates if run B actually regressed.
    b_regressed = any(f.rule_id == "EXEC_RUN_B_REGRESSION" for f in out)
    if b_regressed:
        for f in out:
            if f.rule_id == "AST_SHADOW_MODULE":
                f.severity = "BLOCK"
                f.reason_code = "SHADOW_WITH_RUN_B_REGRESSION"

    # Dependency mismatch (audit M1): downgrade ONLY when B/C problems are
    # exclusively missing-module collection errors for the new dependency.
    # Independent failures, setup/teardown errors, unexplained missing
    # nodeids, or increased skips keep their BLOCK findings.
    exec_block_rules = {
        "EXEC_RUN_B_REGRESSION", "EXEC_RUN_B_COVERAGE_DROP",
        "EXEC_RUN_C_FAILURE", "TEST_NODEID_MISSING", "EXEC_SKIP_INCREASED",
    }
    other_block = any(
        f.severity == "BLOCK" and f.rule_id not in exec_block_rules for f in out
    )
    missing = set(b.missing_modules) | set(c.missing_modules)
    a_passed = a.passed_nodeids()

    def _run_dep_only(run) -> bool:
        counts = run.counts()
        if counts["failed"] or run.infra_error:
            return False
        # Setup/teardown/call errors are independent problems, not the
        # missing import (collection errors are counted separately).
        if any(o == "error" for o in run.outcomes.values()):
            return False
        # Every collection error must name only new-dependency modules.
        if len(run.collection_error_missing) != len(run.collection_errors):
            return False
        for modules in run.collection_error_missing:
            if not modules or not set(modules) <= dep_info.new_dep_names:
                return False
        # Every A-passed nodeid absent here must belong to a module that
        # failed collection for the missing dependency.
        absent = [n for n in a_passed if n not in run.outcomes]
        return _missing_explained(absent, run.collection_errors)

    dep_mismatch = bool(
        policy.allow_dep_mismatch_review
        and dep_info.new_dep_names
        and missing
        and missing <= dep_info.new_dep_names
        and not other_block
        and a.status == "passed"
        and (b.collection_errors or c.collection_errors)
        and _run_dep_only(b)
        and _run_dep_only(c)
        # Increased skips cannot be caused by a collection error.
        and not any(f.rule_id == "EXEC_SKIP_INCREASED" for f in out)
    )
    if dep_mismatch:
        out = [f for f in out if f.rule_id not in exec_block_rules]
        out.append(Finding(
            "DEP_ENV_MISMATCH", "REVIEW",
            reason_code="NEW_DEPENDENCY_NOT_IN_ENV",
            detail="new dependency not present in locked environment: "
                   + ", ".join(sorted(missing))
                   + "; rebuild the base image and re-run",
        ))
        return out

    # Breaking API change (audit M3): downgrade only when EVERY regressed
    # nodeid's failure actually references a symbol whose signature
    # changed, with a breaking-API error type.
    regressed = sorted(
        n for n in a_passed if b.outcomes.get(n) not in ("passed", "xpassed")
    )
    api_types = {"TypeError", "ImportError", "AttributeError"}

    def _nodeid_api_explained(nodeid: str) -> bool:
        # Frame evidence only (audit M3 residuals): the exception
        # message is head-controlled text and proves nothing. A
        # regression is explained when a traceback frame either
        # executes inside the changed symbol in the production file
        # where its signature changed, or makes a top-level call to
        # that symbol on the failing line (the genuine
        # missing-argument TypeError shape, where the frame is the
        # call site). A call nested in a Raise does not tie.
        types = set(b.outcome_error_types.get(nodeid, []))
        frames = b.failure_frames.get(nodeid, [])
        if not types & api_types:
            # Collection-error regression: frames/types recorded under
            # the module nodeid.
            nodeid_file = nodeid.split("::", 1)[0]
            frames = b.failure_frames.get(nodeid_file, frames)
            text = b.failure_texts.get(nodeid_file, "")
            types = set(re.findall(
                r"(TypeError|ImportError|AttributeError)\b", text))
            if not types & api_types:
                return False
        for symbol, files in signature_changes.items():
            for frame in frames:
                frame_path = str(frame.get("path", "")).replace("\\", "/")
                if frame.get("function") == symbol and any(
                    frame_path == f or frame_path.endswith("/" + f)
                    for f in files
                ):
                    return True
                # Only a top-level call on the failing line ties: a
                # call nested inside a Raise/other call succeeded on
                # the way to an unrelated failure (audit M3 residual,
                # probe S8). Old metas without top_callees never tie
                # via this branch (fail-closed).
                if symbol in (frame.get("top_callees") or []):
                    return True
        return False

    api_break = bool(
        b_regressed
        and signature_changes
        and regressed
        and all(_nodeid_api_explained(n) for n in regressed)
        and c.status == "passed"
    )
    if api_break:
        for f in out:
            if f.rule_id == "EXEC_RUN_B_REGRESSION":
                f.reason_code = "API_BREAK_SUSPECTED"
                f.detail += (
                    "; signature changed in production diff: "
                    + ", ".join(sorted(signature_changes)[:10])
                )
                if policy.breaking_api_mode == "review":
                    f.severity = "REVIEW"
    return out


def _run_rust_pipeline(
    *,
    repo_path: Path,
    base_sha: str,
    head_sha: str,
    policy: Policy,
    base_tree: dict,
    head_tree: dict,
    sandbox: str,
    image: str,
    runs: dict[str, exec_check.RunResult],
    findings: list[Finding],
) -> bool:
    """Rust adapter pipeline: gate + audit_rust + 3 cargo runs + compare.

    No pytest collection patterns, base config, ast_audit, or Python
    reconciliation (dep-mismatch / parametrize / signature tie-breaks):
    compile-failure taxonomy lives in rust_exec.compare_rust.
    Returns infra_error. Mutates runs/findings in place.
    """
    gate_findings, _dep_info = gate_guard.check_gate(
        repo_path, base_sha, head_sha, policy, base_tree, head_tree,
    )
    findings.extend(gate_findings)

    base_files, _ = rust_exec.rs_source_files(repo_path, base_tree)
    head_files, _ = rust_exec.rs_source_files(repo_path, head_tree)
    try:
        from . import rust_audit

        findings.extend(rust_audit.audit_rust(base_files, head_files))
    except Exception as exc:  # missing/broken audit module: fail closed
        findings.append(Finding(
            "EXEC_INFRA_ERROR", "BLOCK",
            reason_code="RUST_AUDIT_UNAVAILABLE",
            detail=f"rust audit failed to run: {exc}",
        ))
        return True

    infra_error = False
    work_root = Path(tempfile.mkdtemp(prefix="witness-rust-"))
    try:
        for name in ("A", "B", "C"):
            runs[name] = rust_exec.run_once_rust(
                run=name, repo=repo_path, policy=policy,
                base_tree=base_tree, head_tree=head_tree,
                work_root=work_root, sandbox=sandbox, image=image,
            )
            findings.extend(runs[name].splice_findings)
            if runs[name].infra_error:
                infra_error = True
                break  # fail-closed; remaining runs stay not_run
    finally:
        for snapshot in work_root.glob("snapshot-*"):
            git_ops.restore_writable(snapshot)
        shutil.rmtree(work_root, ignore_errors=True)

    findings.extend(rust_exec.compare_rust(
        runs["A"], runs["B"], runs["C"], policy=policy,
    ))
    return infra_error


def verify(
    repo: str | Path,
    base_ref: str,
    head_ref: str,
    out_path: str | Path,
    sandbox: str = "docker",
    image: str | None = None,
) -> tuple[int, dict | None]:
    """Run the full pipeline. Returns (exit_code, report or None).

    Report is None only when --out itself is rejected (inside repo/symlink),
    in which case nothing is written and exit code is 1.

    image=None means "adapter default": witness-runner:latest for python,
    witness-runner-rust:latest for rust. An explicit image always wins.
    """
    started = time.monotonic()
    nonce = secrets.token_hex(8)
    # --repo may point inside the worktree (monorepo subdir): audit the
    # whole worktree, and check --out against its root (audit H4).
    try:
        repo_path = git_ops.worktree_root(Path(repo).resolve())
    except git_ops.GitError:
        repo_path = Path(repo).resolve()
    out = Path(out_path)

    # --out guards, before anything else.
    if out.is_symlink():
        print(f"error: --out must not be a symlink: {out}", file=sys.stderr)
        return 1, None
    out_resolved = (out.parent.resolve() / out.name) if str(out.parent) else Path.cwd() / out.name
    try:
        out_resolved.relative_to(repo_path)
        print(f"error: --out must be outside the inspected repo: {out}", file=sys.stderr)
        return 1, None
    except ValueError:
        pass

    if sandbox == "none-dev-only":
        print(NONE_DEV_WARNING, file=sys.stderr)

    runs: dict[str, exec_check.RunResult] = {
        name: exec_check.RunResult(name=name) for name in ("A", "B", "C")
    }
    findings: list[Finding] = []
    base_sha = head_sha = ""
    policy_sha256 = hashlib.sha256(b"").hexdigest()
    infra_error = False
    adapter = "python"
    # Resolved after policy load (adapter default); python default until
    # then so early fail-closed reports still carry a sane env lock.
    resolved_image = image if image is not None else exec_check.DEFAULT_DOCKER_IMAGE

    def finish() -> tuple[int, dict]:
        report = build_report(
            base_sha=base_sha,
            head_sha=head_sha,
            policy_sha256=policy_sha256,
            env_lock_sha256=_env_lock_sha256(sandbox, resolved_image, adapter),
            runs={name: runs[name].summary() for name in ("A", "B", "C")},
            findings=findings,
            infra_error=infra_error,
            nonce=nonce,
            duration_ms=int((time.monotonic() - started) * 1000),
        )
        _write_report_atomic(out_resolved, report)
        _print_summary(report, out_resolved)
        return report["exit_code"], report

    # Resolve immutable SHAs once (TOCTOU: later ref moves cannot change
    # what is verified).
    try:
        base_sha = git_ops.resolve_sha(repo_path, base_ref)
        head_sha = git_ops.resolve_sha(repo_path, head_ref)
    except git_ops.GitError as exc:
        infra_error = True
        findings.append(Finding(
            "EXEC_INFRA_ERROR", "BLOCK",
            reason_code="GIT_RESOLVE_FAILED", detail=str(exc),
        ))
        return finish()

    # Policy from base only; missing/invalid fails closed with no exec.
    policy_raw = git_ops.show_file(repo_path, base_sha, ".witness.yml")
    if policy_raw is None:
        findings.append(Finding(
            "POLICY_MISSING", "BLOCK", file=".witness.yml",
            reason_code="POLICY_NOT_IN_BASE",
            detail=".witness.yml not found in base commit; fail-closed, no execution",
        ))
        return finish()
    policy_sha256 = hashlib.sha256(policy_raw).hexdigest()
    try:
        policy = gate_guard.load_policy(policy_raw)
    except gate_guard.PolicyError as exc:
        findings.append(Finding(
            "POLICY_INVALID", "BLOCK", file=".witness.yml",
            reason_code="POLICY_INVALID",
            detail=f"invalid policy in base commit: {exc}",
        ))
        return finish()
    adapter = policy.adapter
    if image is None and adapter == "rust":
        resolved_image = rust_exec.DEFAULT_RUST_DOCKER_IMAGE

    try:
        base_tree = git_ops.list_tree(repo_path, base_sha)
        head_tree = git_ops.list_tree(repo_path, head_sha)
    except git_ops.GitError as exc:
        infra_error = True
        findings.append(Finding(
            "EXEC_INFRA_ERROR", "BLOCK",
            reason_code="GIT_TREE_FAILED", detail=str(exc),
        ))
        return finish()

    if adapter == "rust":
        # Rust analogue of the test_paths check: the manifest must exist
        # in base as a regular file, else it is a policy diagnostic, not
        # a cargo infra error.
        manifest_entry = base_tree.get(policy.rust.manifest)
        if (
            manifest_entry is None
            or manifest_entry.type != "blob"
            or manifest_entry.mode == "120000"
        ):
            findings.append(Finding(
                "POLICY_INVALID", "BLOCK", file=".witness.yml",
                reason_code="MANIFEST_NOT_IN_BASE",
                detail=f"rust.manifest {policy.rust.manifest!r} not present "
                       "as a regular file in base commit; fix the policy "
                       "in base or add the manifest there first",
            ))
            return finish()
        infra_error = _run_rust_pipeline(
            repo_path=repo_path, base_sha=base_sha, head_sha=head_sha,
            policy=policy, base_tree=base_tree, head_tree=head_tree,
            sandbox=sandbox, image=resolved_image,
            runs=runs, findings=findings,
        )
        return finish()

    # test_paths must exist in base; a missing entry is a policy
    # diagnostic, not a pytest infra error (audit LOW, probe S3b).
    missing_test_paths = [
        tp for tp in policy.test_paths
        if tp != "." and not any(
            p == tp or p.startswith(tp.rstrip("/") + "/") for p in base_tree
        )
    ]
    if missing_test_paths:
        findings.append(Finding(
            "POLICY_INVALID", "BLOCK", file=".witness.yml",
            reason_code="TEST_PATH_NOT_IN_BASE",
            detail="test_paths not present in base commit: "
                   + ", ".join(missing_test_paths)
                   + "; fix the policy in base or add the path there first",
        ))
        return finish()

    # Collection scope derived from base config patterns (audit R3),
    # unioned below with files from Run A's actual collected nodeids.
    patterns = gate_guard.parse_collection_patterns(repo_path, base_tree)
    gate_findings, dep_info = gate_guard.check_gate(
        repo_path, base_sha, head_sha, policy, base_tree, head_tree,
        patterns=patterns,
    )
    findings.extend(gate_findings)

    work_root = Path(tempfile.mkdtemp(prefix="witness-"))
    parametrize_files: dict[str, set[str]] = {}
    signature_changes: dict[str, set[str]] = {}
    try:
        cfg_file = exec_check.extract_base_config(repo_path, base_tree, work_root / "cfg")
        # Run A first: its collected nodeids are ground truth for what
        # pytest collects under base policy + base config, and complete
        # the overlay/AST scope for runs B and the static audit.
        runs["A"] = exec_check.run_once(
            run="A", repo=repo_path, policy=policy,
            base_tree=base_tree, head_tree=head_tree,
            work_root=work_root, cfg_file=cfg_file,
            sandbox=sandbox, image=resolved_image, patterns=patterns,
        )
        collected_files = {
            nodeid.split("::", 1)[0] for nodeid in runs["A"].collected
        }
        ast_findings, parametrize_files = ast_audit.audit(
            repo_path, policy, base_tree, head_tree,
            patterns=patterns, collected_files=collected_files,
        )
        signature_changes = ast_audit.changed_signatures(
            repo_path, policy, base_tree, head_tree,
            patterns=patterns, collected_files=collected_files,
        )
        findings.extend(ast_findings)
        if runs["A"].infra_error:
            infra_error = True  # fail-closed; B/C stay not_run
        else:
            for name in ("B", "C"):
                runs[name] = exec_check.run_once(
                    run=name, repo=repo_path, policy=policy,
                    base_tree=base_tree, head_tree=head_tree,
                    work_root=work_root, cfg_file=cfg_file,
                    sandbox=sandbox, image=resolved_image, patterns=patterns,
                    collected_files=collected_files,
                )
                if runs[name].infra_error:
                    infra_error = True
                    break  # fail-closed; remaining runs stay not_run
    finally:
        for snapshot in work_root.glob("snapshot-*"):
            git_ops.restore_writable(snapshot)
        shutil.rmtree(work_root, ignore_errors=True)

    exec_findings, flags = exec_check.compare_runs(
        runs["A"], runs["B"], runs["C"], parametrize_files=parametrize_files
    )
    findings.extend(exec_findings)
    findings = _reconcile(
        findings, runs=runs, flags=flags, policy=policy,
        dep_info=dep_info, signature_changes=signature_changes,
    )
    return finish()


def _print_summary(report: dict, out: Path) -> None:
    canonical = report["canonical"]
    print(f"WITNESS verdict: {report['verdict']} (exit {report['exit_code']})")
    print(f"  base {canonical['base_sha'][:12]}  head {canonical['head_sha'][:12]}")
    for name in ("A", "B", "C"):
        run = canonical["runs"][name]
        print(
            f"  run {name}: {run['status']} collected={run['collected']} "
            f"passed={run['passed']} failed={run['failed']} "
            f"skipped={run['skipped']} xfailed={run['xfailed']}"
        )
    for finding in canonical["findings"]:
        where = finding["file"] or "-"
        if finding["symbol"]:
            where += f"::{finding['symbol']}"
        print(f"  [{finding['severity']}] {finding['rule_id']} {where}: {finding['detail']}")
    print(f"  report: {out}")
    print(f"  digest: {report['report_digest_sha256']}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="witness", description="Deterministic PR integrity gate")
    sub = parser.add_subparsers(dest="command", required=True)
    verify_parser = sub.add_parser("verify", help="verify head against base contract")
    verify_parser.add_argument("--repo", default=".", help="git repository path (default: .)")
    verify_parser.add_argument("--base", required=True, help="base commit or ref")
    verify_parser.add_argument("--head", required=True, help="head commit or ref")
    verify_parser.add_argument("--out", required=True, help="report path, outside the repo")
    verify_parser.add_argument(
        "--sandbox", choices=("docker", "none-dev-only"), default="docker",
        help="docker (default) or none-dev-only (local dev, no isolation)",
    )
    verify_parser.add_argument(
        "--image", default=None,
        help="sandbox image (docker mode); default is adapter-dependent: "
             "witness-runner:latest (python) or "
             "witness-runner-rust:latest (rust)",
    )
    args = parser.parse_args(argv)
    if args.command == "verify":
        exit_code, _report = verify(
            repo=args.repo, base_ref=args.base, head_ref=args.head,
            out_path=args.out, sandbox=args.sandbox, image=args.image,
        )
        return exit_code
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
