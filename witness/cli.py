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

from . import ast_audit, exec_check, gate_guard, git_ops
from .gate_guard import DepInfo, Policy
from .verdict import Finding, build_report

NONE_DEV_WARNING = (
    "WARNING: --sandbox none-dev-only executes untrusted head code WITHOUT "
    "isolation. Local developer use only; never for untrusted PRs in CI."
)


def _env_lock_sha256(sandbox: str, image: str) -> str:
    try:
        pytest_version = importlib.metadata.version("pytest")
    except importlib.metadata.PackageNotFoundError:
        pytest_version = "unknown"
    payload = {
        "python": platform.python_version(),
        "pytest": pytest_version,
        "sandbox": sandbox,
        "image": image if sandbox == "docker" else None,
    }
    blob = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(blob).hexdigest()


def _write_report_atomic(out: Path, report: dict) -> None:
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_name(out.name + f".tmp-{secrets.token_hex(4)}")
    tmp.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    os.replace(tmp, out)


def _reconcile(
    findings: list[Finding],
    *,
    runs: dict[str, exec_check.RunResult],
    flags: dict,
    policy: Policy,
    dep_info: DepInfo,
    signature_changes: set[str],
) -> list[Finding]:
    """Reconcile static findings with execution evidence (spec section 6)."""
    a, b, c = runs["A"], runs["B"], runs["C"]
    out = list(findings)

    # Parametrize refactor: AST deletions explained by verified parametrize
    # replacement downgrade to the REVIEW already emitted by compare_runs.
    if flags.get("parametrize_ok"):
        out = [f for f in out if f.rule_id != "AST_TEST_DELETED_OR_RENAMED"]

    # Shadow module escalates if run B actually regressed.
    b_regressed = any(f.rule_id == "EXEC_RUN_B_REGRESSION" for f in out)
    if b_regressed:
        for f in out:
            if f.rule_id == "AST_SHADOW_MODULE":
                f.severity = "BLOCK"
                f.reason_code = "SHADOW_WITH_RUN_B_REGRESSION"

    # Dependency mismatch: new dep + runs fail only on its missing module.
    exec_block_rules = {
        "EXEC_RUN_B_REGRESSION", "EXEC_RUN_B_COVERAGE_DROP",
        "EXEC_RUN_C_FAILURE", "TEST_NODEID_MISSING", "EXEC_SKIP_INCREASED",
    }
    other_block = any(
        f.severity == "BLOCK" and f.rule_id not in exec_block_rules for f in out
    )
    missing = set(b.missing_modules) | set(c.missing_modules)
    dep_mismatch = bool(
        policy.allow_dep_mismatch_review
        and dep_info.new_dep_names
        and missing
        and missing <= dep_info.new_dep_names
        and not other_block
        and not b.infra_error
        and not c.infra_error
        and a.status == "passed"
        # B/C failures must be collection-only (missing import), not real
        # assertion failures on tests that did run.
        and b.counts()["failed"] == 0
        and c.counts()["failed"] == 0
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

    # Breaking API change context / downgrade.
    api_break = bool(
        b_regressed
        and signature_changes
        and set(b.error_types) & {"TypeError", "ImportError", "AttributeError"}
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


def verify(
    repo: str | Path,
    base_ref: str,
    head_ref: str,
    out_path: str | Path,
    sandbox: str = "docker",
    image: str = exec_check.DEFAULT_DOCKER_IMAGE,
) -> tuple[int, dict | None]:
    """Run the full pipeline. Returns (exit_code, report or None).

    Report is None only when --out itself is rejected (inside repo/symlink),
    in which case nothing is written and exit code is 1.
    """
    started = time.monotonic()
    nonce = secrets.token_hex(8)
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

    def finish() -> tuple[int, dict]:
        report = build_report(
            base_sha=base_sha,
            head_sha=head_sha,
            policy_sha256=policy_sha256,
            env_lock_sha256=_env_lock_sha256(sandbox, image),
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

    gate_findings, dep_info = gate_guard.check_gate(
        repo_path, base_sha, head_sha, policy, base_tree, head_tree
    )
    ast_findings, new_parametrize = ast_audit.audit(repo_path, policy, base_tree, head_tree)
    signature_changes = ast_audit.changed_signatures(repo_path, policy, base_tree, head_tree)
    findings.extend(gate_findings)
    findings.extend(ast_findings)

    work_root = Path(tempfile.mkdtemp(prefix="witness-"))
    try:
        cfg_file = exec_check.extract_base_config(repo_path, base_tree, work_root / "cfg")
        for name in ("A", "B", "C"):
            runs[name] = exec_check.run_once(
                run=name, repo=repo_path, policy=policy,
                base_tree=base_tree, head_tree=head_tree,
                work_root=work_root, cfg_file=cfg_file,
                sandbox=sandbox, image=image,
            )
            if runs[name].infra_error:
                infra_error = True
                break  # fail-closed; remaining runs stay not_run
    finally:
        for snapshot in work_root.glob("snapshot-*"):
            git_ops.restore_writable(snapshot)
        shutil.rmtree(work_root, ignore_errors=True)

    exec_findings, flags = exec_check.compare_runs(
        runs["A"], runs["B"], runs["C"], new_parametrize=new_parametrize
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
        "--image", default=exec_check.DEFAULT_DOCKER_IMAGE,
        help="sandbox image containing python + pytest (docker mode)",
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
