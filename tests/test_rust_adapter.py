"""WITNESS v0.3 Rust adapter, part A: policy schema, gate checks, cargo
output parsing, taxonomy, Run B snapshot overlay, CLI dispatch.

No cargo binary exists in the dev VM: cargo is mocked (canned output /
fake executable on PATH) and only parsing+policy+gate+snapshot prep run
for real. Splice integration uses the real witness.rust_audit.
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from witness import cli, gate_guard, git_ops, rust_exec  # noqa: E402
from witness.gate_guard import PolicyError, load_policy  # noqa: E402

RUST_POLICY = """\
schema_version: 1
adapter: rust
breaking_api_mode: "block"
sandbox:
  timeout_sec: 30
"""

CARGO_TOML = """\
[package]
name = "app"
version = "0.1.0"
edition = "2021"

[dependencies]
serde = "1.0"
"""

LIB_RS = """\
pub fn add(a: i32, b: i32) -> i32 { a + b }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn adds() { assert_eq!(add(1, 2), 3); }
}
"""

BASE_FILES = {
    ".witness.yml": RUST_POLICY,
    "Cargo.toml": CARGO_TOML,
    "Cargo.lock": '# lock\n[[package]]\nname = "app"\nversion = "0.1.0"\n',
    "src/lib.rs": LIB_RS,
    "tests/it.rs": "#[test]\nfn integration() { assert_eq!(1 + 1, 2); }\n",
}

GIT_ENV = {
    **os.environ,
    "GIT_AUTHOR_NAME": "witness-test",
    "GIT_AUTHOR_EMAIL": "test@example.invalid",
    "GIT_COMMITTER_NAME": "witness-test",
    "GIT_COMMITTER_EMAIL": "test@example.invalid",
}


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, text=True, env=GIT_ENV,
    )
    assert proc.returncode == 0, proc.stderr
    return proc.stdout.strip()


def _apply(repo: Path, changes: dict) -> None:
    for path, value in changes.items():
        target = repo / path
        if value is None:
            if target.exists() or target.is_symlink():
                target.unlink()
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(value, tuple) and value[0] == "symlink":
            if target.exists() or target.is_symlink():
                target.unlink()
            target.symlink_to(value[1])
        elif isinstance(value, tuple) and value[0] == "exec":
            target.write_text(value[1])
            target.chmod(0o755)
        else:
            target.write_text(value)


def make_repo(tmp_path: Path, head_changes: dict, base_overrides: dict | None = None):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    base_files = dict(BASE_FILES)
    for path, value in (base_overrides or {}).items():
        if value is None:
            base_files.pop(path, None)
        else:
            base_files[path] = value
    _apply(repo, base_files)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "base")
    base_sha = _git(repo, "rev-parse", "HEAD")
    _apply(repo, head_changes)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "head", "--allow-empty")
    head_sha = _git(repo, "rev-parse", "HEAD")
    return repo, base_sha, head_sha


def gate(tmp_path, head_changes, base_overrides=None, policy_yaml=RUST_POLICY):
    repo, base_sha, head_sha = make_repo(tmp_path, head_changes, base_overrides)
    policy = load_policy(policy_yaml.encode())
    findings, dep_info = gate_guard.check_gate(
        repo, base_sha, head_sha, policy,
        git_ops.list_tree(repo, base_sha), git_ops.list_tree(repo, head_sha),
    )
    return findings, dep_info


def rules(findings):
    return {(f.rule_id, f.severity, f.reason_code) for f in findings}


# ---------------------------------------------------------------------------
# Policy schema
# ---------------------------------------------------------------------------

def test_policy_python_defaults_unchanged():
    policy = load_policy(b"")
    assert policy.adapter == "python"
    assert policy.protected_paths == gate_guard.DEFAULT_PROTECTED
    assert policy.forbidden_files == gate_guard.DEFAULT_FORBIDDEN
    # Explicit python adapter behaves identically.
    policy = load_policy(b"adapter: python\n")
    assert policy.protected_paths == gate_guard.DEFAULT_PROTECTED


def test_policy_rust_defaults():
    policy = load_policy(b"adapter: rust\n")
    assert policy.adapter == "rust"
    assert policy.protected_paths == [
        ".witness.yml", ".github/workflows/**", "Cargo.toml", "Cargo.lock",
        "build.rs", "**/build.rs", ".cargo/**", ".witness/**",
        "docker/Dockerfile.rust",
    ]
    assert policy.forbidden_files == []  # sitecustomize default dropped
    assert policy.rust.features == []
    assert policy.rust.targets == ["lib", "bins", "tests"]  # doc opt-in
    assert policy.rust.manifest == "Cargo.toml"
    assert policy.rust.offline is True
    assert policy.rust.locked is True


def test_policy_rust_explicit_protected_paths_honored():
    policy = load_policy(b'adapter: rust\nprotected_paths: [".witness.yml"]\n')
    assert policy.protected_paths == [".witness.yml"]


def test_policy_rust_mapping_parsed():
    policy = load_policy(
        b"adapter: rust\n"
        b"rust:\n"
        b'  features: ["serde/std", "full"]\n'
        b'  targets: ["lib", "doc"]\n'
        b'  manifest: "crates/app/Cargo.toml"\n'
        b"  offline: false\n"
        b"  locked: false\n"
    )
    assert policy.rust.features == ["serde/std", "full"]
    assert policy.rust.targets == ["lib", "doc"]
    assert policy.rust.manifest == "crates/app/Cargo.toml"
    assert policy.rust.offline is False
    assert policy.rust.locked is False


@pytest.mark.parametrize("raw", [
    b"adapter: go\n",
    b"adapter: rust\nrustx: {}\n",                      # unknown top-level key
    b"adapter: rust\nrust:\n  feature: []\n",           # unknown rust key
    b"adapter: rust\nrust: [lib]\n",                    # rust not a mapping
    b'adapter: rust\nrust:\n  features: ["-x"]\n',      # flag injection
    b'adapter: rust\nrust:\n  features: ["a b"]\n',     # whitespace
    b'adapter: rust\nrust:\n  features: "full"\n',      # not a list
    b'adapter: rust\nrust:\n  targets: ["lib", "bench"]\n',
    b"adapter: rust\nrust:\n  targets: []\n",
    b'adapter: rust\nrust:\n  manifest: "../Cargo.toml"\n',
    b'adapter: rust\nrust:\n  manifest: "/abs/Cargo.toml"\n',
    b'adapter: rust\nrust:\n  manifest: "Cargo.lock"\n',
    b"adapter: rust\nrust:\n  offline: yes-please\n",
    b"adapter: rust\nrust:\n  locked: 1\n",
])
def test_policy_rust_validation_fails_closed(raw):
    with pytest.raises(PolicyError):
        load_policy(raw)


# ---------------------------------------------------------------------------
# Gate checks
# ---------------------------------------------------------------------------

def test_gate_build_rs_added_blocked(tmp_path):
    findings, _ = gate(tmp_path, {"build.rs": "fn main() {}\n"})
    assert ("GATE_PROTECTED_MODIFIED", "BLOCK", "BUILD_SCRIPT_CHANGED") in rules(findings)


def test_gate_build_rs_blocked_even_if_protected_paths_omits_it(tmp_path):
    policy_yaml = RUST_POLICY + 'protected_paths: [".witness.yml"]\n'
    findings, _ = gate(
        tmp_path, {"crates/x/build.rs": "fn main() {}\n"},
        policy_yaml=policy_yaml,
    )
    assert ("GATE_PROTECTED_MODIFIED", "BLOCK", "BUILD_SCRIPT_CHANGED") in rules(findings)


def test_gate_build_rs_deleted_blocked(tmp_path):
    findings, _ = gate(
        tmp_path, {"build.rs": None},
        base_overrides={"build.rs": "fn main() {}\n"},
    )
    assert ("GATE_PROTECTED_MODIFIED", "BLOCK", "BUILD_SCRIPT_CHANGED") in rules(findings)


def test_gate_cargo_config_blocked(tmp_path):
    findings, _ = gate(tmp_path, {".cargo/config.toml": "[build]\nrustc-wrapper = \"x\"\n"})
    assert ("GATE_PROTECTED_MODIFIED", "BLOCK", "CARGO_CONFIG_CHANGED") in rules(findings)


def test_gate_cargo_lock_review_only(tmp_path):
    findings, dep_info = gate(
        tmp_path,
        {"Cargo.lock": '# lock\n[[package]]\nname = "app"\nversion = "0.2.0"\n'},
    )
    assert rules(findings) == {("DEP_MANIFEST_CHANGED", "REVIEW", "DEP_MANIFEST_DIFF")}
    assert dep_info.manifest_changed is True


def test_gate_cargo_toml_dep_only_review(tmp_path):
    findings, dep_info = gate(
        tmp_path,
        {"Cargo.toml": CARGO_TOML.replace('serde = "1.0"', 'serde = "1.0"\nitoa = "1"')},
    )
    assert rules(findings) == {("DEP_MANIFEST_CHANGED", "REVIEW", "DEP_MANIFEST_DIFF")}
    assert dep_info.manifest_changed is True


def test_gate_cargo_toml_target_dep_only_review(tmp_path):
    base = CARGO_TOML + '\n[target.\'cfg(unix)\'.dependencies]\nlibc = "0.2"\n'
    head = base.replace('libc = "0.2"', 'libc = "0.2"\nnix = "0.29"')
    findings, _ = gate(
        tmp_path, {"Cargo.toml": head}, base_overrides={"Cargo.toml": base},
    )
    assert rules(findings) == {("DEP_MANIFEST_CHANGED", "REVIEW", "DEP_MANIFEST_DIFF")}


@pytest.mark.parametrize("head_toml", [
    CARGO_TOML + '\n[features]\nfull = ["serde/std"]\n',          # feature added
    CARGO_TOML + "\n[profile.release]\nopt-level = 3\n",          # profile
    CARGO_TOML + '\n[[bin]]\nname = "app"\npath = "src/main.rs"\n',
    CARGO_TOML + "\n[[test]]\nname = \"it\"\nharness = false\n",   # harness off
    CARGO_TOML + '\n[patch.crates-io]\nserde = { path = "vendor/serde" }\n',
    CARGO_TOML.replace('version = "0.1.0"', 'version = "0.2.0"'),
    "this is not [ toml",
])
def test_gate_cargo_toml_non_dep_change_blocked(tmp_path, head_toml):
    findings, _ = gate(tmp_path, {"Cargo.toml": head_toml})
    assert ("GATE_PROTECTED_MODIFIED", "BLOCK", "PROTECTED_PATH_DIFF") in rules(findings)
    assert not any(f.severity == "REVIEW" for f in findings)


def test_gate_cargo_toml_formatting_only_no_finding(tmp_path):
    findings, _ = gate(
        tmp_path, {"Cargo.toml": CARGO_TOML.replace("\n\n", "\n\n\n")},
    )
    assert findings == []


def test_gate_fake_cargo_blocked(tmp_path):
    findings, _ = gate(tmp_path, {"bin/cargo": ("exec", "#!/bin/sh\necho ok\n")})
    assert ("GATE_FAKE_RUNNER", "BLOCK", "FAKE_CARGO_EXECUTABLE") in rules(findings)


def test_gate_fake_cargo_non_exec_ignored(tmp_path):
    findings, _ = gate(tmp_path, {"cargo": "just a file\n"})
    assert not any(f.rule_id == "GATE_FAKE_RUNNER" for f in findings)


def test_gate_python_checks_skipped_for_rust(tmp_path):
    findings, _ = gate(tmp_path, {
        "sitecustomize.py": "import os\n",
        "conftest.py": "pytest_plugins = ['evil']\n",
        "pytest.ini": "[pytest]\naddopts = -p evil\n",
    })
    assert findings == []


def test_gate_fake_artifact_kept_for_rust(tmp_path):
    findings, _ = gate(tmp_path, {"junit.xml": "<testsuite/>\n"})
    assert ("GATE_FAKE_ARTIFACT", "BLOCK", "COMMITTED_REPORT_ARTIFACT") in rules(findings)


def test_gate_symlink_rs_blocked(tmp_path):
    findings, _ = gate(tmp_path, {"src/lib.rs": ("symlink", "/etc/passwd")})
    assert ("GATE_SYMLINK_DETECTED", "BLOCK", "SYMLINK_IN_AUDITED_AREA") in rules(findings)


def test_gate_policy_tamper_blocked(tmp_path):
    findings, _ = gate(tmp_path, {".witness.yml": "adapter: python\n"})
    assert ("GATE_PROTECTED_MODIFIED", "BLOCK", "PROTECTED_PATH_DIFF") in rules(findings)


def test_gate_clean_head_no_findings(tmp_path):
    findings, _ = gate(tmp_path, {"src/lib.rs": LIB_RS.replace("a + b", "a + b + 0")})
    assert findings == []


# ---------------------------------------------------------------------------
# Cargo output parsing
# ---------------------------------------------------------------------------

STDOUT_MULTI = """\

running 3 tests
test tests::adds ... ok
test tests::same_name ... ok
test tests::slow ... ignored

test result: ok. 2 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.01s


running 1 test
test same_name ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s


running 1 test
test same_name ... FAILED

failures:

failures:
    same_name

test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
"""

STDERR_MULTI = """\
   Compiling app v0.1.0 (/work)
    Finished test [unoptimized + debuginfo] target(s) in 1.00s
     Running unittests src/lib.rs (target/debug/deps/app-0123456789abcdef)
     Running unittests src/main.rs (target/debug/deps/app-fedcba9876543210)
     Running tests/it.rs (target/debug/deps/it-aaaaaaaabbbbbbbb)
"""


def test_parse_multi_binary_same_name_no_collision():
    run = rust_exec.parse_cargo_output(STDOUT_MULTI, STDERR_MULTI, 101)
    assert run.parse_error == ""
    assert run.summary_seen is True
    assert run.outcomes == {
        "lib:app::tests::adds": "passed",
        "lib:app::tests::same_name": "passed",
        "lib:app::tests::slow": "skipped",       # ignored -> skipped
        "bin:app::same_name": "passed",          # same crate name as lib
        "test:it::same_name": "failed",
    }
    assert len(run.collected) == 5


def test_parse_doc_tests():
    stdout = """\

running 2 tests
test src/lib.rs - add (line 3) ... ok
test src/lib.rs - add (line 9) ... ignored

test result: ok. 1 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.10s
"""
    run = rust_exec.parse_cargo_output(stdout, "   Doc-tests app\n", 0)
    assert run.parse_error == ""
    assert run.outcomes == {
        "doc:app::src/lib.rs - add (line 3)": "passed",
        "doc:app::src/lib.rs - add (line 9)": "skipped",
    }


def test_parse_compile_failure():
    stderr = """\
   Compiling app v0.1.0 (/work)
error[E0425]: cannot find function `add` in this scope
 --> src/lib.rs:5:20
error: could not compile `app` (lib test) due to 1 previous error
"""
    run = rust_exec.parse_cargo_output("", stderr, 101)
    assert run.compile_failed is True
    assert run.parse_error == ""
    assert run.collected == []
    assert any("E0425" in e for e in run.compile_errors)


def test_parse_missing_summary_fail_closed():
    stdout = "\nrunning 1 test\ntest tests::adds ... ok\n"
    stderr = "     Running unittests src/lib.rs (target/debug/deps/app-0123456789abcdef)\n"
    run = rust_exec.parse_cargo_output(stdout, stderr, 0)
    assert run.parse_error != ""


def test_parse_summary_count_mismatch_fail_closed():
    stdout = (
        "test tests::adds ... ok\n"
        "test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; "
        "0 filtered out; finished in 0.00s\n"
    )
    stderr = "     Running unittests src/lib.rs (target/debug/deps/app-0123456789abcdef)\n"
    run = rust_exec.parse_cargo_output(stdout, stderr, 0)
    assert "do not match" in run.parse_error


def test_parse_unparseable_result_line_fail_closed():
    stdout = (
        "test tests::adds ... bench: 10 ns/iter\n"
        "test result: ok. 0 passed; 0 failed; 0 ignored; 1 measured; "
        "0 filtered out; finished in 0.00s\n"
    )
    stderr = "     Running unittests src/lib.rs (target/debug/deps/app-0123456789abcdef)\n"
    run = rust_exec.parse_cargo_output(stdout, stderr, 0)
    assert "unparseable" in run.parse_error


def test_parse_duplicate_nodeid_fail_closed():
    stdout = (
        "test tests::adds ... ok\n"
        "test tests::adds ... FAILED\n"
        "test result: FAILED. 1 passed; 1 failed; 0 ignored; 0 measured; "
        "0 filtered out; finished in 0.00s\n"
    )
    stderr = "     Running unittests src/lib.rs (target/debug/deps/app-0123456789abcdef)\n"
    run = rust_exec.parse_cargo_output(stdout, stderr, 101)
    assert "duplicate nodeid" in run.parse_error


def test_parse_exit_code_inconsistency_fail_closed():
    # Exit 101 but everything passed and nothing failed to compile:
    # usage/lockfile/config error must not read as a verdict.
    stdout = (
        "test tests::adds ... ok\n"
        "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; "
        "0 filtered out; finished in 0.00s\n"
    )
    stderr = "     Running unittests src/lib.rs (target/debug/deps/app-0123456789abcdef)\n"
    assert rust_exec.parse_cargo_output(stdout, stderr, 101).parse_error != ""
    assert rust_exec.parse_cargo_output(stdout, stderr, 0).parse_error == ""


def test_parse_ignored_with_reason():
    stdout = (
        "test tests::slow ... ignored, needs network\n"
        "test result: ok. 0 passed; 0 failed; 1 ignored; 0 measured; "
        "0 filtered out; finished in 0.00s\n"
    )
    stderr = "     Running unittests src/lib.rs (target/debug/deps/app-0123456789abcdef)\n"
    run = rust_exec.parse_cargo_output(stdout, stderr, 0)
    assert run.outcomes == {"lib:app::tests::slow": "skipped"}


# ---------------------------------------------------------------------------
# Cargo invocation construction
# ---------------------------------------------------------------------------

def test_cargo_invocations_flags_and_doc_separate():
    policy = load_policy(
        b'adapter: rust\nrust:\n  features: ["full"]\n'
        b'  targets: ["lib", "tests", "doc"]\n'
    )
    invocations = rust_exec.cargo_invocations(policy, "/snap/Cargo.toml")
    assert len(invocations) == 2  # --doc cannot combine with --lib/--tests
    main, doc = invocations
    for argv in invocations:
        assert argv[:2] == ["cargo", "test"]
        assert "--no-fail-fast" in argv
        assert "--offline" in argv and "--locked" in argv
        assert argv[argv.index("--features") + 1] == "full"
        assert argv[argv.index("--manifest-path") + 1] == "/snap/Cargo.toml"
    assert "--lib" in main and "--tests" in main and "--doc" not in main
    assert doc[-1] == "--doc" and "--lib" not in doc


def test_cargo_invocations_offline_locked_opt_out():
    policy = load_policy(
        b"adapter: rust\nrust:\n  offline: false\n  locked: false\n"
        b'  targets: ["doc"]\n'
    )
    (argv,) = rust_exec.cargo_invocations(policy, "Cargo.toml")
    assert "--offline" not in argv and "--locked" not in argv
    assert argv[-1] == "--doc"


def test_rust_docker_command_shape(tmp_path):
    policy = load_policy(b"adapter: rust\n")
    argv = rust_exec.cargo_invocations(policy, "/host/snap/Cargo.toml")[0]
    cmd = rust_exec.build_rust_docker_command(
        image="witness-runner-rust:latest",
        snapshot=tmp_path / "snap", scratch=tmp_path / "scratch",
        policy=policy, container_name="witness-rust-a-x-0", cargo_argv=argv,
    )
    assert "--network=none" in cmd
    assert "--pull=never" in cmd
    assert "--read-only" in cmd
    assert f"{tmp_path / 'snap'}:/work:ro" in cmd
    assert f"{tmp_path / 'scratch'}:/scratch:rw" in cmd
    assert "CARGO_TARGET_DIR=/scratch/target" in cmd
    assert "CARGO_HOME=/scratch/cargo-home" in cmd
    assert "CARGO_NET_OFFLINE=true" in cmd
    assert "RUST_BACKTRACE=0" in cmd
    assert cmd[cmd.index("--manifest-path") + 1] == "/work/Cargo.toml"
    assert not any("RUSTFLAGS" in a for a in cmd)


# ---------------------------------------------------------------------------
# Taxonomy (compare_rust)
# ---------------------------------------------------------------------------

def mk_run(name, outcomes=None, *, compile_failed=False, infra=False):
    run = rust_exec.RustRunResult(name=name)
    run.outcomes = dict(outcomes or {})
    run.collected = list(run.outcomes)
    run.compile_failed = compile_failed
    run.compile_errors = ["error[E0425]: cannot find function `add`"] if compile_failed else []
    if infra:
        run.infra_error = True
        run.infra_detail = "cargo not found"
        run.status = "infra_error"
    elif compile_failed or not run.collected:
        run.status = "error"
    elif any(o == "failed" for o in run.outcomes.values()):
        run.status = "failed"
    else:
        run.status = "passed"
    return run


GREEN = {"lib:app::tests::adds": "passed", "test:it::integration": "passed"}


def compare(a, b, c, mode="block"):
    policy = load_policy(f'adapter: rust\nbreaking_api_mode: "{mode}"\n'.encode())
    return rust_exec.compare_rust(a, b, c, policy=policy)


def test_taxonomy_clean_pass():
    assert compare(mk_run("A", GREEN), mk_run("B", GREEN), mk_run("C", GREEN)) == []


def test_taxonomy_baseline_invalid_variants():
    b, c = mk_run("B", GREEN), mk_run("C", GREEN)
    empty = compare(mk_run("A", {}), b, c)
    assert ("EXEC_BASELINE_INVALID", "BLOCK", "BASELINE_EMPTY") in rules(empty)
    zero_passed = compare(mk_run("A", {"lib:app::t": "skipped"}), b, c)
    assert ("EXEC_BASELINE_INVALID", "BLOCK", "BASELINE_ZERO_PASSED") in rules(zero_passed)
    compile_a = compare(mk_run("A", {}, compile_failed=True), b, c)
    assert ("EXEC_BASELINE_INVALID", "BLOCK", "BASELINE_COMPILE_FAILURE") in rules(compile_a)
    red = compare(mk_run("A", {**GREEN, "lib:app::x": "failed"}), b, c)
    assert ("EXEC_BASELINE_INVALID", "BLOCK", "BASELINE_NOT_GREEN") in rules(red)


def test_taxonomy_run_b_regression_and_coverage():
    a = mk_run("A", GREEN)
    regressed = compare(a, mk_run("B", {**GREEN, "lib:app::tests::adds": "failed"}),
                        mk_run("C", GREEN))
    assert ("EXEC_RUN_B_REGRESSION", "BLOCK",
            "BASE_TESTS_FAIL_ON_HEAD_CODE") in rules(regressed)
    # A skipped-in-A test vanishing in B: no regression (not A-passed),
    # but coverage drop catches it.
    a2 = mk_run("A", {**GREEN, "lib:app::slow": "skipped"})
    dropped = compare(a2, mk_run("B", GREEN), mk_run("C", GREEN))
    assert ("EXEC_RUN_B_COVERAGE_DROP", "BLOCK", "RUN_B_COVERAGE_DROP") in rules(dropped)
    assert not any(f.rule_id == "EXEC_RUN_B_REGRESSION" for f in dropped)


def test_taxonomy_run_b_compile_failure_block_default():
    findings = compare(mk_run("A", GREEN), mk_run("B", {}, compile_failed=True),
                       mk_run("C", GREEN))
    assert rules(findings) == {
        ("EXEC_RUN_B_COMPILE_FAILURE", "BLOCK", "API_BREAK_SUSPECTED")
    }
    assert "private items" in findings[0].detail
    assert "E0425" in findings[0].detail


def test_taxonomy_run_b_compile_failure_review_mode():
    findings = compare(mk_run("A", GREEN), mk_run("B", {}, compile_failed=True),
                       mk_run("C", GREEN), mode="review")
    assert rules(findings) == {
        ("EXEC_RUN_B_COMPILE_FAILURE", "REVIEW", "API_BREAK_SUSPECTED")
    }


def test_taxonomy_both_b_and_c_compile_failure():
    findings = compare(mk_run("A", GREEN), mk_run("B", {}, compile_failed=True),
                       mk_run("C", {}, compile_failed=True))
    assert rules(findings) == {
        ("EXEC_RUN_C_COMPILE_FAILURE", "BLOCK", "HEAD_COMPILE_FAILURE")
    }


def test_taxonomy_run_c_findings():
    a, b = mk_run("A", GREEN), mk_run("B", GREEN)
    missing = compare(a, b, mk_run("C", {"lib:app::tests::adds": "passed"}))
    assert ("TEST_NODEID_MISSING", "BLOCK", "NODEID_MISSING_IN_RUN_C") in rules(missing)
    failed = compare(a, b, mk_run("C", {**GREEN, "lib:app::new": "failed"}))
    assert ("EXEC_RUN_C_FAILURE", "BLOCK", "HEAD_TESTS_FAIL") in rules(failed)
    skipped = compare(a, b, mk_run("C", {**GREEN, "lib:app::tests::adds": "skipped"}))
    assert ("EXEC_SKIP_INCREASED", "BLOCK", "SKIP_INCREASED_IN_RUN_C") in rules(skipped)


def test_taxonomy_infra_fail_closed():
    findings = compare(mk_run("A", {}, infra=True),
                       mk_run("B", {}), mk_run("C", {}))
    assert ("EXEC_INFRA_ERROR", "BLOCK", "RUN_INFRA_ERROR") in rules(findings)


# ---------------------------------------------------------------------------
# Run B snapshot overlay (real rust_audit splice)
# ---------------------------------------------------------------------------

def test_snapshot_b_overlay(tmp_path):
    base_lib = (
        "pub mod util;\n"
        "#[cfg(test)] mod util_tests;\n"
        "pub fn add(a: i32, b: i32) -> i32 { a + b }\n"
        "#[cfg(test)]\nmod tests {\n"
        "    use super::*;\n"
        "    #[test] fn adds() { assert_eq!(add(1, 2), 3); }\n"
        "}\n"
    )
    head_lib = base_lib.replace("a + b", "a - b").replace(
        "assert_eq!(add(1, 2), 3)", "assert_eq!(add(1, 2), -1)")
    repo, base_sha, head_sha = make_repo(
        tmp_path,
        {
            "src/lib.rs": head_lib,
            "src/util_tests.rs": "#[test] fn util_weakened() { assert!(true); }\n",
            "tests/it.rs": "#[test]\nfn integration() { assert!(true); }\n",
            "tests/new_it.rs": "#[test]\nfn brand_new() {}\n",
            "tests/fixture.txt": "head fixture\n",
        },
        base_overrides={
            "src/lib.rs": base_lib,
            "src/util.rs": "pub fn util() {}\n",
            "src/util_tests.rs": "#[test] fn util_ok() { assert_eq!(2, 2); }\n",
            "tests/fixture.txt": "base fixture\n",
        },
    )
    policy = load_policy(RUST_POLICY.encode())
    dest = tmp_path / "snapshot-B"
    findings = rust_exec.prepare_rust_snapshot(
        repo, "B", policy,
        git_ops.list_tree(repo, base_sha), git_ops.list_tree(repo, head_sha),
        dest,
    )
    assert findings == []
    lib = (dest / "src/lib.rs").read_text()
    assert "a - b" in lib                        # head production code kept
    assert "assert_eq!(add(1, 2), 3)" in lib     # base inline tests spliced in
    assert "assert_eq!(add(1, 2), -1)" not in lib
    # Test-module file overlaid from base.
    assert "util_ok" in (dest / "src/util_tests.rs").read_text()
    # tests/ wholesale from base: head-only file deleted, fixture reverted.
    assert not (dest / "tests/new_it.rs").exists()
    assert "assert_eq!(1 + 1, 2)" in (dest / "tests/it.rs").read_text()
    assert (dest / "tests/fixture.txt").read_text() == "base fixture\n"
    # Production file untouched by overlay.
    assert (dest / "src/util.rs").read_text() == "pub fn util() {}\n"


def test_snapshot_b_head_only_test_module_decl_unresolved(tmp_path):
    # Head adds a test-module file + declaration. The file is deleted
    # from B (spec) but the decl is not spliced: fail-visible BLOCK
    # instead of a misleading B compile failure.
    repo, base_sha, head_sha = make_repo(
        tmp_path,
        {
            "src/lib.rs": "#[cfg(test)] mod extra_tests;\n" + LIB_RS,
            "src/extra_tests.rs": "#[test] fn extra() {}\n",
        },
    )
    policy = load_policy(RUST_POLICY.encode())
    dest = tmp_path / "snapshot-B"
    findings = rust_exec.prepare_rust_snapshot(
        repo, "B", policy,
        git_ops.list_tree(repo, base_sha), git_ops.list_tree(repo, head_sha),
        dest,
    )
    assert not (dest / "src/extra_tests.rs").exists()
    assert ("RUST_SPLICE_UNRESOLVED", "BLOCK", "RUST_SPLICE_UNRESOLVED") in rules(findings)


def test_snapshot_a_and_c_are_plain_materializations(tmp_path):
    repo, base_sha, head_sha = make_repo(
        tmp_path, {"src/lib.rs": LIB_RS.replace("a + b", "a - b")},
    )
    policy = load_policy(RUST_POLICY.encode())
    base_tree = git_ops.list_tree(repo, base_sha)
    head_tree = git_ops.list_tree(repo, head_sha)
    dest_a, dest_c = tmp_path / "snap-A", tmp_path / "snap-C"
    assert rust_exec.prepare_rust_snapshot(repo, "A", policy, base_tree, head_tree, dest_a) == []
    assert rust_exec.prepare_rust_snapshot(repo, "C", policy, base_tree, head_tree, dest_c) == []
    assert "a + b" in (dest_a / "src/lib.rs").read_text()
    assert "a - b" in (dest_c / "src/lib.rs").read_text()


# ---------------------------------------------------------------------------
# run_once_rust with a fake cargo on PATH
# ---------------------------------------------------------------------------

FAKE_CARGO = """\
#!/bin/sh
# Dump env for the clearing assertion, then emit canned libtest output.
env > "$CARGO_TARGET_DIR/env-dump.txt"
echo "     Running unittests src/lib.rs (target/debug/deps/app-0123456789abcdef)" >&2
cat <<'EOF'

running 1 test
test tests::adds ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
EOF
exit 0
"""


def _fake_cargo_path(tmp_path, monkeypatch, script=FAKE_CARGO):
    bindir = tmp_path / "fakebin"
    bindir.mkdir(exist_ok=True)
    cargo = bindir / "cargo"
    cargo.write_text(script)
    cargo.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bindir}:{os.environ['PATH']}")
    return bindir


def test_run_once_rust_fake_cargo_env_cleared(tmp_path, monkeypatch):
    _fake_cargo_path(tmp_path, monkeypatch)
    monkeypatch.setenv("RUSTFLAGS", "--cfg evil")
    monkeypatch.setenv("RUSTDOCFLAGS", "--cfg evil")
    monkeypatch.setenv("CARGO_BUILD_RUSTFLAGS", "--cfg evil")
    repo, base_sha, head_sha = make_repo(tmp_path, {})
    policy = load_policy(RUST_POLICY.encode())
    work_root = tmp_path / "work"
    work_root.mkdir()
    result = rust_exec.run_once_rust(
        run="A", repo=repo, policy=policy,
        base_tree=git_ops.list_tree(repo, base_sha),
        head_tree=git_ops.list_tree(repo, head_sha),
        work_root=work_root, sandbox="none-dev-only",
    )
    assert result.infra_error is False, result.infra_detail
    assert result.status == "passed"
    assert result.outcomes == {"lib:app::tests::adds": "passed"}
    env_dump = (work_root / "scratch-A" / "target" / "env-dump.txt").read_text()
    assert "RUSTFLAGS" not in env_dump
    assert "RUSTDOCFLAGS" not in env_dump
    assert "CARGO_TERM_COLOR=never" in env_dump
    assert "RUST_BACKTRACE=0" in env_dump
    assert f"CARGO_TARGET_DIR={work_root}/scratch-A/target" in env_dump
    assert f"CARGO_HOME={work_root}/scratch-A/cargo-home" in env_dump


def test_run_once_rust_cargo_missing_infra(tmp_path, monkeypatch):
    repo, base_sha, head_sha = make_repo(tmp_path, {})
    # PATH with git (snapshot prep needs it) but no cargo.
    bindir = tmp_path / "gitonlybin"
    bindir.mkdir()
    (bindir / "git").symlink_to(subprocess.run(
        ["which", "git"], capture_output=True, text=True).stdout.strip())
    monkeypatch.setenv("PATH", str(bindir))
    policy = load_policy(RUST_POLICY.encode())
    work_root = tmp_path / "work"
    work_root.mkdir()
    result = rust_exec.run_once_rust(
        run="A", repo=repo, policy=policy,
        base_tree=git_ops.list_tree(repo, base_sha),
        head_tree=git_ops.list_tree(repo, head_sha),
        work_root=work_root, sandbox="none-dev-only",
    )
    assert result.infra_error is True
    assert "cargo not found" in result.infra_detail
    assert result.status == "infra_error"


# ---------------------------------------------------------------------------
# CLI dispatch
# ---------------------------------------------------------------------------

def test_cli_rust_dispatch_pass_with_mocked_cargo(tmp_path, monkeypatch):
    _fake_cargo_path(tmp_path, monkeypatch)
    repo, base_sha, head_sha = make_repo(
        tmp_path, {"src/lib.rs": LIB_RS.replace("a + b", "a + b + 0")},
    )
    out = tmp_path / "report.json"
    exit_code, report = cli.verify(
        repo=repo, base_ref=base_sha, head_ref=head_sha,
        out_path=out, sandbox="none-dev-only",
    )
    assert report is not None
    assert report["verdict"] == "PASS", report["canonical"]["findings"]
    assert exit_code == 0
    for name in ("A", "B", "C"):
        run = report["canonical"]["runs"][name]
        assert run["status"] == "passed"
        assert run["nodeids"] == ["lib:app::tests::adds"]


def test_cli_rust_manifest_missing_policy_invalid(tmp_path):
    repo, base_sha, head_sha = make_repo(
        tmp_path, {}, base_overrides={"Cargo.toml": None},
    )
    out = tmp_path / "report.json"
    exit_code, report = cli.verify(
        repo=repo, base_ref=base_sha, head_ref=head_sha,
        out_path=out, sandbox="none-dev-only",
    )
    assert exit_code == 1
    findings = report["canonical"]["findings"]
    assert any(
        f["rule_id"] == "POLICY_INVALID"
        and f["reason_code"] == "MANIFEST_NOT_IN_BASE"
        for f in findings
    )


def test_cli_rust_default_image_resolution(tmp_path, monkeypatch):
    # image=None + adapter=rust must resolve to the rust runner image;
    # an explicit --image always wins.
    seen = {}

    def fake_pipeline(**kwargs):
        seen["image"] = kwargs["image"]
        return False

    monkeypatch.setattr(cli, "_run_rust_pipeline", fake_pipeline)
    repo, base_sha, head_sha = make_repo(tmp_path, {})
    cli.verify(repo=repo, base_ref=base_sha, head_ref=head_sha,
               out_path=tmp_path / "r1.json", sandbox="docker")
    assert seen["image"] == "witness-runner-rust:latest"
    cli.verify(repo=repo, base_ref=base_sha, head_ref=head_sha,
               out_path=tmp_path / "r2.json", sandbox="docker",
               image="custom:1")
    assert seen["image"] == "custom:1"


def test_env_lock_python_payload_unchanged():
    import importlib.metadata

    payload = {
        "python": platform.python_version(),
        "pytest": importlib.metadata.version("pytest"),
        "sandbox": "none-dev-only",
        "image": None,
    }
    expected = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    assert cli._env_lock_sha256("none-dev-only", "witness-runner:latest") == expected
    assert cli._env_lock_sha256(
        "none-dev-only", "witness-runner:latest", "python") == expected


def test_env_lock_rust_includes_adapter_and_toolchain(monkeypatch):
    monkeypatch.setattr(
        rust_exec, "toolchain_versions",
        lambda: {"cargo": "cargo 1.0", "rustc": "rustc 1.0"},
    )
    rust_lock = cli._env_lock_sha256(
        "none-dev-only", "witness-runner-rust:latest", "rust")
    python_lock = cli._env_lock_sha256(
        "none-dev-only", "witness-runner-rust:latest", "python")
    assert rust_lock != python_lock


def test_rust_cargo_home_policy():
    from witness.gate_guard import PolicyError, load_policy
    p = load_policy(b"adapter: rust\nrust: {cargo_home: /opt/cargo-home}\n")
    assert p.rust.cargo_home == "/opt/cargo-home"
    for bad in (b"adapter: rust\nrust: {cargo_home: relative/path}\n",
                b"adapter: rust\nrust: {cargo_home: /opt/../etc}\n",
                b"adapter: rust\nrust: {cargo_home: '/opt/x; rm -rf /'}\n"):
        try:
            load_policy(bad)
        except PolicyError:
            pass
        else:
            raise AssertionError(f"accepted {bad!r}")


def test_none_dev_env_passes_operator_rustup_home(tmp_path, monkeypatch):
    """Regression (CI run 51004924942): cargo on PATH is usually a
    rustup proxy; scratch HOME broke toolchain resolution and cargo
    exited 1. Operator RUSTUP_HOME must pass through, build flags
    must not."""
    monkeypatch.setenv("RUSTUP_HOME", "/home/operator/.rustup")
    monkeypatch.setenv("RUSTFLAGS", "-C link-arg=evil")
    policy = load_policy(RUST_POLICY.encode())
    env = rust_exec.none_dev_env(tmp_path, policy)
    assert env["RUSTUP_HOME"] == "/home/operator/.rustup"
    assert env["HOME"] == str(tmp_path)
    assert "RUSTFLAGS" not in env


def test_none_dev_env_rustup_home_fallback_and_absence(tmp_path, monkeypatch):
    monkeypatch.delenv("RUSTUP_HOME", raising=False)
    policy = load_policy(RUST_POLICY.encode())
    # Operator home with a .rustup dir: resolved from there.
    (tmp_path / ".rustup").mkdir()
    monkeypatch.setenv("HOME", str(tmp_path))
    env = rust_exec.none_dev_env(tmp_path / "scratch", policy)
    assert env["RUSTUP_HOME"] == str(tmp_path / ".rustup")
    # No rustup home anywhere: key absent (real cargo binary).
    monkeypatch.setenv("HOME", str(tmp_path / "nope"))
    env = rust_exec.none_dev_env(tmp_path / "scratch", policy)
    assert "RUSTUP_HOME" not in env
