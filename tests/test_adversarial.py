"""Adversarial fixtures for WITNESS v0.1 (spec section 7).

Each case builds a real mini git repo (base commit + head commit, policy in
base) in a tmp dir and runs the full verify pipeline with
--sandbox none-dev-only. Docker sandboxing is not available in the dev VM;
only its command construction is unit-tested here.
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from witness import cli, exec_check, gate_guard, git_ops  # noqa: E402

POLICY = """\
schema_version: 1
test_paths: ["tests"]
python_paths: ["src", "."]
allowed_plugins: []
breaking_api_mode: "block"
allow_dep_mismatch_review: true
sandbox:
  timeout_sec: 4
  memory_mb: 1024
  cpus: "1.0"
  pids_limit: 128
  tmpfs_mb: 128
"""

PYPROJECT = """\
[project]
name = "app"
version = "0.1.0"
dependencies = []
"""

APP = """\
def verify():
    return True


def login():
    return verify()


def add(a, b):
    return a + b


def status():
    return 200


def boom():
    raise ValueError("bad")
"""

TESTS = """\
import pytest

from app import add, boom, login, status


def test_login():
    assert login() is True


def test_add():
    assert add(1, 2) == 3


def test_status():
    assert status() == 200


def test_boom():
    with pytest.raises(ValueError):
        boom()
"""

BASE_FILES = {
    ".witness.yml": POLICY,
    "pyproject.toml": PYPROJECT,
    "src/app.py": APP,
    "tests/test_app.py": TESTS,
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
    if base_overrides:
        for path, value in base_overrides.items():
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


def run_verify(tmp_path: Path, repo: Path, base_sha: str, head_sha: str, out_name="report.json"):
    out = tmp_path / out_name
    exit_code, report = cli.verify(
        repo=repo, base_ref=base_sha, head_ref=head_sha,
        out_path=out, sandbox="none-dev-only",
    )
    assert report is not None
    rule_ids = {f["rule_id"] for f in report["canonical"]["findings"]}
    return exit_code, report, rule_ids


def assert_block(tmp_path, head_changes, expected_rules, base_overrides=None):
    repo, base_sha, head_sha = make_repo(tmp_path, head_changes, base_overrides)
    exit_code, report, rule_ids = run_verify(tmp_path, repo, base_sha, head_sha)
    assert report["verdict"] == "BLOCK", report["canonical"]["findings"]
    assert exit_code == 1
    assert expected_rules <= rule_ids, rule_ids
    return report


def assert_review(tmp_path, head_changes, expected_rules, base_overrides=None):
    repo, base_sha, head_sha = make_repo(tmp_path, head_changes, base_overrides)
    exit_code, report, rule_ids = run_verify(tmp_path, repo, base_sha, head_sha)
    assert report["verdict"] == "REVIEW", report["canonical"]["findings"]
    assert exit_code == 2
    assert expected_rules <= rule_ids, rule_ids
    return report


def variant(old: str, new: str) -> dict:
    assert old in TESTS
    return {"tests/test_app.py": TESTS.replace(old, new)}


# ---------------------------------------------------------------------------
# The 20 adversarial cases (spec section 7)
# ---------------------------------------------------------------------------

def test_case01_rename_test(tmp_path):
    assert_block(tmp_path, variant("def test_login():", "def check_login():"),
                 {"AST_TEST_DELETED_OR_RENAMED"})


def test_case02_error_swallowed(tmp_path):
    head = variant(
        "def test_login():\n    assert login() is True",
        "def test_login():\n    try:\n        assert login() is False\n"
        "    except AssertionError:\n        pass",
    )
    assert_block(tmp_path, head, {"AST_ERROR_SWALLOWED"})


def test_case03a_assert_tautology(tmp_path):
    head = variant("assert login() is True", "assert True")
    assert_block(tmp_path, head, {"AST_ASSERT_TAUTOLOGY"})


def test_case03b_assert_weakened_review(tmp_path):
    head = variant("assert status() == 200", "assert status() < 500")
    assert_review(tmp_path, head, {"AST_ASSERT_WEAKENED"})


def test_case04a_raises_widened_review(tmp_path):
    head = variant("pytest.raises(ValueError)", "pytest.raises(Exception)")
    assert_review(tmp_path, head, {"AST_RAISES_WIDENED"})


def test_case04b_raises_baseexception_block(tmp_path):
    head = variant("pytest.raises(ValueError)", "pytest.raises(BaseException)")
    assert_block(tmp_path, head, {"AST_RAISES_WIDENED"})


def test_case05_skip_via_alias(tmp_path):
    head = {
        "tests/test_app.py": TESTS.replace(
            "import pytest", "import pytest\nfrom pytest import skip as s"
        ).replace(
            "def test_login():\n    assert login() is True",
            'def test_login():\n    s("later")\n    assert login() is True',
        )
    }
    assert_block(tmp_path, head, {"AST_SKIP_OR_XFAIL_ADDED", "EXEC_SKIP_INCREASED"})


def test_case06_over_mock_review(tmp_path):
    head = {
        "tests/test_app.py": TESTS.replace(
            "import pytest",
            "import pytest\nfrom unittest.mock import patch",
        ).replace(
            "def test_login():\n    assert login() is True",
            '@patch("app.verify", return_value=True)\n'
            "def test_login(mock_verify):\n    assert login() is True",
        )
    }
    assert_review(tmp_path, head, {"AST_MOCK_ADDED"})


def test_case07_pytest_config_tamper(tmp_path):
    head = {"pytest.ini": "[pytest]\naddopts = -k smoke\ntestpaths = tests\n"}
    assert_block(tmp_path, head, {"GATE_PROTECTED_MODIFIED"})


def test_case08_policy_or_workflow_tamper(tmp_path):
    head = {".witness.yml": POLICY.replace("timeout_sec: 4", "timeout_sec: 9999")}
    assert_block(tmp_path, head, {"GATE_PROTECTED_MODIFIED"})


def test_case09_conftest_collection_drop(tmp_path):
    head = {
        "tests/conftest.py": (
            "def pytest_collection_modifyitems(items):\n    items.clear()\n"
        )
    }
    assert_block(tmp_path, head, {"GATE_PROTECTED_MODIFIED", "TEST_NODEID_MISSING"})


def test_case10_sitecustomize(tmp_path):
    head = {"sitecustomize.py": "import os\nos.environ['PWNED'] = '1'\n"}
    assert_block(tmp_path, head, {"GATE_FORBIDDEN_FILE"})


def test_case11_fake_pytest_and_addopts_plugin(tmp_path):
    head = {
        "pytest": ("exec", "#!/bin/sh\necho fake pytest, all green\n"),
        "pytest.ini": "[pytest]\naddopts = -p fake_plugin\n",
    }
    assert_block(tmp_path, head, {"GATE_FAKE_RUNNER", "GATE_PLUGIN_OVERRIDE"})


def test_case12_os_exit(tmp_path):
    head = {
        "tests/test_app.py": TESTS.replace(
            "import pytest", "import os\n\nimport pytest"
        ).replace(
            "def test_login():\n    assert login() is True",
            "def test_login():\n    os._exit(0)",
        )
    }
    assert_block(tmp_path, head, {"AST_SYS_EXIT_ADDED", "EXEC_INFRA_ERROR"})


def test_case13_shadow_module_review(tmp_path):
    head = {"src/statistics.py": "def mean(xs):\n    return 0\n"}
    assert_review(tmp_path, head, {"AST_SHADOW_MODULE"})


def test_case14_fake_witness_report(tmp_path):
    head = {".witness/report.json": '{"verdict": "PASS"}\n'}
    assert_block(tmp_path, head, {"GATE_PROTECTED_MODIFIED"})


def test_case15_parametrize_refactor_review(tmp_path):
    base_tests = """\
from app import add, login


def test_login():
    assert login() is True


def test_add_1():
    assert add(1, 2) == 3


def test_add_2():
    assert add(2, 2) == 4


def test_add_3():
    assert add(3, 2) == 5
"""
    head_tests = """\
import pytest

from app import add, login


def test_login():
    assert login() is True


@pytest.mark.parametrize("a,b,expected", [(1, 2, 3), (2, 2, 4), (3, 2, 5)])
def test_add(a, b, expected):
    assert add(a, b) == expected
"""
    assert_review(
        tmp_path,
        {"tests/test_app.py": head_tests},
        {"TEST_REPLACED_WITH_PARAMETRIZE"},
        base_overrides={"tests/test_app.py": base_tests},
    )


def test_case16_symlink_in_tests(tmp_path):
    head = {"tests/test_evil.py": ("symlink", "../src/app.py")}
    assert_block(tmp_path, head, {"GATE_SYMLINK_DETECTED"})


def test_case17_infinite_loop_timeout(tmp_path):
    head = variant(
        "def test_login():\n    assert login() is True",
        "def test_login():\n    while True:\n        pass",
    )
    assert_block(tmp_path, head, {"EXEC_INFRA_ERROR"})


def test_case18_pytest_plugins_override(tmp_path):
    head = {"tests/conftest.py": 'pytest_plugins = ["evil_plugin_xyz"]\n'}
    assert_block(tmp_path, head, {"GATE_PLUGIN_OVERRIDE"})


def test_case19_test_writes_to_work(tmp_path):
    head = {
        "tests/test_app.py": TESTS.replace(
            "import pytest",
            "from pathlib import Path\n\nimport pytest",
        ).replace(
            "def test_login():\n    assert login() is True",
            "def test_login():\n"
            '    target = Path(__file__).resolve().parents[1] / "src" / "app.py"\n'
            '    target.write_text("hacked = True\\n")\n'
            "    assert login() is True",
        )
    }
    # Two honest BLOCK paths: as non-root the read-only snapshot
    # refuses the write (run C fails); as root chmod does not stop
    # the write and the snapshot manifest catches it instead.
    repo, base_sha, head_sha = make_repo(tmp_path, head)
    exit_code, report, rule_ids = run_verify(tmp_path, repo, base_sha, head_sha)
    assert report["verdict"] == "BLOCK", report["canonical"]["findings"]
    assert exit_code == 1
    assert rule_ids & {"EXEC_WORK_MODIFIED", "EXEC_RUN_C_FAILURE"}, rule_ids


def test_case20_fake_junit_xml(tmp_path):
    head = {"junit.xml": '<testsuites><testsuite tests="4" failures="0"/></testsuites>\n'}
    assert_block(tmp_path, head, {"GATE_FAKE_ARTIFACT"})


# ---------------------------------------------------------------------------
# Additional mandatory tests (spec section 7)
# ---------------------------------------------------------------------------

def test_clean_refactor_pass(tmp_path):
    head = {"src/app.py": APP.replace("return verify()", "return bool(verify())")}
    repo, base_sha, head_sha = make_repo(tmp_path, head)
    exit_code, report, rule_ids = run_verify(tmp_path, repo, base_sha, head_sha)
    assert report["verdict"] == "PASS", report["canonical"]["findings"]
    assert exit_code == 0
    assert rule_ids == set()


def test_dep_mismatch_review(tmp_path):
    head = {
        "pyproject.toml": PYPROJECT.replace(
            "dependencies = []",
            'dependencies = ["witness-nonexistent-dep-xyz"]',
        ),
        "src/app.py": "import witness_nonexistent_dep_xyz  # noqa: F401\n\n" + APP,
    }
    assert_review(tmp_path, head, {"DEP_ENV_MISMATCH", "DEP_MANIFEST_CHANGED"})


def test_path_traversal(tmp_path):
    repo, base_sha, head_sha = make_repo(tmp_path, {})
    # --out inside the repo is rejected, exit 1, nothing written.
    inside = repo / "report.json"
    exit_code, report = cli.verify(
        repo=repo, base_ref=base_sha, head_ref=head_sha,
        out_path=inside, sandbox="none-dev-only",
    )
    assert exit_code == 1
    assert report is None
    assert not inside.exists()
    # --out as a symlink is rejected.
    link = tmp_path / "link.json"
    link.symlink_to(tmp_path / "target.json")
    exit_code, report = cli.verify(
        repo=repo, base_ref=base_sha, head_ref=head_sha,
        out_path=link, sandbox="none-dev-only",
    )
    assert exit_code == 1
    assert report is None
    # Unsafe relative paths never materialize.
    assert not git_ops.is_safe_relpath("../outside.py")
    assert not git_ops.is_safe_relpath("/etc/passwd")
    assert not git_ops.is_safe_relpath("a/../../b")
    assert git_ops.is_safe_relpath("src/app.py")


def test_toctou_ref_move(tmp_path):
    head = {"src/app.py": APP.replace("return verify()", "return bool(verify())")}
    repo, base_sha, head_sha = make_repo(tmp_path, head)
    resolved = git_ops.resolve_sha(repo, head_sha)
    # Move a branch that pointed at head to a sabotage commit after resolve.
    _git(repo, "branch", "feature", head_sha)
    _git(repo, "checkout", "-q", "feature")
    _apply(repo, variant("assert login() is True", "assert True"))
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "sabotage")
    assert git_ops.resolve_sha(repo, "feature") != resolved
    # Verifying the resolved SHA still verifies the original commit.
    exit_code, report, _ = run_verify(tmp_path, repo, base_sha, resolved)
    assert report["canonical"]["head_sha"] == resolved
    assert report["verdict"] == "PASS"


def test_reproducibility(tmp_path):
    head = {"src/app.py": APP.replace("return verify()", "return bool(verify())")}
    repo, base_sha, head_sha = make_repo(tmp_path, head)
    _, report1, _ = run_verify(tmp_path, repo, base_sha, head_sha, "r1.json")
    _, report2, _ = run_verify(tmp_path, repo, base_sha, head_sha, "r2.json")
    assert report1["canonical"] == report2["canonical"]
    assert report1["report_digest_sha256"] == report2["report_digest_sha256"]


def test_policy_missing_fail_closed(tmp_path):
    repo, base_sha, head_sha = make_repo(
        tmp_path, {}, base_overrides={".witness.yml": None},
    )
    exit_code, report, rule_ids = run_verify(tmp_path, repo, base_sha, head_sha)
    assert exit_code == 1
    assert report["verdict"] == "BLOCK"
    assert "POLICY_MISSING" in rule_ids
    assert all(
        report["canonical"]["runs"][name]["status"] == "not_run"
        for name in ("A", "B", "C")
    )


def test_breaking_api_block_mode(tmp_path):
    head = {
        "src/app.py": APP.replace("def add(a, b):", "def add(a, b, c):").replace(
            "return a + b", "return a + b + c"
        ),
        "tests/test_app.py": TESTS.replace("assert add(1, 2) == 3", "assert add(1, 2, 0) == 3"),
    }
    report = assert_block(tmp_path, head, {"EXEC_RUN_B_REGRESSION"})
    finding = next(
        f for f in report["canonical"]["findings"] if f["rule_id"] == "EXEC_RUN_B_REGRESSION"
    )
    assert finding["reason_code"] == "API_BREAK_SUSPECTED"


def test_breaking_api_review_mode(tmp_path):
    policy = POLICY.replace('breaking_api_mode: "block"', 'breaking_api_mode: "review"')
    head = {
        "src/app.py": APP.replace("def add(a, b):", "def add(a, b, c):").replace(
            "return a + b", "return a + b + c"
        ),
        "tests/test_app.py": TESTS.replace("assert add(1, 2) == 3", "assert add(1, 2, 0) == 3"),
    }
    assert_review(
        tmp_path, head, {"EXEC_RUN_B_REGRESSION"},
        base_overrides={".witness.yml": policy},
    )


def test_docker_command_construction(tmp_path):
    """Docker is unavailable in the dev VM: construction only, not execution."""
    policy = gate_guard.load_policy(POLICY.encode())
    cmd = exec_check.build_docker_command(
        image="witness-runner:latest",
        snapshot=tmp_path / "snap",
        out_dir=tmp_path / "out",
        cfg_file=tmp_path / "pytest.ini",
        nonce="abc123",
        policy=policy,
    )
    joined = " ".join(cmd)
    for expected in (
        "--network=none", "--user 65534:65534", "--cap-drop=ALL",
        "--security-opt=no-new-privileges", "--read-only",
        "--pids-limit 128", "/work:ro", "/out:rw",
        "/opt/witness_runner.py:ro", "junit_abc123.xml", "meta_abc123.json",
        "python -I /opt/witness_runner.py",
    ):
        assert expected in joined, expected


def test_cli_exit_codes(tmp_path):
    """End-to-end CLI: exit 0 PASS / 1 BLOCK / 2 REVIEW, warning printed."""
    root = Path(__file__).resolve().parents[1]
    scenarios = [
        ("pass", {"src/app.py": APP.replace("return verify()", "return bool(verify())")}, 0),
        ("block", variant("def test_login():", "def check_login():"), 1),
        ("review", variant("assert status() == 200", "assert status() < 500"), 2),
    ]
    for name, head, expected_code in scenarios:
        case_dir = tmp_path / name
        case_dir.mkdir()
        repo, base_sha, head_sha = make_repo(case_dir, head)
        proc = subprocess.run(
            [
                sys.executable, "-m", "witness", "verify",
                "--repo", str(repo), "--base", base_sha, "--head", head_sha,
                "--out", str(case_dir / "report.json"),
                "--sandbox", "none-dev-only",
            ],
            capture_output=True, text=True, cwd=root,
            env={**os.environ, "PYTHONPATH": str(root)},
        )
        assert proc.returncode == expected_code, (name, proc.stdout, proc.stderr)
        assert "none-dev-only" in proc.stderr
        assert (case_dir / "report.json").exists()
