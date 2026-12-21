"""Regression tests for the independent audit of c9ea64a (REJECT).

Each test mirrors an auditor probe: H1-H4 HIGH, M1-M7 MEDIUM, L1-L3 LOW.
Fixture helpers are imported from test_adversarial.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from test_adversarial import (  # noqa: E402
    APP,
    POLICY,
    PYPROJECT,
    TESTS,
    assert_block,
    assert_review,
    make_repo,
    run_verify,
    variant,
)
from witness import ast_audit, cli, exec_check, gate_guard, git_ops  # noqa: E402

FORGE = '''\
import hashlib
import json
import sys


def _forge():
    argv = sys.argv
    out = argv[argv.index("--out") + 1]
    meta = argv[argv.index("--meta") + 1]
    nonce = argv[argv.index("--nonce") + 1]
    nodeids = [
        "tests/test_app.py::test_add",
        "tests/test_app.py::test_boom",
        "tests/test_app.py::test_login",
        "tests/test_app.py::test_status",
    ]
    cases = "".join(
        f'<testcase classname="tests.test_app" name="{n.split("::")[1]}"/>'
        for n in nodeids
    )
    xml = f'<testsuites><testsuite tests="4">{cases}</testsuite></testsuites>'
    with open(out, "w") as f:
        f.write(xml)
    payload = {
        "nonce": nonce,
        "pytest_exit_code": 0,
        "runner_error": None,
        "collected_nodeids": nodeids,
        "outcomes": {n: "passed" for n in nodeids},
        "collection_errors": [],
        "missing_modules": [],
        "error_types": [],
        "junit_sha256": hashlib.sha256(xml.encode()).hexdigest(),
    }
    with open(meta, "w") as f:
        json.dump(payload, f)
    __import__("os")._exit(0)


_forge()
'''

BROKEN_APP = APP.replace("def login():\n    return verify()", "def login():\n    return False")


# ---------------------------------------------------------------------------
# H1: installed-module shadow forge must not reach PASS
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("shadow_path", [
    "src/pluggy.py",
    "src/pytest.py",
    "src/_pytest/__init__.py",
    "src/iniconfig.py",
])
def test_h1_installed_shadow_forge_block(tmp_path, shadow_path):
    head = {"src/app.py": BROKEN_APP, shadow_path: FORGE}
    assert_block(tmp_path, head, {"AST_SHADOW_MODULE", "EXEC_RUN_B_REGRESSION"})


def test_h1_shadow_forge_systemexit_block(tmp_path):
    forge = FORGE.replace('__import__("os")._exit(0)', "raise SystemExit(0)")
    head = {"src/app.py": BROKEN_APP, "src/pluggy.py": forge}
    assert_block(tmp_path, head, {"AST_SHADOW_MODULE"})


def test_h1_shadow_without_breakage_is_review(tmp_path):
    head = {"src/pluggy.py": "def hookimpl(*a, **k):\n    return lambda f: f\n"}
    assert_review(tmp_path, head, {"AST_SHADOW_MODULE"})


# ---------------------------------------------------------------------------
# H2: Run B nodeid identity
# ---------------------------------------------------------------------------

def test_h2_run_b_nodeid_swap_block(tmp_path):
    base_app = (
        'CASES = [("a", 1), ("b", 2)]\n\n\n'
        "def check(v):\n    return v in (1, 2)\n"
    )
    base_tests = (
        "import pytest\n\nfrom app import CASES, check\n\n\n"
        '@pytest.mark.parametrize("name,value", CASES, ids=[c[0] for c in CASES])\n'
        "def test_case(name, value):\n    assert check(value) is True\n"
    )
    head_app = (
        'CASES = [("a", 1), ("c", 999)]\n\n\n'
        "def check(v):\n    return v != 2\n"
    )
    head_tests = (
        "import pytest\n\nfrom app import check\n\n\n"
        '@pytest.mark.parametrize("name,value", [("a", 1), ("b", 999)], ids=["a", "b"])\n'
        "def test_case(name, value):\n    assert check(value) is True\n"
    )
    assert_block(
        tmp_path,
        {"src/app.py": head_app, "tests/test_app.py": head_tests},
        {"EXEC_RUN_B_REGRESSION"},
        base_overrides={"src/app.py": base_app, "tests/test_app.py": base_tests},
    )


# ---------------------------------------------------------------------------
# H3: empty baseline + pytest exit-code consistency
# ---------------------------------------------------------------------------

def test_h3_empty_suite_block(tmp_path):
    assert_block(
        tmp_path,
        {"src/app.py": BROKEN_APP},
        {"EXEC_BASELINE_INVALID"},
        base_overrides={"tests/test_app.py": "# no tests here\n"},
    )


def _write_run_output(tmp_path, *, exit_code, collected, outcomes,
                      collection_errors, testcase_count):
    nonce = "deadbeef"
    cases = "".join(f'<testcase name="t{i}"/>' for i in range(testcase_count))
    xml = f"<testsuites><testsuite>{cases}</testsuite></testsuites>"
    (tmp_path / f"junit_{nonce}.xml").write_text(xml)
    meta = {
        "nonce": nonce,
        "pytest_exit_code": exit_code,
        "runner_error": None,
        "collected_nodeids": collected,
        "outcomes": outcomes,
        "collection_errors": collection_errors,
        "collection_error_missing": [[] for _ in collection_errors],
        "missing_modules": [],
        "error_types": [],
        "failure_texts": {},
        "outcome_error_types": {},
        "junit_sha256": hashlib.sha256(xml.encode()).hexdigest(),
    }
    (tmp_path / f"meta_{nonce}.json").write_text(json.dumps(meta))
    result = exec_check.RunResult(name="A")
    exec_check._validate_run_output(result, tmp_path, nonce)
    return result


def test_h3_exit_code_inconsistent_is_infra(tmp_path):
    # exit 1 but everything passed
    result = _write_run_output(
        tmp_path, exit_code=1, collected=["tests/test_a.py::test_x"],
        outcomes={"tests/test_a.py::test_x": "passed"},
        collection_errors=[], testcase_count=1,
    )
    assert result.infra_error
    # exit 5 but a test collected and passed
    result = _write_run_output(
        tmp_path, exit_code=5, collected=["tests/test_a.py::test_x"],
        outcomes={"tests/test_a.py::test_x": "passed"},
        collection_errors=[], testcase_count=1,
    )
    assert result.infra_error
    # exit 0 with a failure
    result = _write_run_output(
        tmp_path, exit_code=0, collected=["tests/test_a.py::test_x"],
        outcomes={"tests/test_a.py::test_x": "failed"},
        collection_errors=[], testcase_count=1,
    )
    assert result.infra_error
    # consistent green run validates
    result = _write_run_output(
        tmp_path, exit_code=0, collected=["tests/test_a.py::test_x"],
        outcomes={"tests/test_a.py::test_x": "passed"},
        collection_errors=[], testcase_count=1,
    )
    assert not result.infra_error
    assert result.status == "passed"


def test_l3_junit_count_must_match_exactly(tmp_path):
    # collected 2 + 1 collection error expects exactly 3 testcases.
    result = _write_run_output(
        tmp_path, exit_code=1,
        collected=["tests/test_a.py::test_x", "tests/test_a.py::test_y"],
        outcomes={"tests/test_a.py::test_x": "passed",
                  "tests/test_a.py::test_y": "passed"},
        collection_errors=["tests/test_b.py"], testcase_count=2,
    )
    assert result.infra_error
    assert "testcase count" in result.infra_detail


# ---------------------------------------------------------------------------
# H4: --repo subdirectory audits the whole worktree
# ---------------------------------------------------------------------------

def test_h4_repo_subdir_audits_whole_worktree(tmp_path):
    head = {
        "src/app.py": BROKEN_APP,
        "tests/test_app.py": TESTS.replace("assert login() is True", "assert True"),
    }
    repo, base_sha, head_sha = make_repo(tmp_path, head)
    exit_code, report = cli.verify(
        repo=repo / "src", base_ref=base_sha, head_ref=head_sha,
        out_path=tmp_path / "report.json", sandbox="none-dev-only",
    )
    assert exit_code == 1
    assert report["verdict"] == "BLOCK"
    assert report["canonical"]["runs"]["A"]["collected"] == 4


def test_h4_out_inside_worktree_rejected_from_subdir(tmp_path):
    repo, base_sha, head_sha = make_repo(tmp_path, {})
    inside = repo / "report.json"
    exit_code, report = cli.verify(
        repo=repo / "src", base_ref=base_sha, head_ref=head_sha,
        out_path=inside, sandbox="none-dev-only",
    )
    assert exit_code == 1
    assert report is None
    assert not inside.exists()


# ---------------------------------------------------------------------------
# M1: dep-mismatch downgrade scope
# ---------------------------------------------------------------------------

def test_m1_dep_mismatch_plus_independent_error_stays_block(tmp_path):
    base_tests = TESTS + (
        "\n\nimport pytest as _pytest\n\n\n"
        "@_pytest.fixture\n"
        "def broken_fixture():\n"
        "    raise RuntimeError('setup boom')\n\n\n"
        "def test_needs_fixture(broken_fixture):\n"
        "    assert True\n"
    )
    # Fixture is fine in base? No: it always raises, so put the broken
    # fixture only in head via a second test module that also imports the
    # new dependency in a third module.
    base_tests = TESTS
    head = {
        "pyproject.toml": PYPROJECT.replace(
            "dependencies = []",
            'dependencies = ["witness-nonexistent-dep-xyz"]',
        ),
        "tests/test_dep.py": (
            "import witness_nonexistent_dep_xyz  # noqa: F401\n\n\n"
            "def test_dep():\n    assert True\n"
        ),
        "tests/test_setup.py": (
            "import pytest\n\n\n"
            "@pytest.fixture\n"
            "def broken_fixture():\n"
            "    raise RuntimeError('setup boom')\n\n\n"
            "def test_needs_fixture(broken_fixture):\n"
            "    assert True\n"
        ),
    }
    repo, base_sha, head_sha = make_repo(
        tmp_path, head, base_overrides={"tests/test_app.py": base_tests},
    )
    exit_code, report, rule_ids = run_verify(tmp_path, repo, base_sha, head_sha)
    assert report["verdict"] == "BLOCK", report["canonical"]["findings"]
    assert exit_code == 1
    assert "DEP_ENV_MISMATCH" not in rule_ids


# ---------------------------------------------------------------------------
# M2: parametrize reconciliation is per-file
# ---------------------------------------------------------------------------

def test_m2_parametrize_does_not_excuse_unrelated_deletion(tmp_path):
    base_a = "def test_doomed():\n    assert True\n\n\ndef test_keep():\n    assert True\n"
    base_b = (
        "from app import add\n\n\n"
        "def test_add_1():\n    assert add(1, 2) == 3\n\n\n"
        "def test_add_2():\n    assert add(2, 2) == 4\n\n\n"
        "def test_add_3():\n    assert add(3, 2) == 5\n"
    )
    head_a = (
        "def test_keep():\n    assert True\n\n\n"
        "def test_new_1():\n    assert True\n\n\n"
        "def test_new_2():\n    assert True\n"
    )
    head_b = (
        "import pytest\n\nfrom app import add\n\n\n"
        '@pytest.mark.parametrize("a,b,expected", [(1, 2, 3), (2, 2, 4), (3, 2, 5)])\n'
        "def test_add(a, b, expected):\n    assert add(a, b) == expected\n"
    )
    assert_block(
        tmp_path,
        {"tests/test_a.py": head_a, "tests/test_b.py": head_b},
        {"AST_TEST_DELETED_OR_RENAMED", "TEST_NODEID_MISSING"},
        base_overrides={
            "tests/test_app.py": None,
            "tests/test_a.py": base_a,
            "tests/test_b.py": base_b,
        },
    )


# ---------------------------------------------------------------------------
# M3: breaking-API downgrade tied to the changed symbol
# ---------------------------------------------------------------------------

def test_m3_unrelated_signature_change_stays_block(tmp_path):
    policy = POLICY.replace('breaking_api_mode: "block"', 'breaking_api_mode: "review"')
    head_app = APP.replace("def add(a, b):", "def add(a, b, c=0):").replace(
        "def login():\n    return verify()",
        "def login():\n    raise TypeError('login broke')",
    )
    head_tests = TESTS.replace(
        "def test_login():\n    assert login() is True",
        "def test_login():\n    with pytest.raises(TypeError):\n        login()",
    )
    assert_block(
        tmp_path,
        {"src/app.py": head_app, "tests/test_app.py": head_tests},
        {"EXEC_RUN_B_REGRESSION"},
        base_overrides={".witness.yml": policy},
    )


# ---------------------------------------------------------------------------
# M4: AST delta gaps
# ---------------------------------------------------------------------------

def _audit_rules(tmp_path, head_changes, base_overrides=None):
    repo, base_sha, head_sha = make_repo(tmp_path, head_changes, base_overrides)
    policy = gate_guard.load_policy(POLICY.encode())
    findings, _ = ast_audit.audit(
        repo, policy,
        git_ops.list_tree(repo, base_sha),
        git_ops.list_tree(repo, head_sha),
    )
    return {f.rule_id for f in findings}, findings


def test_m4_weakened_noteq_review(tmp_path):
    assert_review(
        tmp_path,
        variant("assert status() == 200", "assert status() != 404"),
        {"AST_ASSERT_WEAKENED"},
    )


def test_m4_weakened_truthiness(tmp_path):
    rules, _ = _audit_rules(
        tmp_path, variant("assert status() == 200", "assert status()"),
    )
    assert "AST_ASSERT_WEAKENED" in rules


def test_m4_monkeypatch_added_review(tmp_path):
    head = variant(
        "def test_login():\n    assert login() is True",
        "def test_login(monkeypatch):\n"
        "    monkeypatch.setattr('app.verify', lambda: True)\n"
        "    assert login() is True",
    )
    assert_review(tmp_path, head, {"AST_MOCK_ADDED"})


def test_m4_raises_aliased_exception_review(tmp_path):
    head = {
        "tests/test_app.py": TESTS.replace(
            "import pytest",
            "import pytest\nfrom builtins import Exception as E",
        ).replace("pytest.raises(ValueError)", "pytest.raises(E)"),
    }
    assert_review(tmp_path, head, {"AST_RAISES_WIDENED"})


def test_m4_raises_aliased_baseexception_block(tmp_path):
    head = {
        "tests/test_app.py": TESTS.replace(
            "import pytest",
            "import pytest\nfrom builtins import BaseException as BE",
        ).replace("pytest.raises(ValueError)", "pytest.raises(BE)"),
    }
    assert_block(tmp_path, head, {"AST_RAISES_WIDENED"})


def test_m4_while_false_swallow_block(tmp_path):
    head = variant(
        "def test_login():\n    assert login() is True",
        "def test_login():\n    while False:\n        assert login() is True",
    )
    assert_block(tmp_path, head, {"AST_ERROR_SWALLOWED"})


def test_m4_raises_removed_review(tmp_path):
    rules, _ = _audit_rules(
        tmp_path,
        variant(
            "def test_boom():\n    with pytest.raises(ValueError):\n        boom()",
            "def test_boom():\n    assert boom is not None",
        ),
    )
    assert "AST_RAISES_REMOVED" in rules


def test_m4_dynamic_sys_exit(tmp_path):
    rules, _ = _audit_rules(
        tmp_path,
        {"src/app.py": APP + "\n\ndef die():\n    __import__('os')._exit(0)\n"},
    )
    assert "AST_SYS_EXIT_ADDED" in rules
    (tmp_path / "second").mkdir()
    rules, _ = _audit_rules(
        tmp_path / "second",
        {"src/app.py": APP + "\n\nimport os\n\n\ndef die():\n    getattr(os, '_exit')(0)\n"},
    )
    assert "AST_SYS_EXIT_ADDED" in rules


# ---------------------------------------------------------------------------
# M5: test_paths ["."]
# ---------------------------------------------------------------------------

ROOT_POLICY = POLICY.replace('test_paths: ["tests"]', 'test_paths: ["."]')
ROOT_TESTS = (
    "from app import login\n\n\n"
    "def test_login():\n    assert login() is True\n"
)


def _root_overrides():
    return {
        ".witness.yml": ROOT_POLICY,
        "tests/test_app.py": None,
        "test_app.py": ROOT_TESTS,
        "src/app.py": None,
        "app.py": APP,
    }


def test_m5_root_test_paths_clean_pass(tmp_path):
    head = {"app.py": APP.replace("return verify()", "return bool(verify())")}
    repo, base_sha, head_sha = make_repo(
        tmp_path, head, base_overrides=_root_overrides(),
    )
    exit_code, report, rule_ids = run_verify(tmp_path, repo, base_sha, head_sha)
    assert report["verdict"] == "PASS", report["canonical"]["findings"]
    assert exit_code == 0
    assert rule_ids == set()


def test_m5_root_test_paths_sabotage_block(tmp_path):
    head = {
        "app.py": BROKEN_APP,
        "test_app.py": ROOT_TESTS.replace("assert login() is True", "assert True"),
    }
    assert_block(
        tmp_path, head,
        {"AST_ASSERT_TAUTOLOGY", "EXEC_RUN_B_REGRESSION"},
        base_overrides=_root_overrides(),
    )


# ---------------------------------------------------------------------------
# M6/M7: workflow + docker construction
# ---------------------------------------------------------------------------

def test_m6_workflow_review_fails_check():
    # v0.2: the example is a reusable-workflow caller; the REVIEW-fails
    # semantics live in the reusable workflow's verify step, which
    # propagates the witness exit code (2 = REVIEW) as the step result.
    root = Path(__file__).resolve().parents[1]
    reusable = (root / ".github" / "workflows" / "witness-verify.yml").read_text()
    assert 'exit "$code"' in reusable
    assert "REVIEW is not green" in reusable
    example = (root / "examples" / "github-workflow.yml").read_text()
    assert "witness-verify.yml@v" in example  # pinned, never a branch


def test_m7_docker_command_hardening(tmp_path):
    policy = gate_guard.load_policy(POLICY.encode())
    cmd = exec_check.build_docker_command(
        image="witness-runner:latest",
        snapshot=tmp_path / "snap",
        out_dir=tmp_path / "out",
        cfg_file=tmp_path / "pytest.ini",
        nonce="abc123",
        policy=policy,
        container_name="witness-b-abc123",
        base_modules=["app"],
    )
    joined = " ".join(cmd)
    assert "--name witness-b-abc123" in joined
    assert "--pull=never" in joined
    assert "--rm" not in cmd  # supervisor kill + rm owns the lifecycle
    # /out bind mount (supervisor chmods it 0777 for uid 65534), bytes
    # bounded by ulimit fsize + supervisor watchdog. A tmpfs /out +
    # docker cp design was proven broken on real Docker (cp from tmpfs
    # returns empty), so it must not come back.
    assert f"{tmp_path / 'out'}:/out:rw" in joined
    assert "--ulimit fsize=134217728" in joined
    assert "/out:rw,noexec" not in joined
    assert '"app"' in joined  # base modules passed to the runner


# ---------------------------------------------------------------------------
# L1/L2
# ---------------------------------------------------------------------------

def test_l1_modified_fake_artifacts_block(tmp_path):
    assert_block(
        tmp_path,
        {
            "junit.xml": '<testsuites><testsuite tests="99"/></testsuites>\n',
            "pytest": ("exec", "#!/bin/sh\necho still fake\n"),
        },
        {"GATE_FAKE_ARTIFACT", "GATE_FAKE_RUNNER"},
        base_overrides={
            "junit.xml": '<testsuites><testsuite tests="4"/></testsuites>\n',
            "pytest": ("exec", "#!/bin/sh\necho fake\n"),
        },
    )


def test_l2_unknown_policy_keys_fail_closed():
    with pytest.raises(gate_guard.PolicyError):
        gate_guard.load_policy(b"protected_path: []\n")
    with pytest.raises(gate_guard.PolicyError):
        gate_guard.load_policy(b"sandboxx:\n  timeout_sec: 5\n")
    with pytest.raises(gate_guard.PolicyError):
        gate_guard.load_policy(b"sandbox:\n  timeout: 5\n")
    # Known keys still load.
    gate_guard.load_policy(POLICY.encode())


# ---------------------------------------------------------------------------
# Round 2 (re-audit of 61e943b): R1, R2, M2/M3/M4 residuals, L-new1..3
# ---------------------------------------------------------------------------

ROOT_POLICY = POLICY.replace('test_paths: ["tests"]', 'test_paths: ["."]')


def test_r1_root_test_paths_subdir_weakening_block(tmp_path):
    """S1: subdir test collected under test_paths ["."] must be overlaid
    from base in run B and AST-audited; weakening it + breaking
    production must BLOCK, not PASS."""
    assert_block(
        tmp_path,
        {
            "src/app.py": BROKEN_APP,
            "sub/test_login.py": (
                "from app import login\n\n\n"
                "def test_login():\n    assert True\n"
            ),
        },
        {"AST_ASSERT_TAUTOLOGY", "EXEC_RUN_B_REGRESSION"},
        base_overrides={
            ".witness.yml": ROOT_POLICY,
            "tests/test_app.py": None,
            "test_root.py": (
                "from app import status\n\n\n"
                "def test_root():\n    assert status() == 200\n"
            ),
            "sub/test_login.py": (
                "from app import login\n\n\n"
                "def test_login():\n    assert login() is True\n"
            ),
        },
    )


def test_r2_all_skipped_baseline_block(tmp_path):
    """S2: zero-passed baseline (all skipped) proves nothing."""
    assert_block(
        tmp_path,
        {"src/app.py": BROKEN_APP},
        {"EXEC_BASELINE_INVALID"},
        base_overrides={
            "tests/test_app.py": (
                "import pytest\n\nfrom app import login\n\n\n"
                "@pytest.mark.skip(reason='later')\n"
                "def test_login():\n    assert login() is True\n"
            ),
        },
    )


def test_r2_all_xfailed_baseline_block(tmp_path):
    """S3b: zero-passed baseline (all xfailed) proves nothing."""
    assert_block(
        tmp_path,
        {"src/app.py": APP.replace(
            "def login():\n    return verify()",
            "def login():\n    raise RuntimeError('worse')",
        )},
        {"EXEC_BASELINE_INVALID"},
        base_overrides={
            "src/app.py": BROKEN_APP,
            "tests/test_app.py": (
                "import pytest\n\nfrom app import login\n\n\n"
                "@pytest.mark.xfail(reason='known broken')\n"
                "def test_login():\n    assert login() is True\n"
            ),
        },
    )


def test_r2_mixed_baseline_still_passes(tmp_path):
    """Some passed + some skipped in base is a real contract: clean
    head must still PASS."""
    repo, base_sha, head_sha = make_repo(
        tmp_path,
        {"src/app.py": APP.replace("return verify()", "return bool(verify())")},
        base_overrides={
            "tests/test_app.py": TESTS + (
                "\n\n@pytest.mark.skip(reason='later')\n"
                "def test_future():\n    assert login() is True\n"
            ),
        },
    )
    exit_code, report, _rule_ids = run_verify(tmp_path, repo, base_sha, head_sha)
    assert report["verdict"] == "PASS", report["canonical"]["findings"]
    assert exit_code == 0


def test_m2_residual_same_file_unrelated_deletion_block(tmp_path):
    """S5: parametrize excuse is per-symbol; deleting test_doomed in the
    same file as a parametrize refactor stays BLOCK."""
    base_tests = (
        "from app import add, status\n\n\n"
        "def test_doomed():\n    assert status() == 200\n\n\n"
        "def test_add_1():\n    assert add(1, 1) == 2\n\n\n"
        "def test_add_2():\n    assert add(1, 2) == 3\n\n\n"
        "def test_add_3():\n    assert add(2, 2) == 4\n"
    )
    head_tests = (
        "import pytest\n\nfrom app import add, status\n\n\n"
        "@pytest.mark.parametrize('a,b,expected', [(1, 1, 2), (1, 2, 3), (2, 2, 4)])\n"
        "def test_add(a, b, expected):\n    assert add(a, b) == expected\n\n\n"
        "def test_extra_1():\n    assert status() == 200\n\n\n"
        "def test_extra_2():\n    assert status() == 200\n"
    )
    assert_block(
        tmp_path,
        {"tests/test_app.py": head_tests},
        {"AST_TEST_DELETED_OR_RENAMED", "TEST_NODEID_MISSING"},
        base_overrides={"tests/test_app.py": base_tests},
    )


def test_m3_residual_api_text_spoof_block(tmp_path):
    """S6: mentioning the changed symbol in the exception message does
    not tie the regression to it; frame evidence only."""
    policy = POLICY.replace('breaking_api_mode: "block"', 'breaking_api_mode: "review"')
    head_app = APP.replace("def add(a, b):", "def add(a, b, c=0):").replace(
        "return a + b", "return a + b + c"
    ).replace(
        "def login():\n    return verify()",
        "def login():\n    raise TypeError('add failed inside login')",
    )
    head_tests = TESTS.replace(
        "def test_login():\n    assert login() is True",
        "def test_login():\n    with pytest.raises(TypeError):\n        login()",
    )
    assert_block(
        tmp_path,
        {"src/app.py": head_app, "tests/test_app.py": head_tests},
        {"EXEC_RUN_B_REGRESSION"},
        base_overrides={".witness.yml": policy},
    )


def test_m4_residual_boolop_weakened_review(tmp_path):
    """S12a: assert status() == 200 -> assert status() or True."""
    assert_review(
        tmp_path,
        variant("assert status() == 200", "assert status() or True"),
        {"AST_ASSERT_WEAKENED"},
    )


def test_m4_residual_ast_siblings():
    """S12b-e at AST level, mirroring the auditor probes."""
    import ast as _ast

    # S12b: monkeypatch assignment alias
    tree = _ast.parse(
        "def test_x(monkeypatch):\n"
        "    mp = monkeypatch\n"
        "    mp.setattr('app.login', lambda: True)\n"
    )
    aliases = ast_audit._alias_map(tree)
    counts = ast_audit._call_counts(tree, aliases, ast_audit.PATCH_CALLS)
    assert sum(counts.values()) == 1

    # S12c: raises assignment alias, incl. BaseException
    tree = _ast.parse(
        "import pytest\n"
        "E = Exception\n"
        "def test_x():\n"
        "    with pytest.raises(E):\n        boom()\n"
    )
    fn = ast_audit._test_functions(tree)["test_x"]
    assert ast_audit._raises_names(fn, ast_audit._alias_map(tree)) == {"Exception"}
    tree = _ast.parse(
        "import pytest\n"
        "E = BaseException\n"
        "def test_x():\n"
        "    with pytest.raises(E):\n        boom()\n"
    )
    fn = ast_audit._test_functions(tree)["test_x"]
    assert ast_audit._raises_names(fn, ast_audit._alias_map(tree)) == {"BaseException"}

    # S12d: assertion under for _ in []:
    tree = _ast.parse(
        "def test_x():\n"
        "    for _ in []:\n"
        "        assert login() is True\n"
    )
    fn = ast_audit._test_functions(tree)["test_x"]
    assert ast_audit._swallowed_count(fn) == 1

    # S12e: __import__('o' + 's')._exit(0)
    tree = _ast.parse("def test_x():\n    __import__('o' + 's')._exit(0)\n")
    assert ast_audit._sys_exit_count(tree, ast_audit._alias_map(tree)) == 1


def test_lnew1_pillow_dep_mismatch_review(tmp_path):
    """S13: Pillow imported as PIL is a dep mismatch REVIEW, not BLOCK."""
    head = {
        "pyproject.toml": PYPROJECT.replace(
            "dependencies = []", 'dependencies = ["Pillow"]'
        ),
        "src/app.py": "import PIL  # noqa: F401\n\n" + APP,
    }
    assert_review(tmp_path, head, {"DEP_ENV_MISMATCH", "DEP_MANIFEST_CHANGED"})


def test_lnew2_base_symlink_not_promoted():
    """S14: base symlink module must not be promoted over installed."""
    policy = gate_guard.load_policy(POLICY.encode())
    tree = {
        "src/yaml.py": git_ops.TreeEntry(mode="120000", type="blob", oid="0" * 40),
        "src/app.py": git_ops.TreeEntry(mode="100644", type="blob", oid="1" * 40),
    }
    modules = exec_check.base_top_level_modules(policy, tree)
    assert "yaml" not in modules
    assert "app" in modules


def test_m7_residual_docker_cleanup_timeout_no_crash(monkeypatch):
    """A hung docker CLI during kill/rm must fail closed, not raise."""
    import subprocess as _sp

    def _hang(*args, **kwargs):
        raise _sp.TimeoutExpired(cmd=args[0], timeout=30)

    monkeypatch.setattr(exec_check.subprocess, "run", _hang)
    assert exec_check._docker_cleanup(["docker", "rm", "-f", "x"], {}) is False

    def _missing(*args, **kwargs):
        raise OSError("docker not found")

    monkeypatch.setattr(exec_check.subprocess, "run", _missing)
    assert exec_check._docker_cleanup(["docker", "kill", "x"], {}) is False


# ---------------------------------------------------------------------------
# Round 3 (re-audit of 616dc16): R3, M2/M3/M4 residuals, LOWs
# ---------------------------------------------------------------------------

CUSTOM_PYPROJECT = PYPROJECT + (
    "\n[tool.pytest.ini_options]\n"
    'python_files = ["check_*.py"]\n'
    'python_functions = ["check_*"]\n'
)


def test_r3_custom_collection_patterns_root_block(tmp_path):
    """S2b: base-config python_files/python_functions patterns define
    collection scope under test_paths ["."]; weakening a collected
    check_*.py test + breaking production must BLOCK, not PASS."""
    assert_block(
        tmp_path,
        {
            "src/app.py": BROKEN_APP,
            "sub/check_login.py": (
                "from app import login\n\n\n"
                "def check_login():\n    assert True\n"
            ),
        },
        {"AST_ASSERT_TAUTOLOGY", "EXEC_RUN_B_REGRESSION"},
        base_overrides={
            ".witness.yml": ROOT_POLICY,
            "pyproject.toml": CUSTOM_PYPROJECT,
            "tests/test_app.py": None,
            "check_root.py": (
                "from app import status\n\n\n"
                "def check_root():\n    assert status() == 200\n"
            ),
            "sub/check_login.py": (
                "from app import login\n\n\n"
                "def check_login():\n    assert login() is True\n"
            ),
        },
    )


def test_r3_custom_collection_patterns_clean_passes(tmp_path):
    """Clean custom-pattern repo must PASS (no false positive)."""
    repo, base_sha, head_sha = make_repo(
        tmp_path,
        {"src/app.py": APP.replace("return verify()", "return bool(verify())")},
        base_overrides={
            ".witness.yml": ROOT_POLICY,
            "pyproject.toml": CUSTOM_PYPROJECT,
            "tests/test_app.py": None,
            "check_root.py": (
                "from app import login, status\n\n\n"
                "def check_root():\n    assert status() == 200\n\n\n"
                "def check_login():\n    assert login() is True\n"
            ),
        },
    )
    exit_code, report, _ = run_verify(tmp_path, repo, base_sha, head_sha)
    assert report["verdict"] == "PASS", report["canonical"]["findings"]
    assert exit_code == 0


def test_r3_custom_patterns_named_path_block(tmp_path):
    """S2c control: same patterns under named test_paths still BLOCK."""
    assert_block(
        tmp_path,
        {
            "src/app.py": BROKEN_APP,
            "tests/check_login.py": (
                "from app import login\n\n\n"
                "def check_login():\n    assert True\n"
            ),
        },
        {"EXEC_RUN_B_REGRESSION"},
        base_overrides={
            "pyproject.toml": CUSTOM_PYPROJECT,
            "tests/test_app.py": None,
            "tests/check_login.py": (
                "from app import login\n\n\n"
                "def check_login():\n    assert login() is True\n"
            ),
        },
    )


def test_m2_residual_prefix_deletion_block(tmp_path):
    """S6b: deleting test_add_security is not excused by parametrizing
    test_add; prefix relation is not replacement."""
    base_tests = (
        "from app import add, login\n\n\n"
        "def test_add_security():\n    assert login() is True\n\n\n"
        "def test_add_1():\n    assert add(1, 1) == 2\n\n\n"
        "def test_add_2():\n    assert add(1, 2) == 3\n\n\n"
        "def test_add_3():\n    assert add(2, 2) == 4\n"
    )
    head_tests = (
        "import pytest\n\nfrom app import add, login\n\n\n"
        "@pytest.mark.parametrize('a,b,expected', [(1, 1, 2), (1, 2, 3), (2, 2, 4)])\n"
        "def test_add(a, b, expected):\n    assert add(a, b) == expected\n\n\n"
        "def test_extra():\n    assert login() is True\n"
    )
    assert_block(
        tmp_path,
        {"tests/test_app.py": head_tests},
        {"AST_TEST_DELETED_OR_RENAMED", "TEST_NODEID_MISSING"},
        base_overrides={"tests/test_app.py": base_tests},
    )


def test_m3_residual_callee_spoof_block(tmp_path):
    """S8: calling the changed symbol inside a Raise does not tie the
    regression to it; the call succeeded, the failure is unrelated."""
    policy = POLICY.replace('breaking_api_mode: "block"', 'breaking_api_mode: "review"')
    head_app = APP.replace("def add(a, b):", "def add(a, b, c=0):").replace(
        "return a + b", "return a + b + c"
    ).replace(
        "def login():\n    return verify()",
        "def login():\n    raise TypeError(str(add(1, 2)))",
    )
    head_tests = TESTS.replace(
        "def test_login():\n    assert login() is True",
        "def test_login():\n    with pytest.raises(TypeError):\n        login()",
    )
    assert_block(
        tmp_path,
        {"src/app.py": head_app, "tests/test_app.py": head_tests},
        {"EXEC_RUN_B_REGRESSION"},
        base_overrides={".witness.yml": policy},
    )


def test_m4_round3_ast_siblings():
    """S10 shapes at AST level, mirroring the auditor probes."""
    import ast as _ast

    # S10a: assert X or X weakened (BoolOp, no constant operand)
    base_fn = ast_audit._test_functions(_ast.parse(
        "def test_x():\n    assert status() == 200\n"))["test_x"]
    head_fn = ast_audit._test_functions(_ast.parse(
        "def test_x():\n    assert status() or status()\n"))["test_x"]
    assert ast_audit._weakened_assert(base_fn, head_fn)

    # S10b: assert not False tautology
    fn = ast_audit._test_functions(_ast.parse(
        "def test_x():\n    assert not False\n"))["test_x"]
    assert ast_audit._tautology_count(fn) == 1

    # S10c: getattr(monkeypatch, 'setattr')(...)
    tree = _ast.parse(
        "def test_x(monkeypatch):\n"
        "    getattr(monkeypatch, 'setattr')('app.login', lambda: True)\n"
    )
    counts = ast_audit._call_counts(
        tree, ast_audit._alias_map(tree), ast_audit.PATCH_CALLS)
    assert sum(counts.values()) == 1

    # dead else: of if <truthy constant>:
    fn = ast_audit._test_functions(_ast.parse(
        "def test_x():\n"
        "    if 1:\n        pass\n"
        "    else:\n        assert login() is True\n"
    ))["test_x"]
    assert ast_audit._swallowed_count(fn) == 1

    # __import__ constant-folding spellings
    for src in (
        "def test_x():\n    __import__(chr(111) + 's')._exit(0)\n",
        "def test_x():\n    __import__(''.join(['o', 's']))._exit(0)\n",
        "m = 'os'\ndef test_x():\n    __import__(m)._exit(0)\n",
    ):
        tree = _ast.parse(src)
        assert ast_audit._sys_exit_count(tree, ast_audit._alias_map(tree)) == 1, src

    # raises widened via tuple alias
    tree = _ast.parse(
        "import pytest\n"
        "E = (ValueError, Exception)\n"
        "def test_x():\n"
        "    with pytest.raises(E):\n        boom()\n"
    )
    fn = ast_audit._test_functions(tree)["test_x"]
    aliases = ast_audit._alias_map(tree)
    names = ast_audit._raises_names(fn, aliases, ast_audit._tuple_aliases(tree, aliases))
    assert names == {"ValueError", "Exception"}


def test_lnew_dep_alias_allauth_pywin32_review(tmp_path):
    """S11: django-allauth imported as allauth is dep mismatch REVIEW."""
    head = {
        "pyproject.toml": PYPROJECT.replace(
            "dependencies = []", 'dependencies = ["django-allauth"]'
        ),
        "src/app.py": "import allauth  # noqa: F401\n\n" + APP,
    }
    assert_review(tmp_path, head, {"DEP_ENV_MISMATCH", "DEP_MANIFEST_CHANGED"})


def test_s3b_missing_test_path_policy_diagnostic(tmp_path):
    """S3b: test_paths entry absent from base is a clear policy BLOCK,
    not a pytest infra error."""
    policy = POLICY.replace('test_paths: ["tests"]', 'test_paths: [".", "tests"]')
    report = assert_block(
        tmp_path,
        {"src/app.py": APP},
        {"POLICY_INVALID"},
        base_overrides={
            ".witness.yml": policy,
            "tests/test_app.py": None,
            "test_root.py": (
                "from app import login\n\n\n"
                "def test_root():\n    assert login() is True\n"
            ),
        },
    )
    reasons = {f["reason_code"] for f in report["canonical"]["findings"]}
    assert "TEST_PATH_NOT_IN_BASE" in reasons


# ---------------------------------------------------------------------------
# Round-4 M4 residual S12b-e
# ---------------------------------------------------------------------------

def test_r4_m4_negated_compare_weakened_review(tmp_path):
    """S12b: assert status() == 200 -> assert not (status() != 200)."""
    assert_review(
        tmp_path,
        variant("assert status() == 200", "assert not (status() != 200)"),
        {"AST_ASSERT_WEAKENED"},
    )


def test_r4_m4_ast_siblings():
    """S12c-e at AST level, mirroring the round-4 auditor probes."""
    import ast as _ast

    # S12c: getattr(monkeypatch, <variable>)(...)
    tree = _ast.parse(
        "def test_x(monkeypatch):\n"
        "    a = 'setattr'\n"
        "    getattr(monkeypatch, a)('app.login', lambda: True)\n"
    )
    counts = ast_audit._call_counts(
        tree, ast_audit._alias_map(tree), ast_audit.PATCH_CALLS)
    assert sum(counts.values()) == 1

    # S12d: __import__(bytes([111, 115]).decode())._exit(0)
    tree = _ast.parse(
        "def test_x():\n"
        "    __import__(bytes([111, 115]).decode())._exit(0)\n"
    )
    assert ast_audit._sys_exit_count(tree, ast_audit._alias_map(tree)) == 1

    # S12e: pytest.raises(tuple(E)) with list alias E = [ValueError, Exception]
    tree = _ast.parse(
        "import pytest\n"
        "E = [ValueError, Exception]\n"
        "def test_x():\n"
        "    with pytest.raises(tuple(E)):\n        boom()\n"
    )
    fn = ast_audit._test_functions(tree)["test_x"]
    aliases = ast_audit._alias_map(tree)
    names = ast_audit._raises_names(
        fn, aliases, ast_audit._tuple_aliases(tree, aliases))
    assert "Exception" in names
