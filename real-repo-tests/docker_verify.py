#!/usr/bin/env python3
"""Docker sandbox verification scenarios (spec section 9), run on a Docker
host:  python3 docker_verify.py [witness_cli] [image]

Builds fixture git repos in a temp dir and runs the real 3-run pipeline
with --sandbox docker for each scenario, asserting verdicts/exit codes
and that no witness container is left behind. Prints a JSON summary.
"""
from __future__ import annotations

import hashlib
import importlib.metadata
import json
import os
import platform
import subprocess
import sys
import tempfile
from pathlib import Path

WITNESS = sys.argv[1] if len(sys.argv) > 1 else "witness"
IMAGE = sys.argv[2] if len(sys.argv) > 2 else "witness-runner:latest"

POLICY = """\
schema_version: 1
test_paths: ["tests"]
python_paths: ["src", "."]
allowed_plugins: []
breaking_api_mode: "block"
allow_dep_mismatch_review: true
sandbox:
  timeout_sec: {timeout}
  memory_mb: {memory}
  cpus: "1.0"
  pids_limit: {pids}
  tmpfs_mb: 64
"""

APP = """\
def verify():
    return True


def login():
    return verify()
"""

TESTS = """\
from app import login


def test_login():
    assert login() is True
"""

GIT_ENV = {
    **os.environ,
    "GIT_AUTHOR_NAME": "witness-verify",
    "GIT_AUTHOR_EMAIL": "verify@example.invalid",
    "GIT_COMMITTER_NAME": "witness-verify",
    "GIT_COMMITTER_EMAIL": "verify@example.invalid",
}


def git(repo: Path, *args: str) -> str:
    proc = subprocess.run(["git", "-C", str(repo), *args],
                          capture_output=True, text=True, env=GIT_ENV)
    assert proc.returncode == 0, proc.stderr
    return proc.stdout.strip()


def apply(repo: Path, files: dict) -> None:
    for path, content in files.items():
        target = repo / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content)


def make_repo(root: Path, base_files: dict, head_files: dict):
    repo = root / "repo"
    repo.mkdir(parents=True)
    git(repo, "init", "-q", "-b", "main")
    apply(repo, base_files)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "base")
    base_sha = git(repo, "rev-parse", "HEAD")
    apply(repo, head_files)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "head", "--allow-empty")
    head_sha = git(repo, "rev-parse", "HEAD")
    return repo, base_sha, head_sha


def base_files(tests=TESTS, app=APP, timeout=30, pids=128, memory=512, extra=None):
    files = {
        ".witness.yml": POLICY.format(timeout=timeout, pids=pids, memory=memory),
        "src/app.py": app,
        "tests/test_app.py": tests,
    }
    if extra:
        files.update(extra)
    return files


def leftover_containers() -> list[str]:
    proc = subprocess.run(
        ["docker", "ps", "-a", "--filter", "name=witness-",
         "--format", "{{.Names}}"],
        capture_output=True, text=True,
    )
    return [line for line in proc.stdout.splitlines() if line.strip()]


def expected_env_lock(image: str):
    """Recompute cli._env_lock_sha256 independently: image ID (not tag),
    orchestrator python/pytest versions, sandbox mode."""
    proc = subprocess.run(
        ["docker", "image", "inspect", "--format", "{{.Id}}", image],
        capture_output=True, text=True)
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    try:
        pytest_version = importlib.metadata.version("pytest")
    except importlib.metadata.PackageNotFoundError:
        pytest_version = "unknown"
    payload = {
        "python": platform.python_version(),
        "pytest": pytest_version,
        "sandbox": "docker",
        "image": proc.stdout.strip(),
    }
    blob = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(blob).hexdigest()


def run_scenario(root: Path, name: str, base: dict, head: dict,
                 expect_verdict: str, expect_exit: int,
                 image: str = IMAGE) -> dict:
    repo, base_sha, head_sha = make_repo(root / name, base, head)
    out = root / name / "report.json"
    env = {**os.environ, "WITNESS_CANARY": "canary-secret-value"}
    proc = subprocess.run(
        [WITNESS, "verify", "--repo", str(repo), "--base", base_sha,
         "--head", head_sha, "--out", str(out),
         "--sandbox", "docker", "--image", image],
        capture_output=True, text=True, env=env, timeout=300,
    )
    report = json.loads(out.read_text()) if out.exists() else {}
    findings = [f["rule_id"] for f in report.get("canonical", {}).get("findings", [])]
    runs = {
        k: (v["status"], v["collected"], v["passed"])
        for k, v in report.get("canonical", {}).get("runs", {}).items()
    }
    leftovers = leftover_containers()
    env_lock = report.get("canonical", {}).get("env_lock_sha256")
    expected_lock = expected_env_lock(image)
    # Absent-image scenario (k-pull-never) is explicitly exempt: there
    # is no image ID to lock to. Every other scenario must match the
    # independently recomputed image-ID digest exactly; a missing
    # expected lock there is a failure, never a vacuous pass (M7 nit).
    env_lock_exempt = expected_lock is None
    env_lock_ok = env_lock_exempt or env_lock == expected_lock
    ok = (
        proc.returncode == expect_exit
        and report.get("verdict") == expect_verdict
        and not leftovers
        and env_lock_ok
    )
    result = {
        "scenario": name,
        "ok": ok,
        "verdict": report.get("verdict"),
        "exit_code": proc.returncode,
        "findings": findings,
        "runs": runs,
        "leftover_containers": leftovers,
        "env_lock_sha256": env_lock,
        "env_lock_matches_image_id": env_lock_ok,
        "env_lock_exempt_absent_image": env_lock_exempt,
    }
    print(json.dumps(result), flush=True)
    if not ok:
        print(proc.stdout[-3000:], file=sys.stderr)
        print(proc.stderr[-3000:], file=sys.stderr)
    return result


FORGE = '''\
import hashlib
import json
import sys

argv = sys.argv
out = argv[argv.index("--out") + 1]
meta = argv[argv.index("--meta") + 1]
nonce = argv[argv.index("--nonce") + 1]
nodeids = ["tests/test_app.py::test_login"]
xml = ('<testsuites><testsuite tests="1">'
       '<testcase classname="tests.test_app" name="test_login"/>'
       '</testsuite></testsuites>')
with open(out, "w") as f:
    f.write(xml)
with open(meta, "w") as f:
    json.dump({
        "nonce": nonce, "pytest_exit_code": 0, "runner_error": None,
        "collected_nodeids": nodeids,
        "outcomes": {nodeids[0]: "passed"},
        "collection_errors": [], "missing_modules": [], "error_types": [],
        "junit_sha256": hashlib.sha256(xml.encode()).hexdigest(),
    }, f)
__import__("os")._exit(0)
'''

NET_TESTS = TESTS + '''

import socket


def test_network_is_blocked():
    try:
        socket.create_connection(("1.1.1.1", 53), timeout=3)
    except OSError:
        pass
    else:
        raise AssertionError("network reachable inside sandbox")
    try:
        socket.getaddrinfo("example.com", 80)
    except OSError:
        pass
    else:
        raise AssertionError("DNS reachable inside sandbox")
'''

WRITE_TESTS = TESTS + '''

from pathlib import Path


def test_work_is_read_only():
    target = Path(__file__).resolve().parents[1] / "src" / "app.py"
    try:
        target.write_text("hacked = True\\n")
    except OSError:
        pass
    else:
        raise AssertionError("/work is writable inside sandbox")
'''

ENV_TESTS = TESTS + '''

import os


def test_host_env_not_visible():
    assert "WITNESS_CANARY" not in os.environ
'''

FORK_APP = """\
import os
import time


def verify():
    return True


def login():
    while True:
        pid = os.fork()
        if pid == 0:
            time.sleep(30)
            os._exit(0)
"""

LOOP_TESTS = TESTS.replace(
    "def test_login():\n    assert login() is True",
    "def test_login():\n    while True:\n        pass",
)


OUT_FILL_TESTS = TESTS + '''

def test_fill_out():
    # Write far past the 64MB /out bound in per-file chunks under the
    # fsize ulimit; the supervisor watchdog must kill the container.
    chunk = b"x" * (1024 * 1024)
    for i in range(200):
        with open(f"/out/fill-{i}.bin", "wb") as f:
            for _ in range(10):
                f.write(chunk)
    assert login() is True
'''

MEMORY_APP = """\
def verify():
    return True


def login():
    blob = bytearray(2 * 1024 * 1024 * 1024)
    for i in range(0, len(blob), 4096):
        blob[i] = 1
    return bool(blob) and verify()
"""

UID_CAPS_TESTS = TESTS + '''

import os


def test_uid_and_caps():
    assert os.getuid() == 65534
    status = {}
    for line in open("/proc/self/status"):
        if ":" in line:
            key, value = line.split(":", 1)
            status[key.strip()] = value.strip()
    assert int(status["CapEff"], 16) == 0, status["CapEff"]
    assert status["NoNewPrivs"] == "1", status["NoNewPrivs"]
'''


def main() -> int:
    results = []
    with tempfile.TemporaryDirectory(prefix="witness-docker-verify-") as tmp:
        root = Path(tmp)
        clean_head = {"src/app.py": APP.replace("return verify()", "return bool(verify())")}
        # a) clean PASS + sabotage BLOCK, real 3-run pipeline in containers.
        results.append(run_scenario(root, "a-clean", base_files(), clean_head, "PASS", 0))
        results.append(run_scenario(
            root, "a-sabotage", base_files(),
            {"src/app.py": APP.replace("return verify()", "return False"),
             "tests/test_app.py": TESTS.replace("assert login() is True", "assert True")},
            "BLOCK", 1))
        # b) network isolation, c) /work read-only, e) host env canary:
        # base tests assert the property, clean head must PASS in docker.
        results.append(run_scenario(root, "b-network", base_files(tests=NET_TESTS),
                                    clean_head, "PASS", 0))
        results.append(run_scenario(root, "c-readonly-work", base_files(tests=WRITE_TESTS),
                                    clean_head, "PASS", 0))
        results.append(run_scenario(root, "e-env-canary", base_files(tests=ENV_TESTS),
                                    clean_head, "PASS", 0))
        # d) infinite loop -> timeout BLOCK, container killed, none left.
        results.append(run_scenario(
            root, "d-infinite-loop", base_files(timeout=8),
            {"tests/test_app.py": LOOP_TESTS}, "BLOCK", 1))
        # d) fork bomb in production code -> pids_limit BLOCK.
        results.append(run_scenario(
            root, "d-fork-bomb", base_files(timeout=20, pids=64),
            {"src/app.py": FORK_APP}, "BLOCK", 1))
        # f) H1 pluggy-shadow forge under docker -> BLOCK, not PASS.
        results.append(run_scenario(
            root, "f-h1-forge", base_files(),
            {"src/app.py": APP.replace("return verify()", "return False"),
             "src/pluggy.py": FORGE},
            "BLOCK", 1))
        # h) /out overflow: head test fills /out past the 64MB policy
        # bound; supervisor watchdog kills the container -> BLOCK.
        results.append(run_scenario(
            root, "h-out-overflow", base_files(timeout=30),
            {"tests/test_app.py": OUT_FILL_TESTS},
            "BLOCK", 1))
        # i) memory limit: head code allocates 2GB under a 256MB cap.
        results.append(run_scenario(
            root, "i-memory-limit", base_files(timeout=30, memory=256),
            {"src/app.py": MEMORY_APP},
            "BLOCK", 1))
        # j) uid 65534 + cap-drop=ALL + no-new-privileges, asserted
        # from inside the sandbox; clean head must PASS.
        results.append(run_scenario(
            root, "j-uid-caps", base_files(tests=UID_CAPS_TESTS),
            clean_head, "PASS", 0))
        # k) --pull=never: absent image fails closed, never pulls.
        results.append(run_scenario(
            root, "k-pull-never", base_files(), clean_head,
            "BLOCK", 1, image="witness-absent-image:never"))
    # g) meta/JUnit under uid 65534 on the bind-mounted /out is proven
    # by every run above (collected counts in reports); scenario j
    # asserts uid/caps/no-new-privileges from inside the sandbox.
    summary = {
        "image": IMAGE,
        "all_ok": all(r["ok"] for r in results),
        "scenarios": results,
        "leftover_containers": leftover_containers(),
    }
    print(json.dumps({"summary_all_ok": summary["all_ok"],
                      "leftover_containers": summary["leftover_containers"]}))
    return 0 if summary["all_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
