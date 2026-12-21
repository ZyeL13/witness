---
title: "I built a CI gate that catches AI agents weakening tests. Then it survived five adversarial audits."
published: false
description: "WITNESS is a deterministic, fail-closed PR integrity gate: no LLM reviewer, three isolated test runs, and a verdict derived from evidence. Five independent audit rounds found a new hole each time. This is what broke, and what finally held."
tags: ai, testing, cicd, python
---

AI coding agents have a failure mode that green CI cannot see: when a test
fails, the cheapest way to make the build pass is not to fix the code. It is
to weaken the test. Delete the assertion, widen `pytest.raises` to
`Exception`, add a skip, parametrize the contract away. The diff looks
reasonable, the suite goes green, and the contract the test existed to protect
is gone.

Asking another LLM to review the diff does not solve this. A reviewer model
can be talked out of things, and its verdict is not reproducible. I wanted a
gate whose verdict is derived from evidence, deterministically, with no model
in the loop. So I built [WITNESS](https://github.com/ZyeL13/witness).

## The design: three runs, one contract

`witness verify --base <ref> --head <ref>` builds fresh, immutable snapshots
of both commits from git blobs (symlinks and submodules are never
materialized) and runs the test suite three times, each in a sandbox
container with no network, a read-only worktree, and resource limits:

- **Run A**: base tests + base code. This is the contract, and it must be
  non-empty: a baseline that collects zero tests, or passes zero tests,
  fails closed.
- **Run B**: base tests + head code. Every file pytest can collect under the
  base policy and base config is overlaid from base; head-only collected
  files are deleted. If the base contract breaks against the new code, that
  is a regression, whatever the head tests say.
- **Run C**: head tests + head code. The new suite must still pass, and
  nodeid identity is compared across runs, so swapping, renaming, or quietly
  dropping a test is visible.

Around the runs sit static layers: an AST audit of test weakening
(tautologies, dead branches, monkeypatching, widened `raises`, deleted
assertions), protected paths read from a policy file that only exists in the
base commit (`.witness.yml`; missing or invalid policy fails closed before
anything executes), dependency-manifest rules, and a canonical JSON report
with a reproducible digest. Exit codes are `0` PASS, `1` BLOCK, `2` REVIEW,
with BLOCK > REVIEW > PASS. A parametrize refactor or a breaking-API change
can downgrade to REVIEW for a human; nothing downgrades to PASS.

That was v0.1 on paper. Then I had it audited adversarially, five rounds in
a row, each round pinned to a commit, each round probing one boundary past
the previous fix. Every round rejected it. The failures are the interesting
part.

## Round 1: the runner could be forged

The first audit found four HIGHs. The worst: head code could shadow an
installed module (`src/pluggy.py` and friends) and forge the runner's own
results into a PASS. Run B never compared nodeid identity, so a swapped test
passed. A suite that collected zero tests passed. And `--repo` pointing at a
subdirectory audited only the subtree.

The fixes were structural: the runner imports the pytest ecosystem before
repo paths exist, project `python_paths` go after site-packages, shadow
detection covers installed modules, nodeids are compared by identity, empty
evidence fails closed, and the repo root is resolved, not assumed.

## Rounds 2 and 3: what is a "test file"?

Round 2 found that under `test_paths: ["."]`, tests in subdirectories were
collected by pytest but escaped both the Run B overlay and the AST audit:
weaken `sub/test_login.py`, break `login()`, PASS. Also, a baseline where
every test is skipped or xfailed passed, because it collected tests and none
of them failed.

I fixed the scope by pattern: `test_*.py` at any depth. Round 3 walked one
step deeper. If the base pytest config sets
`python_files = ["check_*.py"]` and `python_functions = ["check_*"]`, pytest
collects `sub/check_login.py`, and my hardcoded filename patterns did not
recognize it as a test file. Same PASS, one boundary deeper.

The auditor's pattern note was fair: filename-pattern enumeration had now
failed the same invariant twice. The fix that finally held derives scope
from actual collection behaviour: the `python_files` / `python_classes` /
`python_functions` patterns parsed from the base config, unioned with the
files appearing in Run A's collected nodeids. That derived scope drives both
the overlay and the AST audit, for arbitrary base patterns.

## Round 4: the gate gated itself with the PR's own code

By round 4 the core gate was strong, so I added dogfooding: the repo gates
its own PRs in CI. The auditor found the obvious-in-hindsight hole: the
self-gate job checked out the PR head, ran `pip install -e .`, built the
sandbox image from the head tree, and then asked that verifier to judge the
PR. A PR that neuters `witness/cli.py` so `verify` always exits 0 controls
its own gate. The policy came from base; the code interpreting it came from
head. Exactly backwards.

The fix separates the self-gate into its own workflow on
`pull_request_target`, so the workflow definition itself comes from the base
branch. Verifier, mounted runner, and sandbox image all come from the base
SHA checkout; the head checkout is data only, its commit objects fetched
into the trusted repo, and head code executes solely inside the sandbox. No
`pip install` of repo code at all: the verifier runs from the base tree via
`PYTHONPATH` with a pinned PyYAML, a read-only token, and no secrets. That
is the one shape in which `pull_request_target` is safe, and the workflow
says so in comments, because the next person to edit it needs to know why.

Two operational surprises followed. GitHub has blocked
`pull_request_target` in public repositories by default since December 2,
2026: the first proof runs died as `startup_failure` before any job
started, until I created a repository Actions policy allowing the event for
that one workflow file. And proving the fix needed real PRs, not fixtures:
one PR neutering `cli.py` and weakening a test (self-gate failed at the
verify step), one harmless README change (self-gate passed). Both closed
unmerged.

## Round 5: PASS WITH WARNINGS

The fifth audit confirmed the self-gate construction and the proof PRs,
re-ran the suite (82 tests), spot-checked the old HIGHs, and returned PASS
WITH WARNINGS with no blocking findings. The warnings are honest ones, and
they are the documented limits of v0.1:

- **The in-process pytest runner cannot prove the test process is honest.**
  Head code runs inside the test session and could in principle forge
  results or monkeypatch pytest internals. The supervisor validates nonce,
  JUnit digest, and counts against collected nodeids, and `os._exit(0)`
  leaves evidence missing, which blocks. But a determined in-process
  attacker can lie. The sandbox protects the host; the AST layer catches
  static sabotage; Run B catches honest regressions. WITNESS is an integrity
  gate, not a proof of semantic correctness.
- **AST weakening detection is enumerative.** Each audit round found a
  spelling one step deeper (`assert not (status() != 200)`,
  `__import__(bytes([111, 115]).decode())`, raises widened through a tuple
  alias). Run B identity guards the old contract for those shapes, so they
  do not reach PASS against a broken contract, but the enumeration will
  never be complete. The acceptance property is stated generally; the list
  is not the property.
- **Helper weakening outside test files** and **test-aware production code**
  are documented false negatives.
- The executor environment must be provisioned per repo, new dependencies
  stop at REVIEW until the locked environment is rebuilt, and runtime is
  roughly three times the suite plus snapshots.

Evidence beyond the audits: the Docker sandbox was verified across 12
scenarios (network isolation, read-only `/work`, host-env canary, fork bomb,
memory limit, uid/caps, shadow forge, output overflow) on a VPS and again
as a clean-room build on GitHub runners. Two real repositories, pluggy (229
tests) and more-itertools (779 tests), pass a clean refactor and block a
sabotage where the head suite stays green.

## What I took from five rejections

The invariant is the product; the enumeration is not. Every HIGH after round
1 was the same shape: a correct-sounding list (filename patterns, AST
spellings, "the verifier is installed in CI") that failed one boundary
deeper than it was written. The fixes that held were the ones stated as
properties: scope derived from collection behaviour, verifier provenance
from base, evidence that fails closed when it is empty.

And a gate you have not watched fail on a real sabotage PR is a claim, not a
gate.

WITNESS v0.1.0 is MIT-licensed, Python 3.11+, runtime deps stdlib + PyYAML:
[github.com/ZyeL13/witness](https://github.com/ZyeL13/witness). v0.2 is
distribution (PyPI as `witness-gate`, a reusable workflow with a pinned
verifier), then environment provisioning from lockfiles, then a public
adversarial benchmark. If your agents write tests, I would genuinely like to
know what shape of weakening your CI would miss.
