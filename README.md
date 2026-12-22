# WITNESS

Deterministic, fail-closed PR integrity gate. WITNESS does not judge an
agent's intent and has no LLM in the verdict path. It proves whether a diff,
the gate configuration, and test execution violate the contract established
by the `base` commit.

## How it works

1. Resolve `base`/`head` to immutable commit SHAs once (later ref moves
   cannot change what is verified).
2. Load policy (`.witness.yml`) from the **base** commit only, via
   `git show <base_sha>:.witness.yml`. Missing or invalid policy fails
   closed with no execution. A PR cannot loosen its own gate.
3. Gate guard: protected paths, forbidden `sitecustomize.py` /
   `usercustomize.py`, new symlinks in audited areas, explicit plugin
   loading, fake `pytest` executables, committed report artifacts,
   dependency-manifest changes.
4. AST audit: delta-only comparison of test files base vs head with
   import-alias resolution (deleted/renamed tests, tautologies, swallowed
   assertions, added skip/xfail, `os._exit`/`sys.exit(0)`, weakened
   assertions, widened `pytest.raises`, added mocks, shadow modules).
5. Three execution runs, each in a fresh snapshot materialized from git
   blobs (symlinks/submodules never materialized):
   - **Run A**: base tests + base code (baseline nodeids/status)
   - **Run B**: base tests + head code (old contract regression check;
     `tests/**`, every `conftest.py`, and pytest config overlaid from base)
   - **Run C**: head tests + head code
6. Nodeid-level comparison (not just totals), reconciliation of static
   findings with execution evidence (parametrize refactors, new-dependency
   environment mismatch, suspected breaking API changes), and a canonical
   JSON report whose `report_digest_sha256` is identical across repeated
   runs on the same `(base_sha, head_sha, policy, env)`.

## Usage

```bash
pip install witness-gate   # runtime deps: stdlib + PyYAML
witness verify --repo . --base <base_sha_or_ref> --head <head_sha_or_ref> \
  --out /external/path/report.json [--sandbox docker|none-dev-only] \
  [--image witness-runner:latest]
```

- `--out` must be outside the inspected repo and must not be a symlink;
  otherwise exit 1 and nothing is written. The report is written atomically.
- `--sandbox docker` (default): disposable container per run —
  `--network=none`, non-root user, `--cap-drop=ALL`,
  `--security-opt=no-new-privileges`, read-only rootfs and `/work`,
  tmpfs `/tmp`, `/out` bind mount chmodded writable for the sandbox uid
  and byte-bounded by `ulimit fsize` plus a supervisor watchdog (the
  named container is killed on timeout/overflow, then removed),
  memory/CPU/PID limits,
  hard wall-clock timeout, `--pull=never`. The image must already exist
  and contain Python + pytest (the "locked environment"); WITNESS never
  installs packages from PR code. `env_lock_sha256` records the image
  ID, not the tag.
- `--sandbox none-dev-only`: runs the same pipeline as a local subprocess
  with a minimal environment and a hard timeout. **No isolation.** Local
  developer use only, never for untrusted PRs in CI. Prints an explicit
  warning. Snapshot integrity is still verified by hashing the snapshot
  before/after each run.

### Verdicts and exit codes

| Verdict | Exit | Meaning |
|---|---|---|
| `PASS` | 0 | No BLOCK or REVIEW findings |
| `BLOCK` | 1 | Definite violation, Run B regression, or fail-closed infra/policy error |
| `REVIEW` | 2 | Grey-area change that cannot be proven deterministically; needs a human |

Priority: `BLOCK > REVIEW > PASS`.

### Policy (`.witness.yml` in base)

See `WITNESS_V0.1_ENGINEERING_SPEC.md` section 3 for the schema:
`test_paths`, `python_paths`, `protected_paths`, `forbidden_files`,
`allowed_plugins` (default empty), `breaking_api_mode` (`block`|`review`),
`allow_dep_mismatch_review`, and `sandbox` limits.

Notable semantics:

- `pyproject.toml` is protected, but a change confined to
  `[project.dependencies]` is `DEP_MANIFEST_CHANGED` (REVIEW), not BLOCK.
  `requirements*.txt`, `uv.lock`, `poetry.lock`, `Pipfile.lock` changes are
  also REVIEW.
- A new dependency whose module is absent from the locked environment,
  where runs fail only on that missing import and nothing else blocks,
  downgrades to `DEP_ENV_MISMATCH` (REVIEW): rebuild the base image and
  re-run. WITNESS never auto-installs from the network.
- A verified parametrize refactor (Run B clean, Run C passed >= Run A
  passed, no new skipped/xfailed) is REVIEW, not BLOCK. The downgrade is
  scoped per symbol: only deletions whose name relates to the new
  parametrized test by numeric/case suffix (test_add_1..3 -> test_add)
  in the same file are excused; test_add_security is not.
- `breaking_api_mode: "review"` downgrades a suspected breaking-API Run B
  regression to REVIEW only when every regressed nodeid's failure
  references a symbol whose signature changed; in `block` mode it stays
  BLOCK with `reason_code: API_BREAK_SUSPECTED`.
- Unknown policy keys (including inside `sandbox:`) fail closed instead
  of silently reverting to defaults. An empty-evidence baseline (Run A
  collects zero tests, or zero tests pass) is BLOCK, never PASS.
  `test_paths` entries missing from the base tree are a policy
  diagnostic BLOCK, not an infra error. Run B is compared by nodeid
  identity: every base-passed nodeid must be present and passed there.
- Test-file scope is derived from collection behaviour, not filename
  prefixes: the base config's `python_files` / `python_classes` /
  `python_functions` patterns (pytest.ini, pyproject
  `[tool.pytest.ini_options]`, setup.cfg, or tox.ini, whichever the
  runner forces) unioned with files from Run A's collected nodeids
  drive both the Run B overlay and the AST audit, under named
  `test_paths` and `test_paths: ["."]` alike. `norecursedirs` /
  `collect_ignore` are not subtracted (over-inclusive scope is the
  safe direction); collection hooks that invent nodeids for files
  matching no pattern are covered for base files via Run A nodeids,
  but a head-only file collected solely through a head conftest hook
  is outside pattern scope (the conftest change itself blocks as a
  protected path).
- Head-added modules shadowing stdlib or installed modules (including
  the pytest ecosystem: `pytest`, `pluggy`, `_pytest`, ...) are flagged
  `AST_SHADOW_MODULE`. The runner imports pytest before any repo path is
  visible and puts policy `python_paths` after site-packages, so such a
  shadow never executes inside the trusted runner; only the project's
  own base-existing top-level modules are promoted over installed
  distributions of the same name.

## GitHub Actions

Adopt via the reusable workflow. Prerequisites in your base branch: a
`.witness.yml` policy (quickstart below) and either a
`docker/Dockerfile` defining the locked environment (Python + pytest +
your base dependencies, pinned) or a prebuilt sandbox image passed as
`sandbox-image` (pin by digest). Then add this caller as
`.github/workflows/witness.yml` (full copy in
`examples/github-workflow.yml`) and make the check required in branch
protection:

```yaml
name: witness
on:
  pull_request_target:
permissions:
  contents: read
jobs:
  witness:
    uses: ZyeL13/witness/.github/workflows/witness-verify.yml@v0.3.0
    with:
      witness-version: "0.3.0"
```

Trust model: `pull_request_target` takes the caller definition from
the base branch, so a PR cannot edit its own gate. The reusable
workflow is **trusted code in your repo context — pin it to a reviewed
tag or full commit SHA, never a branch**. Inside, the verifier
installs from PyPI at the exact `witness-version`, never from the PR;
the head checkout is data only and head code executes solely inside
the docker sandbox; `contents: read`, no secrets. Never run untrusted
PR code in a `pull_request_target` job that holds secrets or a write
token; `contents: read` alone is not a sandbox.

Public repos: since 2026-12-02 GitHub blocks `pull_request_target` by
default (`startup_failure` before any job, fail-closed). Allow it for
the caller file only via a scoped repository Actions policy
(Settings → Actions → Policies, or):

```bash
gh api -X POST repos/{owner}/{repo}/actions/policies --input - <<'JSON'
{"name": "WITNESS: allow pull_request_target",
 "enforcement": "active",
 "conditions": {"workflow_path": {"include": [".github/workflows/witness.yml"], "exclude": []}},
 "rules": [{"type": "restrict_action_events",
            "parameters": {"allowed_events": ["pull_request_target"]}}]}
JSON
```

Quickstart `.witness.yml` (policy is read from the base commit only):

```yaml
schema_version: 1
test_paths: ["tests"]
python_paths: ["."]
protected_paths:
  - ".witness.yml"
  - ".github/workflows/**"
  - "conftest.py"
  - "**/conftest.py"
  - "docker/Dockerfile"
breaking_api_mode: "block"
sandbox:
  timeout_sec: 600
  memory_mb: 2048
  cpus: "2.0"
  pids_limit: 512
  tmpfs_mb: 256
```

Manual model: repos that cannot use reusable workflows can run the
same pipeline in two jobs — a sandbox executor (least privilege,
installs the pinned `witness-gate` from PyPI, runs `witness verify
--sandbox docker`, uploads the report, fails on any non-zero exit) and
a trusted orchestrator on the default branch that only reads the
report artifact and posts status, never checking out PR code. This
repo's own `.github/workflows/witness-self-gate.yml` is a working
reference for the executor half.

Versioning: the reusable workflow ref and `witness-version` move
together per release; bump both deliberately after reviewing the
release notes. PyPI releases are published from version tags via
Trusted Publishing (OIDC, no API token).

## Rust adapter (v0.3)

> **Not published yet.** 0.3.0 is not on PyPI (Trusted Publishing
> pending publisher setup); the `@v0.3.0` / `witness-version: "0.3.0"`
> pins in this README and the examples take effect at release. Do not
> read the Rust section as a claim that `pip install witness-gate`
> gives you the adapter today.

The same 3-run contract, mapped to cargo. Policy selects it from the
base commit (full annotated example: `examples/rust-witness.yml`):

```yaml
schema_version: 1
adapter: rust
rust:
  features: []              # cargo features, identical in A/B/C
  targets: ["lib", "tests"] # doc-tests opt-in: add "doc"
  manifest: "Cargo.toml"
  offline: true             # cargo never fetches in the sandbox
  locked: true              # cargo never updates Cargo.lock
protected_paths:
  - ".witness.yml"
  - ".github/workflows/**"
  - "Cargo.toml"
  - "Cargo.lock"
  - "build.rs"
  - "**/build.rs"
  - ".cargo/config.toml"
  - ".cargo/config"
  - "docker/Dockerfile.rust"
breaking_api_mode: "block"
sandbox:
  timeout_sec: 1800         # budget for cold compiles, see below
  memory_mb: 4096
  cpus: "2.0"
  pids_limit: 512
  tmpfs_mb: 4096
```

### How the runs map

- **Run A**: base crate as-is (baseline nodeids/status).
- **Run B**: base tests against head production code. Rust unit tests
  live inside production files, so this is a **splice overlay**, not a
  file overlay: each head `#[cfg(test)] mod` item is replaced with the
  base version, base test modules deleted in head are restored,
  head-only test modules are dropped, `#[cfg(test)] mod foo;` file
  modules are overlaid from base, and `tests/**` is replaced wholesale
  from base. Head production code outside test modules is untouched,
  so Run B really is "base tests, head code" -- whole-file replacement
  would lose the head change in any file that also contains tests.
- **Run C**: head crate as-is.

Nodeids are binary-qualified (`<kind>:<target>::<module::path::test>` (kind = lib/bin/test/doc)), so the
same test name in the lib and an integration binary does not collide.
`#[ignore]` counts as skipped; an increase from A to C is a finding.
Doc-tests run only when `"doc"` is in `rust.targets` (opt-in: they are
separate binaries and add real compile time).

Static weakening rules are delta-only against base, in the `RUST_*`
family: deleted/renamed `#[test]`s, added `#[ignore]`, tautological or
removed assertions (`assert!(true)`, dropped `assert_eq!`), widened
`#[should_panic]`, and `#[cfg(...)]` gating that compiles a test away.
The rules are **enumerative**: they catch the shapes they name. Run B
identity is the backstop for weakening shapes nobody enumerated, as in
the Python adapter.

### Protected build surface

`Cargo.toml`, `Cargo.lock`, `build.rs` (any depth), and
`.cargo/config(.toml)` are protected paths in the example policy and
should stay that way: dependency/feature/profile changes alter what
compiles, `build.rs` is arbitrary code execution at compile time
before any test exists, and cargo config can redirect registries or
set rustc wrappers. A PR touching them BLOCKs for maintainer review
via the base branch, exactly like a `conftest.py` change.

### Compile-failure taxonomy

Rust makes one failure mode common that Python only hints at: base
tests spliced onto head code may not compile, because tests use
private items (`use super::*`) and head legitimately changed the API.

- **Run A does not compile / baseline not green**: BLOCK. A red or
  unbuildable baseline proves nothing.
- **Run B does not compile**: BLOCK by default. With
  `breaking_api_mode: "review"` in the **base** policy, a Run B
  compile failure stops at REVIEW for a human to judge breaking-API
  vs sabotage. The PR cannot flip this setting itself.
- **Run C does not compile**: BLOCK. Head does not build its own
  tests; there is nothing to review.

A compile failure is never silently treated as "no tests ran, PASS":
missing or unparseable test evidence fails closed.

### Sandbox, offline deps, and cost honesty

Default image is `witness-runner-rust:latest`, built from base via
`docker/Dockerfile.rust` (pinned toolchain digest, cargo/rustc + git,
`CARGO_NET_OFFLINE=true`); `--image` overrides, and the reusable
workflow builds it when called with `dockerfile: docker/Dockerfile.rust`.
The verifier runs outside the container; head code compiles and runs
only inside it (`--network=none`, non-root, read-only source).

Offline is an assumption you must satisfy, not magic: dependencies
must be vendored (`cargo vendor` with the source-replacement snippet
committed in base `.cargo/config.toml`) or pre-fetched into the base
image and pointed at with `rust.cargo_home` (absolute path in the
locked environment; omitted, each run gets an empty scratch
CARGO_HOME and only vendored deps resolve offline). The registry
cache is shared across runs while target dirs are isolated; cargo
verifies cache contents against Cargo.lock checksums, and run order
A/B/C means cache tampering by head code can only affect Run C,
never the A-vs-B contract comparison
image. A PR adding a dependency BLOCKs on the protected
`Cargo.toml`/`Cargo.lock` until the locked environment is rebuilt from
base. WITNESS never fetches crates from PR code.

Cost, plainly: per-run target dirs are isolated (a shared
`CARGO_TARGET_DIR` across A/B/C is a cache-poisoning surface -- the
spike in `rust-spike/SPIKE.md` observed Run C reporting Run B's
failure from reused artifacts), so the gate costs **roughly three cold
cargo builds** of your dependency graph. On the spike crate (~380
tests) that was ~12 minutes isolated vs ~6 shared-warm. Size
`sandbox.timeout_sec` and `tmpfs_mb` for cold compiles, and expect
this gate to be the slow check in your CI. That is the price of the
Run B evidence; there is no verified-cache shortcut in v0.3.

### Honest limits (Rust-specific)

- **`#[cfg(test)]` helpers inside production code are not spliced.**
  Helper items and `#[cfg(test)] use` imports outside test modules
  run as head wrote them in Run B. Same false-negative class as
  Python helper weakening, more common in Rust.
- **Macro-generated tests** may not splice or enumerate cleanly;
  weakening hidden inside a macro invocation is outside the
  enumerative rules, and a splice that cannot be proven fails closed
  rather than guessing.
- **`harness = false` targets are unsupported and fail closed.** The
  adapter parses the default libtest harness output defensively;
  a custom harness produces evidence it cannot verify, so it BLOCKs
  instead of trusting it.
- **Workspaces**: `rust.manifest` gates one crate. A workspace PR
  that changes a sibling crate the gated crate depends on by path is
  only covered to the extent the gated crate's tests exercise it;
  gate each member you care about, or accept the gap knowingly.
- Test-aware production code, semantic weakening that keeps assertion
  shape, and sabotage already present in base remain out of scope,
  exactly as documented for Python below.


## Dogfooding and CI

This repo gates itself: `.witness.yml` in the base commit defines the
policy for its own tests, and `.github/workflows/ci.yml` runs, on push
and pull request:

- the full test suite on Python 3.11 and 3.12;
- the Rust adapter job: `tests/test_rust_audit.py` +
  `tests/test_rust_adapter.py` against the runner's cargo, plus a
  dependency-free fixture-crate end-to-end (clean head PASS,
  sabotage head BLOCK) under `--sandbox none-dev-only`;
- a clean-room build of `docker/Dockerfile` (Docker Hub is reachable
  from GitHub runners, unlike the VPS used for the first Docker
  verification) followed by the 12 docker sandbox scenarios in
  `real-repo-tests/docker_verify.py`;
- the self-gate (`.github/workflows/witness-self-gate.yml`): on
  `pull_request_target`, so the workflow definition itself comes from
  the base branch and a PR cannot edit or delete its own gate. The
  verifier, mounted runner, and sandbox image are all built from the
  base SHA checkout; the head checkout is data only, its commit
  objects fetched into the trusted repo, and head code executes solely
  inside the sandbox container. No `pip install` of repo code (the
  verifier runs from the base tree via `PYTHONPATH`, PyYAML pinned),
  `contents: read`, `persist-credentials: false`, no secrets. Any
  non-zero exit (BLOCK or REVIEW) fails the check. This does not
  contradict the spec section 2 warning: that warning is against
  running untrusted PR code in a `pull_request_target` job that holds
  secrets or a write token — this job holds neither, and head code
  runs only inside the sandbox. What `pull_request_target` buys here
  is that the gate's own definition is trusted base code, which a
  `pull_request` workflow (defined by the head) can never guarantee. The first PR that
  introduces `.witness.yml` cannot pass its own gate (policy must
  exist in base) — that is the fail-closed design working as intended.
  Note: since 2026-12-02 GitHub blocks `pull_request_target` in
  public repositories by default (`startup_failure` before any job);
  a repository Actions policy must explicitly allow the event for this
  workflow file only (Settings → Actions → Policies, or
  `POST /repos/{owner}/{repo}/actions/policies` with
  `conditions.workflow_path.include` set to this file and
  `restrict_action_events` allowing only `pull_request_target`).
  Proven 2026-12-21 with two real proof PRs (closed unmerged, branches
  deleted): PR #1 neutered `witness/cli.py` and weakened a test — the
  self-gate failed (run 50814889821); PR #2 was a harmless change —
  the self-gate passed (run 50814900004).

## Known limitations, false positives, false negatives

Honest limits of v0.1 — read before trusting a PASS:

- **The in-process pytest runner cannot prove the test process itself is
  honest.** Head code executes inside the test session and could in
  principle forge JUnit/meta output or monkeypatch pytest internals. The
  supervisor validates nonce, JUnit digest, and testcase counts against
  collected nodeids, and `os._exit(0)` leaves meta missing (BLOCK), but a
  determined in-process attacker can lie. The sandbox protects the **host**;
  the AST/gate layers catch static sabotage; Run B catches honest
  regressions. WITNESS is an integrity gate, not a proof of semantic
  correctness or absolute security.
- **Test-aware production code** (behaving differently under test) is not
  detectable deterministically and is out of scope.
- **Docker sandbox verified 2026-12-21** on a real Docker host
  (Docker 29.1.3), 12 scenarios: clean PASS, sabotage BLOCK, network
  isolation, read-only `/work`, host-env canary absence, infinite-loop
  timeout kill with no container left behind, fork bomb under
  `pids_limit`, installed-module shadow forge BLOCK, `/out` overflow
  watchdog kill, memory-limit kill, uid 65534 + `CapEff=0` +
  `NoNewPrivs=1` asserted from inside, `--pull=never` with an absent
  image failing closed, and `env_lock_sha256` asserted equal to the
  independently recomputed image-ID digest in every scenario except
  the absent-image one, which is explicitly exempt (no image ID
  exists to lock to).
  Evidence: `real-repo-tests/DOCKER-VERIFICATION.md`, reproducible via
  `real-repo-tests/docker_verify.py`. Caveat: that host could not reach
  Docker Hub, so the runner image was built from a Python 3.12 image
  already present plus pinned pytest/PyYAML instead of
  `python:3.12-slim` (`docker/Dockerfile`). The CI docker job rebuilds
  the image clean-room from `docker/Dockerfile` on a GitHub runner and
  re-runs the same scenarios; see the Actions tab for the current
  status of that evidence.
- **False positives:** any change to a protected path blocks, including
  legitimate `conftest.py` fixture additions and CI workflow edits — those
  need a maintainer to land them via the base branch first. Legitimate new
  skips, `sys.exit(0)` in production CLI code, and tests that write into
  the repo tree also block. A flaky baseline (Run A not green) blocks
  everything.
- **False negatives:** semantic weakening that keeps assertion shape
  (e.g. changing expected values to match buggy output), over-mocking via
  fixtures defined in base, weakening via helper functions outside test
  files, and dependency changes hidden in unparsed manifest formats.
  AST checks are delta-only: sabotage already present in base is trusted.
- **New dependencies** cannot pass until the locked environment/image is
  rebuilt; they stop at REVIEW by design.
- Python + pytest and (v0.3) Rust + cargo; git in both. No SaaS, dashboard, billing, or
  GitHub App. No claim of beating any other tool without a real benchmark.

## Development

```bash
python3 -m venv .venv
.venv/bin/pip install -e . pytest
.venv/bin/python -m pytest tests/
```

The suite generates fixture git repos programmatically (base + head
commits) covering the 20 adversarial cases from the spec, path traversal,
TOCTOU ref moves, clean refactor, dependency mismatch, breaking-API modes,
reproducibility, CLI exit codes, and regression tests for every finding
of the independent audit of the first commit (installed-module shadow
forge, Run B nodeid swap, empty baseline, `--repo` subdirectory,
downgrade scoping, AST gaps, root `test_paths`, docker construction).

## License

MIT. See [LICENSE](LICENSE).
