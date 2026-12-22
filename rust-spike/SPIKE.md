# WITNESS Rust adapter spike (2026-12-22)

Spike, not a product build. Question: does the WITNESS 3-run model
(A base tests+base code, B base tests+head code, C head tests+head code)
map to Rust/cargo, and where does it break? Test subject: x-alpha at
`a362f27` (~380 `#[test]`s, inline `#[cfg(test)]` modules throughout
`src/`, integration tests in `tests/`, no `build.rs`, no workspace).

Prototype: `rust_spike.py` (stdlib Python, runs anywhere, shells out to
cargo). Proof runs on the VPS (cargo 1.100.1, 2 cores, jobs=2, nice).

## Nodeid identity and outcomes

- libtest names are module paths (`clock::tests::wall_jump_...`,
  `failure_sim::...` for integration binaries). They are stable across
  runs and work as nodeids, with one caveat: the same test name in two
  binaries (lib + bin + each `tests/*.rs`) collides in a flat map. The
  spike keys by name only; a real adapter must key by
  (binary target, name), parsed from the `Running ...` headers.
- Outcomes: stable cargo/libtest has no machine-readable result format
  (`--format json` is nightly-only, `-Z unstable-options`). The spike
  parses libtest text (`test NAME ... ok|FAILED|ignored`). That is
  brittle against test output interleaving and custom harnesses
  (`harness = false`), but workable: `--test-threads=2` kept lines
  intact in practice. A real adapter should either require the default
  harness and parse defensively (fail closed on unparseable/missing
  summary), or use `cargo nextest` (JUnit output, list format) as the
  executor, trading a new dependency for structured results.
- `#[ignore]` maps to pytest skip: count increase A->C is a finding.
  Doc-tests are a separate binary and were included by default
  `cargo test`; policy should decide explicitly.

## Overlay scope: the hard part

Python overlay is file-level because tests live in test files. Rust unit
tests live inside production files, three shapes in x-alpha:

1. `#[cfg(test)] mod tests { ... }` inline in a production file.
2. `#[cfg(test)] mod foo_tests;` with the module in a sibling file.
3. `#[cfg(test)]` helper items inside production functions, and
   `#[cfg(test)] use` imports.

Spike approach: **extract-and-splice**. For every `src/**/*.rs` present
in both trees, replace each head `#[cfg(test)] mod` item (inline block,
brace-matched) with the base version, append base test modules deleted
in head, drop head-only test modules, overlay base `*_tests.rs` files,
and replace `tests/` wholesale from base. Head production code outside
test modules is untouched, so Run B really is "base tests, head code".

Invariant claimed: every test that exists in base runs in Run B against
head production code, with base test bodies. Limits, honestly:

- Brace matching is not parsing. Strings/comments are handled
  approximately; raw strings, char literals containing braces, and
  macro-generated test modules can break the splice. A real adapter
  needs `syn` (span-accurate item extraction) or rustc-based tooling,
  which means the adapter itself is partly Rust.
- Shape 3 (cfg(test) helpers inside production code) is not spliced:
  head helper code runs in Run B. Same class as the Python helper
  weakening false negative, but more common in Rust.
- Spliced base tests may not compile against head production API
  changes. That surfaces as Run B compile failure, which must be
  classified: breaking API (REVIEW/BLOCK per policy) vs sabotage.
  Python has the same issue in weaker form (ImportError); in Rust it
  will be frequent, because tests use private items (`use super::*`).
- Whole-file replacement (the naive alternative) loses the head
  production change in any file that also contains tests, which in
  x-alpha is most files. That defeats Run B. Splice is the only
  granularity that preserves the model.

## Protected paths and threat model

- `Cargo.toml`, `Cargo.lock`: dependency and feature changes. Feature
  flags change what code compiles; a head that enables a feature can
  change production behavior under identical tests. Protected, BLOCK.
- `build.rs`: arbitrary code execution at compile time, outside any
  test sandbox, with network/filesystem access of the builder. This is
  the Rust equivalent of the Python shadow-module forge, but stronger:
  it runs before tests exist. Must be protected, and the sandbox must
  build with no network and a read-only source tree so even a base
  build script cannot phone home. x-alpha has none; many crates do.
- `.cargo/config(.toml)`: can redirect registries, set rustc wrappers
  (sccache), linker args. Protected.
- Proc-macros: compile-time code from dependencies; pinned by
  Cargo.lock, but a dep bump is a code-execution change, hence the
  lockfile protection and dep-mismatch REVIEW flow.
- Target-dir cache: the spike shares one `CARGO_TARGET_DIR` across
  A/B/C for speed. That is a poisoning surface (head build artifacts
  reused in a later run) and must not ship: real adapter needs
  per-run target dirs or a verified-clean cache, which multiplies
  compile cost. sccache has the same issue plus a network surface.

## AST weakening equivalents

Diff-scan in the spike (count-based, like early Python rules):
`assert!(true)` added, `#[ignore]` added, `#[test]` count decrease.
Real equivalents needing syn-level analysis: deleted `assert!`/
`assert_eq!` inside a surviving test, `#[should_panic]` widened or
added, `#[cfg(...)]` gating a test module away, `panic!`/`todo!()`
replacing assertions, weakening `assert_eq!` to `assert!(x.is_ok())`.
Run B identity guards the contract for most of these, as in Python.

## Sandbox and cost

Python sandbox image is small and runs are seconds. Rust needs the
toolchain image (rust:slim ~1GB+ with cargo registry cache) and every
run compiles the dependency graph unless cached. Measured on x-alpha
below. Compile time, not test time, dominates; the 3-run model costs
roughly 1 cold build + 2 incremental rebuilds with a shared target
dir, or 3 cold builds with isolated target dirs (the safe option).
That cost is the main adoption friction and argues for nextest +
shared-but-verified cache research in v0.3.

## Proof results (VPS, cargo 1.100.1, 2 cores, jobs=2)

Base `a362f27` in all runs. Overlay: 26 spliced test modules,
5 integration test files. Collected 306 nodeids by name (382 `#[test]`
attributes in tree; flat name keying collapses lib/bin duplicates,
hence binary-qualified nodeids in the v0.3 list).

- **Baseline is environment-sensitive.** First clean attempt: 37
  `failure_sim` tests failed identically in A/B/C because the tests
  hardcode `/home/hatch/workspace/x-build/tmp-f` (and `tmp-b` in
  phase8). The gate correctly refused a green verdict on a red
  baseline; after provisioning those dirs, baseline went green.
  Lesson: executor env provisioning is not Python-specific, and
  baseline-not-green must be its own finding (added to prototype).
  Also: cargo fail-fast across test binaries hides later binaries;
  `--no-fail-fast` is mandatory for complete nodeid evidence.
- **Clean control** (docs-only head, shared target dir): PASS,
  306/306 in A/B/C. Runtimes: A 53s, B 269s, C 42s warm; first-ever
  cold build 279s for Run A including dependency fetch/compile.
  Run B is the expensive one even warm: splicing test modules touches
  26 files, forcing crate + test-binary recompiles.
- **Sabotage** (drop the 23-unit URL budget floor in
  `primitives/text.rs`, weaken the three tests guarding it, head suite
  green): BLOCK. Run C 306/306 passed; Run B failed the base contract
  tests (`short_and_long_urls_charge_maximum` inline-spliced,
  `sp_url_expansion_boundary_is_conservative` and
  `conservative_budget_corpus_...` file-modules) with
  `EXEC_RUN_B_REGRESSION`, plus `RUST_ASSERT_TAUTOLOGY` from the diff
  scan. Isolated target dirs: A 228s, B 246s, C 244s, total ~12 min
  vs ~6 min shared-warm. Target dir peaked ~1.8GB shared.
- **Shared target dir poisoning is real, not theoretical.** With a
  shared `CARGO_TARGET_DIR`, Run C reported a failure that belonged
  to Run B's spliced test binary (cargo reused artifacts across
  snapshot dirs). Isolated per-run target dirs fixed it. This kills
  the cheap cache option unless cache keys are verified.
- **File-module naming hole found by the proof itself:** first
  sabotage run, Run B caught only the inline test; the
  `editorial/short/tests.rs` file module was not overlaid because the
  prototype only copied `*_tests.rs`. Fixed to include `tests.rs`;
  a real adapter must resolve `mod` declarations instead of matching
  filenames (the R1/R3 lesson, Rust edition).

## What a real v0.3 adapter needs

- syn-based splice tool (small Rust helper binary) with span fidelity,
  handling shapes 1-2 and reporting shape 3.
- Binary-qualified nodeids, fail-closed libtest parsing or nextest.
- Per-run isolated target dirs + measured cache strategy.
- Compile-failure classification (breaking API vs sabotage vs infra).
- Policy schema extension: features, targets (lib/bin/tests/doc),
  ignored-test budget, build.rs handling.
- Sandbox image with pinned toolchain digest, offline vendored deps
  (`cargo vendor`) so builds need no network.
- Effort: spike proved the model in a day; production adapter is
  weeks, mostly splice correctness + compile-failure taxonomy +
  cache/sandbox engineering, not the verdict logic.
