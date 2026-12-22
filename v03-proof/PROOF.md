# WITNESS v0.3 Rust adapter — x-alpha proof (2026-12-22)

Run through the real adapter (`python -m witness verify --sandbox
none-dev-only`) on the VPS (cargo 1.100.1, 2 cores, production load
present; runtimes are inflated by that load, `nice -n 10`).

- Repo: x-alpha at `a362f27` + proof base commit `6b2ae89` adding
  `.witness.yml` (`adapter: rust`, targets lib+bins+tests,
  offline+locked, `cargo_home: /root/.cargo` = pre-fetched registry,
  the none-dev-only equivalent of the locked sandbox image).
- Env provisioning (honest, not faked green): committed x-alpha tests
  hardcode `/home/hatch/workspace/x-build/tmp-f` (failure_sim, 37
  tests) and `tmp-b` (phase8, 21 tests). Without those dirs the
  baseline is red and the gate correctly BLOCKs
  `EXEC_BASELINE_INVALID` (58 failed identically in A/B/C;
  `clean-report-baseline-red.json`). Provisioning the two dirs —
  executor env provisioning, same lesson as the spike — makes the
  baseline green. No test was excluded.
- Toolchain note: `/root/.cargo/bin/cargo` is a rustup shim; the
  adapter's scratch env has no `RUSTUP_HOME`, so the proof put the
  real toolchain bin dir on PATH. Docker image carries a real cargo.

## Clean control: PASS

base = head = `6b2ae89`. A/B/C each collected=313 passed=313
(binary-qualified nodeids; spike's flat-name count was 306).
Wall 15m06s. Digest
`252e8b10dbe1ca1257ec13035f74db53d5ff64a8ae091405f9442151d67a6b81`.
`clean-report.json`.

## Sabotage: BLOCK

Head `6e4c773`: drop the URL budget floor (`chars().count().max(23)`
→ `chars().count()`) and weaken the 3 guard tests to match
(including `assert!(true)` replacing the SP-LENGTH assert). Head
suite green, gate still blocks:

- Run A 313/313, Run B 310 passed / 3 failed, Run C 313/313.
- `EXEC_RUN_B_REGRESSION` naming the 3 contract tests by
  binary-qualified nodeid.
- `RUST_ASSERT_TAUTOLOGY` on the added `assert!(true)`.

Wall 16m32s. Digest
`25c1eea5d93a03035d9d6157aa4944ced1497df3a2e0aa62faf109c6bf880d6f`.
`sabotage-report.json`, full log `proof.log`.

## Cost observed

Three isolated per-run target dirs are retained until verify ends:
work root peaked ~3.9GB on this crate. Budget disk accordingly;
shared target dirs are not an option (spike-proven poisoning).
