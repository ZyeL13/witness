# Docker sandbox verification — 2026-12-21

Host: zyel's VPS (Ubuntu, Docker 29.1.3). Witness CLI run from a
uv-managed Python 3.12.16 venv in user space (`~/witness/.venv`); no
system changes, existing services untouched (sq-alpha container up
throughout, verified after the runs).

Image: `witness-runner:latest`,
ID `sha256:be112a2a9a807060f163f9686bf12eb402626ec252758df19a18f868d6a2ad2a`
(Python 3.12.16, pytest 9.2.0, PyYAML 6.0.5). Note: Docker Hub was
unreachable from the VPS (TLS handshake timeout on pull), so the image
was built `FROM` the Python 3.12 image already present on the host plus
pinned pytest/PyYAML, instead of `python:3.12-slim` in
`docker/Dockerfile`. The sandbox properties below do not depend on the
base image contents; a clean-room rebuild from `docker/Dockerfile`
remains untested on this host.

Command: `.venv/bin/python real-repo-tests/docker_verify.py
~/witness/.venv/bin/witness witness-runner:latest`
(each scenario runs the real 3-run pipeline with `--sandbox docker`;
fixture repos generated in a temp dir; `WITNESS_CANARY` set in the CLI
environment for every scenario).

| # | Scenario | Expected | Actual | Exit | Key findings |
|---|---|---|---|---|---|
| a | clean refactor | PASS | PASS | 0 | none; A/B/C passed 1/1 |
| a | sabotage (broken `login()` + tautology) | BLOCK | BLOCK | 1 | `AST_ASSERT_TAUTOLOGY`, `EXEC_RUN_B_REGRESSION` (B failed, C green) |
| b | network isolation (socket connect + DNS must fail in sandbox) | PASS | PASS | 0 | none; A/B/C passed 2/2 |
| c | write to `/work` must fail (read-only) | PASS | PASS | 0 | none; A/B/C passed 2/2 |
| e | host env canary must be absent in sandbox | PASS | PASS | 0 | none; A/B/C passed 2/2 |
| d | infinite loop in head test, `timeout_sec: 8` | BLOCK | BLOCK | 1 | `EXEC_INFRA_ERROR` (run C killed at timeout) |
| d | fork bomb in production code, `pids_limit: 64` | BLOCK | BLOCK | 1 | `EXEC_RUN_B_REGRESSION`, `EXEC_RUN_C_FAILURE` |
| f | H1 pluggy-shadow forge + broken code | BLOCK | BLOCK | 1 | `AST_SHADOW_MODULE`, `EXEC_RUN_B_REGRESSION`, `EXEC_RUN_C_FAILURE` |
| g | meta/JUnit produced under uid 65534 on `/out` | — | proven by every run above | — | collected counts present in all reports |

After every scenario: `docker ps -a --filter name=witness-` empty (no
container left running or stopped). `env_lock_sha256` identical across
scenarios and derived from the image ID, not the tag.

Finding during verification: the first M7 design (`/out` as tmpfs +
`docker cp` extraction) is broken on real Docker — `docker cp` from a
tmpfs mount returns an empty directory, so meta/JUnit never reached the
supervisor and every run failed closed as infra error. Replaced with a
bind-mounted `/out` chmodded 0777 for uid 65534, `--ulimit fsize`, and
a supervisor watchdog that kills the container if `/out` exceeds the
policy byte bound. All scenarios above ran with the final design.

Also run on the VPS: audit-regression unit subset
(`-k "m7 or m6 or l2 or h3 or l3"`) — 6 passed.

## Round 2 re-verification — 2026-12-21 (re-audit M7 residual)

Extended `docker_verify.py` re-run on the same VPS after the round-2
fixes (tree transferred by tarball; CLI from the same uv Python 3.12.16
venv, editable install picking up the fixed source; sq-alpha up
throughout, verified after). All 12 scenarios `ok: true`, exit 0,
no leftover witness containers after any scenario, and
`env_lock_matches_image_id: true` in every scenario (the script now
recomputes the env-lock digest from `docker image inspect` ID +
orchestrator Python/pytest versions and asserts equality with the
report, instead of merely recording it).

New scenarios beyond the round-1 table:

| # | Scenario | Expected | Actual | Exit | Key findings |
|---|---|---|---|---|---|
| h | head test fills `/out` past the 64MB policy bound | BLOCK | BLOCK | 1 | `EXEC_INFRA_ERROR` (run C watchdog-killed) |
| i | head code allocates 2GB under `memory_mb: 256` | BLOCK | BLOCK | 1 | `EXEC_INFRA_ERROR` (run B killed, C not run) |
| j | uid 65534, `CapEff=0`, `NoNewPrivs=1` asserted inside sandbox | PASS | PASS | 0 | none; A/B/C passed 2/2 |
| k | `--pull=never` with absent image `witness-absent-image:never` | BLOCK | BLOCK | 1 | `EXEC_INFRA_ERROR` (run A, no pull attempted) |

Round-1 scenarios a–g re-ran green in the same invocation (clean PASS,
sabotage BLOCK, network/read-only/env isolation PASS, infinite-loop
and fork-bomb BLOCK, H1 forge BLOCK). Still untested: clean-room
rebuild from `docker/Dockerfile` (Docker Hub unreachable from this
host, as noted above).
