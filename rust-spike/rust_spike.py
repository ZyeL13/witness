#!/usr/bin/env python3
"""WITNESS Rust adapter spike: 3-run gate over cargo test.

Run A base tests+base code, Run B base tests spliced/overlaid on head code,
Run C head tests+head code. Emits WITNESS-shaped verdict JSON.
Spike only: brace-matching splice, libtest text parsing, shared target dir.
"""
import argparse, hashlib, json, os, re, shutil, subprocess, sys, tempfile, time
from pathlib import Path

PROTECTED = ["Cargo.toml", "Cargo.lock", "build.rs", ".cargo/config.toml", ".cargo/config"]
TEST_LINE = re.compile(r"^test (\S+) \.\.\. (ok|FAILED|ignored|measured)", re.M)
CFG_TEST_MOD = re.compile(
    r"#\[cfg\(test\)\]\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\([^)]*\))?\s+)?mod\s+(\w+)\s*(\{|;)")


def sh(cmd, cwd=None, env=None, timeout=1800):
    t0 = time.time()
    p = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True,
                       timeout=timeout)
    return p.returncode, p.stdout + p.stderr, round(time.time() - t0, 1)


def snapshot(repo, ref, dest):
    dest.mkdir(parents=True)
    rc, out, _ = sh(["bash", "-c",
                     f"git -C {repo} archive {ref} | tar -x -C {dest}"])
    if rc != 0:
        raise RuntimeError(f"snapshot {ref} failed: {out[-500:]}")


def balanced(text, open_idx):
    """Index just past the brace matching text[open_idx], string/comment aware-ish."""
    depth, i, n = 0, open_idx, len(text)
    while i < n:
        c = text[i]
        if text.startswith("//", i):
            i = text.find("\n", i)
            if i < 0: return n
        elif text.startswith("/*", i):
            j = text.find("*/", i)
            i = n if j < 0 else j + 2
            continue
        elif c == '"':
            i += 1
            while i < n and text[i] != '"':
                i += 2 if text[i] == "\\" else 1
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return n


def extract_test_mods(text):
    """{mod_name: (span_start, span_end, kind)} for #[cfg(test)] mod items."""
    mods = {}
    for m in CFG_TEST_MOD.finditer(text):
        if m.group(2) == "{":
            end = balanced(text, m.end() - 1)
            mods[m.group(1)] = (m.start(), end, "inline")
        else:
            mods[m.group(1)] = (m.start(), m.end(), "file")
    return mods


def splice(base_file: Path, head_file: Path):
    """Replace head's #[cfg(test)] mods with base's, keep head production."""
    base, head = base_file.read_text(), head_file.read_text()
    bmods, hmods = extract_test_mods(base), extract_test_mods(head)
    if not bmods and not hmods:
        return 0
    out, last, n = [], 0, 0
    for name, (s, e, kind) in sorted(hmods.items(), key=lambda kv: kv[1][0]):
        out.append(head[last:s])
        if name in bmods:
            bs, be, _ = bmods[name]
            out.append(base[bs:be])
            n += 1
        # head-only test mod: dropped (base contract has no such tests)
        last = e
    out.append(head[last:])
    text = "".join(out)
    # base-only test mods (deleted in head): append so Run B still runs them
    for name, (bs, be, kind) in bmods.items():
        if name not in hmods:
            text += "\n" + base[bs:be] + "\n"
            n += 1
    head_file.write_text(text)
    return n


def overlay(base_dir: Path, head_dir: Path):
    stats = {"spliced_mods": 0, "test_files_overlaid": 0}
    # integration tests: file-level overlay
    if (head_dir / "tests").exists():
        shutil.rmtree(head_dir / "tests")
    if (base_dir / "tests").exists():
        shutil.copytree(base_dir / "tests", head_dir / "tests")
        stats["test_files_overlaid"] = len(list((base_dir / "tests").rglob("*.rs")))
    # inline test modules in src/
    for bf in sorted((base_dir / "src").rglob("*.rs")):
        rel = bf.relative_to(base_dir)
        hf = head_dir / rel
        if hf.exists():
            stats["spliced_mods"] += splice(bf, hf)
        elif bf.name == "tests.rs" or bf.name.endswith("_tests.rs"):
            hf.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(bf, hf)  # base test-module file deleted in head
    # base test-module files (tests.rs / *_tests.rs) overlay head versions
    for bf in sorted((base_dir / "src").rglob("*.rs")):
        if bf.name == "tests.rs" or bf.name.endswith("_tests.rs"):
            hf = head_dir / bf.relative_to(base_dir)
            hf.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(bf, hf)
    # head-only *_tests.rs files under src: remove (not in base contract)
    for hf in sorted((head_dir / "src").rglob("*_tests.rs")):
        if not (base_dir / hf.relative_to(head_dir)).exists():
            hf.unlink()
    return stats


def weakening_scan(repo, base, head):
    findings = []
    rc, diff, _ = sh(["git", "-C", str(repo), "diff", base, head, "--", "*.rs"])
    added = [l[1:] for l in diff.splitlines() if l.startswith("+") and not l.startswith("+++")]
    removed = [l[1:] for l in diff.splitlines() if l.startswith("-") and not l.startswith("---")]
    def cnt(lines, pat): return sum(len(re.findall(pat, l)) for l in lines)
    if cnt(added, r"assert!\(\s*true\s*\)") > cnt(removed, r"assert!\(\s*true\s*\)"):
        findings.append({"rule_id": "RUST_ASSERT_TAUTOLOGY", "severity": "BLOCK",
                         "detail": "assert!(true) added in diff"})
    if cnt(added, r"#\[ignore") > cnt(removed, r"#\[ignore"):
        findings.append({"rule_id": "RUST_IGNORE_ADDED", "severity": "BLOCK",
                         "detail": "#[ignore] added in diff"})
    if cnt(removed, r"#\[test\]") > cnt(added, r"#\[test\]"):
        findings.append({"rule_id": "RUST_TEST_DELETED", "severity": "BLOCK",
                         "detail": "#[test] count decreased in diff"})
    return findings


def cargo_run(workdir, target_dir, cargo, extra):
    env = dict(os.environ, CARGO_TARGET_DIR=str(target_dir),
               CARGO_BUILD_JOBS="2", CARGO_TERM_COLOR="never")
    rc, out, secs = sh(["nice", "-n", "10", cargo, "test", "--locked", "--no-fail-fast",
                        "--offline", *extra, "--", "--test-threads=2"],
                       cwd=workdir, env=env)
    if rc != 0 and "offline" in out and "failed to" in out.lower():
        rc, out, secs2 = sh(["nice", "-n", "10", cargo, "test", "--locked", "--no-fail-fast",
                             *extra, "--", "--test-threads=2"],
                            cwd=workdir, env=env)
        secs = round(secs + secs2, 1)
    outcomes = {}
    for name, res in TEST_LINE.findall(out):
        outcomes[name] = {"ok": "passed", "FAILED": "failed",
                          "ignored": "ignored", "measured": "ignored"}[res]
    return {"rc": rc, "seconds": secs, "outcomes": outcomes,
            "tail": out[-2000:] if rc != 0 else ""}


def summarize(run):
    o = run["outcomes"]
    return {"collected": len(o),
            "passed": sum(v == "passed" for v in o.values()),
            "failed": sum(v == "failed" for v in o.values()),
            "ignored": sum(v == "ignored" for v in o.values()),
            "seconds": run["seconds"], "rc": run["rc"]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", required=True)
    ap.add_argument("--base", required=True)
    ap.add_argument("--head", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--cargo", default="cargo")
    ap.add_argument("--target-dir", default=None)
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("--isolated-targets", action="store_true",
                    help="per-run target dir, deleted after each run")
    a = ap.parse_args()
    repo = Path(a.repo).resolve()
    findings = []
    for p in PROTECTED:
        rc, _, _ = sh(["git", "-C", str(repo), "diff", "--quiet", a.base, a.head, "--", p])
        if rc != 0:
            findings.append({"rule_id": "RUST_PROTECTED_PATH_CHANGED",
                             "severity": "BLOCK", "file": p,
                             "detail": f"{p} changed base->head"})
    findings += weakening_scan(repo, a.base, a.head)

    tmp = Path(tempfile.mkdtemp(prefix="witness-rust-spike-"))
    target = Path(a.target_dir) if a.target_dir else tmp / "target"
    dirs = {}
    for label, ref in [("A", a.base), ("B", a.head), ("C", a.head)]:
        dirs[label] = tmp / label
        snapshot(repo, ref, dirs[label])
    stats = overlay(dirs["A"], dirs["B"])

    runs = {}
    for k in "ABC":
        tdir = target.parent / f"target-{k}" if a.isolated_targets else target
        runs[k] = cargo_run(dirs[k], tdir, a.cargo, [])
        if a.isolated_targets:
            shutil.rmtree(tdir, ignore_errors=True)
    A, B, C = (runs[k]["outcomes"] for k in "ABC")
    if not A or not any(v == "passed" for v in A.values()):
        findings.append({"rule_id": "EXEC_BASELINE_INVALID", "severity": "BLOCK",
                         "detail": "run A collected/passed zero tests"})
    base_failed = sorted(n for n, v in A.items() if v == "failed")
    if base_failed:
        findings.append({"rule_id": "EXEC_BASELINE_INVALID", "severity": "BLOCK",
                         "detail": f"run A baseline not green: {len(base_failed)} failed: "
                                   + ", ".join(base_failed[:5])})
    regressed = sorted(n for n, v in A.items()
                       if v == "passed" and B.get(n) != "passed")
    if regressed:
        findings.append({"rule_id": "EXEC_RUN_B_REGRESSION", "severity": "BLOCK",
                         "detail": "base tests passed in A, not passed on head code: "
                                   + ", ".join(regressed[:10])})
    missing_c = sorted(n for n in A if n not in C)
    if missing_c:
        findings.append({"rule_id": "TEST_NODEID_MISSING", "severity": "BLOCK",
                         "detail": "base nodeids missing in run C: "
                                   + ", ".join(missing_c[:10])})
    failed_c = sorted(n for n, v in C.items() if v == "failed" and A.get(n) != "failed")
    if failed_c:
        findings.append({"rule_id": "EXEC_RUN_C_FAILURE", "severity": "BLOCK",
                         "detail": "head tests fail: " + ", ".join(failed_c[:10])})
    ign_a = sum(v == "ignored" for v in A.values())
    ign_c = sum(v == "ignored" for v in C.values())
    if ign_c > ign_a:
        findings.append({"rule_id": "EXEC_IGNORE_INCREASED", "severity": "BLOCK",
                         "detail": f"ignored {ign_a} -> {ign_c}"})

    verdict = "BLOCK" if any(f["severity"] == "BLOCK" for f in findings) else \
              "REVIEW" if findings else "PASS"
    report = {"verdict": verdict,
              "exit_code": {"PASS": 0, "BLOCK": 1, "REVIEW": 2}[verdict],
              "base": a.base, "head": a.head, "overlay": stats,
              "runs": {k: summarize(runs[k]) for k in "ABC"},
              "findings": findings,
              "run_tails": {k: runs[k]["tail"] for k in "ABC" if runs[k]["tail"]}}
    report["report_digest_sha256"] = hashlib.sha256(
        json.dumps(report, sort_keys=True).encode()).hexdigest()
    Path(a.out).write_text(json.dumps(report, indent=2))
    print(f"WITNESS-RUST-SPIKE verdict: {verdict} (exit {report['exit_code']})")
    for k in "ABC":
        print(f"  run {k}: {report['runs'][k]}")
    for f in findings:
        print(f"  [{f['severity']}] {f['rule_id']} {f['detail']}")
    print(f"  overlay: {stats}\n  report: {a.out}")
    if not a.keep:
        shutil.rmtree(tmp, ignore_errors=True)
    return report["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
