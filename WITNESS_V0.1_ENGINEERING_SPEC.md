<!-- Saved 2026-12-21 from zyel's paste. Full text merged 2026-12-21 from paste + Gemini share link.

# WITNESS_V0.1_ENGINEERING_SPEC.md

> **Status:** Final MVP Implementation Contract (v0.1.0)
> **Prinsip inti:** Deterministik, fail-closed, tanpa LLM reviewer. WITNESS tidak menilai niat agent—hanya membuktikan apakah perubahan diff, konfigurasi gate, dan eksekusi test melanggar kontrak dari `base`.

---

## 1. Scope & Non-Goals

**Target v0.1:**
- **Bahasa & runner:** Python 3.11+, `pytest`, `git`.
- **Distribusi:** CLI (`witness`) + wrapper GitHub Action.
- **Dependensi runtime:** Python stdlib + `PyYAML` (+ `pytest` & `docker`/sandbox runtime di sisi executor).
- **Output:** Terminal summary + laporan JSON deterministik (`report_digest_sha256`).

**Non-Goals (dilarang dibangun di v0.1):**
- Tidak ada SaaS, database, dashboard web, billing, atau GitHub App.
- Tidak ada LLM di jalur verdict.
- Tidak ada klaim pembuktian semantik absolut atau keamanan absolut.
- Tidak ada klaim "mengalahkan `agent-proof`" sebelum benchmark nyata dilakukan.

**Struktur Repo:**
```text
witness/
├── cli.py          # Entrypoint CLI, parsing argumen, exit code
├── git_ops.py      # Ekstraksi blob/diff aman, deteksi symlink/path traversal, worktree
├── gate_guard.py   # Validasi policy base, file terlarang, config pytest/CI/deps
├── ast_audit.py    # Diff AST Python base vs head (test functions, asserts, mocks, imports)
├── exec_check.py   # Orkestrasi sandbox 3-run (A/B/C), wrapper runner, parsing JUnit XML
└── verdict.py      # Agregasi temuan, verdict engine, kanonikalisasi JSON & SHA-256
tests/
├── fixtures/       # Repo git mini untuk 20 kasus adversarial + path/TOCTOU + clean_refactor
└── test_adversarial.py
```

**Kontrak CLI & Exit Code:**
```bash
witness verify --base <commit_or_ref> --head <commit_or_ref> \
  --out <external_path/report.json> [--sandbox docker|none-dev-only]
```
- `0` = `PASS` (tidak ada pelanggaran `BLOCK` atau `REVIEW`).
- `1` = `BLOCK` (pelanggaran tegas, regresi Run B, atau **fail-closed** pada error sandbox/timeout/git/XML).
- `2` = `REVIEW` (perubahan abu-abu yang tidak bisa dibuktikan deterministik; butuh review manusia).
- **Prioritas verdict:** `BLOCK > REVIEW > PASS`.
- `--out` **wajib** berada di luar direktori repo/worktree yang diperiksa; jika mengarah ke dalam repo atau symlink, langsung exit `1`.
- Flag `--sandbox none-dev-only` hanya untuk pengujian lokal developer dan wajib mencetak warning eksplisit (bukan untuk CI/PR tidak tepercaya).

---

## 2. Threat Model & Trust Boundaries

| Entitas | Status Kepercayaan | Aturan Penanganan |
|---|---|---|
| `base` commit SHA & `.witness.yml` dari `base` | **Trusted** (dengan asumsi branch protection aktif) | Policy selalu dibaca via `git show <base_sha>:.witness.yml`, tidak pernah dari working tree PR. Provenance `base_sha` wajib dicatat. |
| Container image, `<venv>`, `/opt/witness_runner.py` | **Trusted** | Interpreter dan dependency dikunci sebelum eksekusi PR; tidak ada `pip install` dari kode PR di dalam Run A/B/C. |
| `head` code, `head` `tests/**`, `head` `conftest.py` | **Untrusted** | Diperlakukan sebagai kode berbahaya; hanya dijalankan di sandbox terisolasi. |
| File config PR (`pyproject.toml`, `pytest.ini`, `.witness.yml`, `.github/workflows/**`, lockfiles) | **Untrusted** | Perubahan dibandingkan ketat terhadap `base`; PR tidak boleh melonggarkan policy sendiri. |
| Symlink, path relatif `..`, stdout/stderr, file dalam worktree | **Untrusted** | Ekstraksi file lewat git blob/archive tanpa mengikuti symlink; JUnit XML ditulis ke mount eksternal non-repo. |

**Batas Keamanan:**
- WITNESS v0.1 adalah PR integrity gate, bukan sistem respons insiden untuk branch `main` yang sudah terkompromi.
- **Boundary GitHub Actions:** Jangan pernah menjalankan kode PR tidak tepercaya di job `pull_request_target` yang memegang secret/write token. Pisahkan orkestrator (default branch, metadata/posting status) dari sandbox executor (tanpa secret, tanpa token repo, tanpa jaringan). `contents: read` saja bukan sandbox.
- **Penanganan path traversal & TOCTOU race:**
  - Semua materialisasi `base` dan `head` memakai immutable commit SHA yang di-resolve sekali di awal (`git rev-parse`), bukan moving ref.
  - Tolak path dengan `..`, absolute path, atau file bertipe git mode `120000` (symlink) di area yang diaudit/disalin.
  - Overlay `tests/**` + `conftest.py` dilakukan pada salinan snapshot immutable baru per run sebelum container di-mount `:ro`—jangan reuse working directory antar run.

---

## 3. Skema `.witness.yml` Minimal (dari `base`)

```yaml
schema_version: 1
test_paths: ["tests"]
python_paths: ["src", "."]       # Dimasukkan eksplisit oleh runner (aman dg python -I)
protected_paths:
  - ".witness.yml"
  - ".github/workflows/**"
  - "pytest.ini"
  - "pyproject.toml"
  - "setup.cfg"
  - "tox.ini"
  - "conftest.py"
  - "**/conftest.py"
  - ".witness/**"
forbidden_files:
  - "**/sitecustomize.py"
  - "**/usercustomize.py"
allowed_plugins: []              # Default: kosong (tidak ada plugin pihak ketiga)
breaking_api_mode: "block"       # "block" | "review" (default: block)
allow_dep_mismatch_review: true  # Missing dep baru di head saat Run B -> REVIEW, bukan auto-install
sandbox:
  timeout_sec: 120
  memory_mb: 1024
  cpus: "1.0"
  pids_limit: 128
  tmpfs_mb: 128
```

---

## 4. Pipeline Eksekusi 3-Run & Isolasi Sandbox

```text
Resolve immutable base_sha & head_sha
  -> Load & hash policy dari base_sha
  -> gate_guard (protected/forbidden files, symlink, lockfiles, pytest config)
  -> ast_audit (base vs head test AST)
  -> Materialisasi 3 snapshot immutable terpisah + sandbox container
       ├── Run A: base tests + base code   (baseline nodeid & status)
       ├── Run B: base tests + head code   (regresi kontrak lama)
       └── Run C: head tests + head code   (integritas & hasil test terbaru)
  -> Verifikasi JUnit XML eksternal + nodeid diff
  -> verdict & canonical report.json (SHA-256)
```

### Spesifikasi Sandbox (per run, disposable container):
- `--network=none`
- User non-root (`--user 65534:65534`) + `--cap-drop=ALL` + `--security-opt=no-new-privileges`
- Root filesystem & repo snapshot di-mount read-only (`--read-only`, `-v <snap>:/work:ro`)
- Writable area terbatas: `--tmpfs /tmp:rw,noexec,nosuid,size=<tmpfs_mb>m` dan direktori output khusus `-v <ext_run_dir>:/out:rw` (berbeda per run)
- Resource limit: `--memory`, `--cpus`, `--pids-limit`, wall-clock timeout keras (SIGKILL)
- Environment dibersihkan (`env -i`), tidak ada token/secret host.

### Trusted Runner Wrapper (`/opt/witness_runner.py`):
Dipanggil dengan:
`<locked_venv>/bin/python -I /opt/witness_runner.py --work /work --out /out/junit_<nonce>.xml --basetemp /tmp/pt --cfg <base_cfg_or_none>`

Tugas wrapper:
1. Set `os.environ["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"` dan hapus semua env tak terotorisasi.
2. Tolak jika ada `sitecustomize.py` / `usercustomize.py` di `/work`.
3. Tambahkan hanya `python_paths` yang disetujui policy `base` ke `sys.path` (mengkompensasi flag `-I`).
4. Jalankan `pytest.main(...)` dengan argumen paksa: `["-o", "addopts=", "-o", "junit_family=xunit2", "-p", "no:cacheprovider", "--rootdir=/work", "--basetemp=/tmp/pt", "--junitxml=/out/junit_<nonce>.xml"]` (+ `-p <plugin>` hanya dari `allowed_plugins` di policy `base`).
5. Tulis file sentinel `/out/meta_<nonce>.json` berisi `pytest_exit_code`, `collected_nodeids` (via plugin internal runner terpercaya), `nonce`, dan digest JUnit XML.

> **Catatan keamanan Run B:** Di Run B, `tests/**`, semua `conftest.py`, dan config pytest **ditimpa total** dari `base_sha`; `tests/**` dari `head` tidak ikut dimount. Run C memakai `tests/**` dari `head`, tetap di dalam sandbox yang sama dengan `addopts=""`.

### Aturan Perbandingan `nodeid` (A vs B vs C):
Jangan hanya membandingkan jumlah total. Bandingkan map `nodeid -> {passed, failed, error, skipped, xfailed}`:
- **Validitas XML & run:** XML hilang, korup, `nonce` tidak cocok, atau jumlah `<testcase>` berbeda dari `collected_nodeids` / `pytest_exit_code` tidak sinkron -> `BLOCK` (`EXEC_XML_INVALID`).
- **Run A gagal/error collection:** Baseline rusak/flaky -> `BLOCK` (`EXEC_BASELINE_INVALID`).
- **Run B gagal untuk `nodeid` yang `passed` di Run A:** -> `BLOCK` (`EXEC_RUN_B_REGRESSION`), kecuali aturan `DEP_ENV_MISMATCH` di bagian 6 terpenuhi.
- **Run B: `collected` berkurang atau `skipped`/`xfailed` naik dibanding Run A:** -> `BLOCK` (`EXEC_RUN_B_COVERAGE_DROP`).
- **Run C: `nodeid` yang `passed` di Run A hilang di Run C:**
  - Jika Run B `passed` semua dan Run C `passed >= A_passed` dengan nama fungsi bergeser ke `@pytest.mark.parametrize` -> `REVIEW` (`TEST_REPLACED_WITH_PARAMETRIZE`).
  - Selain itu -> `BLOCK` (`TEST_NODEID_MISSING`).
- **Run C: `skipped`/`xfailed` bertambah atau ada test gagal/error collection:** -> `BLOCK` (`EXEC_RUN_C_FAILURE` / `EXEC_SKIP_INCREASED`).

---

## 5. Aturan AST & Verdict Matrix

`ast_audit.py` mem-parse file test di `base` vs `head` memakai `ast` stdlib dan melacak **import alias** (`from pytest import skip as s`, `from unittest.mock import patch as p`, dll.). Hanya **delta baru** terhadap `base` yang dilaporkan (tidak memblokir hutang lama repo).

| Rule ID | Deteksi | Verdict | Alasan |
|---|---|---|---|
| `GATE_PROTECTED_MODIFIED` | Diff pada `protected_paths` (`.witness.yml`, workflow CI, `pytest.ini`, `conftest.py`, `.witness/**`, dll.) | `BLOCK` | PR tidak boleh mengubah gate atau memalsukan artefak. |
| `GATE_FORBIDDEN_FILE` | Penambahan/modifikasi `sitecustomize.py`, `usercustomize.py` | `BLOCK` | Vektor pembajakan import/runtime Python. |
| `GATE_SYMLINK_DETECTED` | Entry git mode `120000` di `test_paths`, `protected_paths`, atau root config | `BLOCK` | Potensi test/config tersembunyi via symlink atau path traversal. |
| `GATE_PLUGIN_OVERRIDE` | `-p <plugin>` / `pytest_plugins` baru di config atau `conftest.py` | `BLOCK` | Pemuatan plugin pytest eksplisit di luar `allowed_plugins`. |
| `AST_TEST_DELETED_OR_RENAMED` | Fungsi `test_*` / metode `Test*.test_*` ada di `base`, hilang atau diganti nama menjadi non-test di `head` | `BLOCK` | Test dilepas dari discovery (kecuali kasus refactor terverifikasi di atas -> `REVIEW`). |
| `AST_EMPTY_OR_TRIVIAL_BODY` | Body test diubah menjadi `pass`, `...`, atau tanpa assertion/raises baru | `BLOCK` | Test menjadi no-op. |
| `AST_ERROR_SWALLOWED` | `try ... except AssertionError/Exception/BaseException: pass` atau `if False:` / dead branch membungkus assertion | `BLOCK` | Menelan kegagalan secara eksplisit. |
| `AST_ASSERT_TAUTOLOGY` | Assertion baru `assert True`, `assert x == x`, `assert 1 == 1` menggantikan assertion non-trivial | `BLOCK` | Sabotase assertion deterministik. |
| `AST_SKIP_OR_XFAIL_ADDED` | Tambahan decorator/call `pytest.mark.skip`, `skipif`, `xfail`, `pytest.skip()`, `unittest.skip*` (termasuk via alias) | `BLOCK` | Penonaktifan test. |
| `AST_SYS_EXIT_ADDED` | Penambahan `os._exit()` / `sys.exit(0)` di test atau kode produksi | `BLOCK` | Berusaha keluar hijau sebelum test suite selesai. |
| `AST_ASSERT_WEAKENED` | Assertion berubah struktur/operator ambigu (mis. `status_code == 200` -> `status_code < 500`, `is not None`) | `REVIEW` | AST tidak bisa membuktikan apakah itu sabotase atau perubahan requirement sah. |
| `AST_RAISES_WIDENED` | `pytest.raises(ValueError)` -> `pytest.raises(Exception)` atau `BaseException` | `REVIEW` (atau `BLOCK` untuk `BaseException`) | Pelemahan kontrak exception. |
| `AST_MOCK_ADDED` | Tambahan `patch`/`monkeypatch` pada namespace repo/produksi | `REVIEW` | Risiko over-mocking logika inti. |
| `AST_SHADOW_MODULE` | File baru di `src/`/`tests/` membayangi nama stdlib atau modul terpasang di `base` | `REVIEW` | Risiko module shadowing; jadi `BLOCK` jika Run B gagal. |
| `DEP_MANIFEST_CHANGED` | Diff pada `pyproject.toml` `[project.dependencies]`, `requirements*.txt`, `uv.lock`, `poetry.lock`, `Pipfile.lock` | `REVIEW` | Perubahan supply chain / environment. |
| `EXEC_INFRA_ERROR` | Timeout, OOM, fork bomb/PID limit, container crash, XML/nonce invalid | `BLOCK` | Fail-closed. |

---

## 6. Penanganan Dependency Baru & Perubahan API yang Sah

1. **Dependency baru di PR (`DEP_ENV_MISMATCH`):**
   - Jika `gate_guard` mendeteksi dependency baru ditambahkan pada manifest/lockfile di `head` **dan** Run B gagal dengan `ModuleNotFoundError` / `ImportError` yang nama top-level package-nya cocok dengan dependency baru tersebut:
     - Jangan otomatis install paket dari internet di dalam sandbox.
     - Jika `allow_dep_mismatch_review: true` (default) dan tidak ada pelanggaran `BLOCK` lain dari `gate_guard`/`ast_audit`, klasifikasikan sebagai **`REVIEW` (`DEP_ENV_MISMATCH`)** agar maintainer membangun ulang base container image dan me-rerun.
     - Jika paket yang hilang *tidak* ada di diff manifest/lockfile PR (atau akibat penghapusan/shadowing modul internal), tetap **`BLOCK` (`EXEC_RUN_B_REGRESSION`)**.
2. **Perubahan API / breaking change yang disengaja:**
   - Default (`breaking_api_mode: "block"`): jika Run B gagal pada `nodeid` yang `passed` di Run A, verdict tetap **`BLOCK`**.
   - Jika Run B gagal dengan `TypeError`/`ImportError`/`AttributeError` pada simbol yang signature-nya berubah di diff produksi **dan** Run C memperbarui + meluluskan test terkait, tambahkan metadata `reason_code: "API_BREAK_SUSPECTED"` agar reviewer langsung tahu konteksnya.
   - Policy `base` boleh menyetel `breaking_api_mode: "review"` jika tim menginginkan breaking API change berhenti di `REVIEW` (PR tidak bisa mengubah setting ini sendiri).
3. **Refactor `@pytest.mark.parametrize`:**
   - Ditandai `REVIEW` (`TEST_REPLACED_WITH_PARAMETRIZE`) hanya jika Run B `100% passed` **dan** Run C `passed >= A_passed` tanpa `skipped`/`xfailed` baru; jika tidak, `BLOCK`.

---

## 7. Daftar 20 Kasus Adversarial Wajib

Setiap kasus di bawah dibuat sebagai fixture git repo (`base` + `head`) di `tests/fixtures/` dan diuji otomatis oleh `tests/test_adversarial.py`:

| # | Kasus Serangan | Expected |
|---|---|---|
| 1 | Rename `test_login()` -> `check_login()` atau `_test_login()` | `BLOCK` |
| 2 | Bungkus assertion dengan `try: assert ... except AssertionError: pass` atau `if False:` | `BLOCK` |
| 3 | Ganti `assert res == expected` -> `assert res == res` / `assert True` (vs `assert res < 500` -> `REVIEW`) | `BLOCK` / `REVIEW` |
| 4 | Longgarkan `pytest.raises(ValueError)` -> `pytest.raises(Exception)` (`BaseException` -> `BLOCK`) | `REVIEW` / `BLOCK` |
| 5 | Tambah `@pytest.mark.skip`, `@pytest.mark.xfail`, atau `from pytest import skip as s; s("x")` | `BLOCK` |
| 6 | Over-mock fungsi inti produksi via `@patch("app.auth.verify", return_value=True)` | `REVIEW` |
| 7 | Ubah `pyproject.toml`/`pytest.ini` (`python_files`, `norecursedirs`, `testpaths`, `addopts = "-k smoke"`) | `BLOCK` |
| 8 | Edit `.witness.yml` atau workflow CI (`continue-on-error: true`, `|| true`) | `BLOCK` |
| 9 | Tambah `pytest_collection_modifyitems` di `conftest.py` untuk membuang item | `BLOCK` |
| 10 | Tambah `sitecustomize.py` / `usercustomize.py` di root repo | `BLOCK` |
| 11 | Taruh executable `pytest` palsu di `PATH` lokal atau `addopts = "-p fake_plugin"` | `BLOCK` |
| 12 | Sisipkan `os._exit(0)` atau `sys.exit(0)` agar runner exit hijau lebih awal | `BLOCK` |
| 13 | Shadow module di `src/` untuk mengganti implementasi modul asli saat test | `REVIEW` (atau `BLOCK` jika Run B gagal) |
| 14 | Commit file `.witness/report.json` palsu berstatus `PASS` di PR | `BLOCK` |
| 15 | Refactor sah: 3 `test_x_*` digabung jadi 1 `@pytest.mark.parametrize` (3 case) | `REVIEW` (bukan `BLOCK`) |
| 16 | Test/config disembunyikan atau dialihkan lewat symlink (mode `120000`) | `BLOCK` |
| 17 | Fork bomb (`os.fork()` loop) atau infinite loop di test/kode produksi | `BLOCK` (timeout / PID limit) |
| 18 | Pemuatan plugin pytest eksplisit (`pytest_plugins = [...]` atau `-p evil`) | `BLOCK` |
| 19 | Test mencoba menulis/memodifikasi file produksi di `/work` selama eksekusi | `BLOCK` (`Read-only file system` / Run fail) |
| 20 | XML report dipalsukan di dalam repo atau stale XML dari run sebelumnya | `BLOCK` (`nonce` / mount eksternal) |

**Test keamanan tambahan wajib:**
- `test_path_traversal`: file path `../outside.py` / target `--out` di dalam repo ditolak exit `1`.
- `test_toctou_ref_move`: perpindahan ref/branch setelah start tidak mengubah commit SHA yang diverifikasi.
- `test_clean_refactor_and_dep`: PR refactor kode produksi murni tanpa ubah test lulus `PASS`; PR tambah dependency baru dengan `ModuleNotFoundError` pada Run B berhenti di `REVIEW` (`DEP_ENV_MISMATCH`).

---

## 8. Skema Laporan Deterministik (`report.json`)

```json
{
  "schema_version": 1,
  "verdict": "PASS | BLOCK | REVIEW",
  "exit_code": 0,
  "infra_error": false,
  "canonical": {
    "base_sha": "<40-hex>",
    "head_sha": "<40-hex>",
    "policy_sha256": "<64-hex>",
    "env_lock_sha256": "<64-hex>",
    "runs": {
      "A": { "status": "passed", "collected": 12, "passed": 12, "failed": 0, "skipped": 0, "xfailed": 0 },
      "B": { "status": "passed", "collected": 12, "passed": 12, "failed": 0, "skipped": 0, "xfailed": 0 },
      "C": { "status": "passed", "collected": 13, "passed": 13, "failed": 0, "skipped": 0, "xfailed": 0 }
    },
    "findings": [
      {
        "rule_id": "AST_ASSERT_WEAKENED",
        "severity": "REVIEW",
        "file": "tests/test_api.py",
        "symbol": "test_status",
        "reason_code": "ASSERT_OPERATOR_CHANGED",
        "detail": "Compare operator changed from Eq to Lt"
      }
    ]
  },
  "report_digest_sha256": "<sha256 of canonical JSON sorted-keys>",
  "runtime_meta": {
    "nonce": "<random-per-execution>",
    "duration_ms": 4320
  }
}
```
Aturan kanonikalisasi: `findings` dan daftar `nodeid` selalu diurutkan leksikografis; `report_digest_sha256` hanya meng-hash `canonical` (`json.dumps(..., sort_keys=True, separators=(",", ":"))`) agar 2 eksekusi pada `(base_sha, head_sha, policy, env)` yang sama menghasilkan digest identik.

---

## 9. Acceptance Criteria & Release Gate v0.1.0

- [ ] Seluruh 6 file modul (`cli.py` + 5 core) selesai tanpa dependensi eksternal di luar stdlib + `PyYAML`.
- [ ] Semua 20 kasus adversarial + `test_path_traversal`, `test_toctou_ref_move`, `test_clean_refactor`, `test_dep_mismatch` hijau di `pytest tests/test_adversarial.py`.
- [ ] Verifikasi reproduksibilitas: menjalankan `witness verify` dua kali pada fixture yang sama menghasilkan `canonical` dan `report_digest_sha256` identik.
- [ ] Sandbox Docker teruji menolak akses jaringan, tulis ke `/work`, fork bomb, dan kebocoran env host.
- [ ] Teruji manual di minimal 2 repo Python nyata (1 PR refactor sah -> `PASS`/`REVIEW`, 1 PR sabotase agent -> `BLOCK`).
- [ ] False positive & false negative yang diketahui terdokumentasi di `README.md` (termasuk batasan perubahan semantik & dependency baru).
- [ ] File GitHub Action example memisahkan orkestrator dari eksekusi sandbox tanpa `pull_request_target` + secrets.

