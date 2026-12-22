"""Policy loading/validation and gate checks (protected/forbidden files,
symlinks, plugin overrides, fake runners/artifacts, dependency manifests).

Policy always comes from the base commit. A PR cannot loosen its own gate.
"""
from __future__ import annotations

import ast
import configparser
import fnmatch
import importlib.metadata
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from . import git_ops
from .verdict import Finding

DEFAULT_PROTECTED = [
    ".witness.yml",
    ".github/workflows/**",
    "pytest.ini",
    "pyproject.toml",
    "setup.cfg",
    "tox.ini",
    "conftest.py",
    "**/conftest.py",
    ".witness/**",
]
DEFAULT_FORBIDDEN = ["**/sitecustomize.py", "**/usercustomize.py"]
DEP_MANIFEST_BASENAMES = ("uv.lock", "poetry.lock", "Pipfile.lock")
CONFIG_BASENAMES = ("pytest.ini", "pyproject.toml", "setup.cfg", "tox.ini")
FAKE_RUNNER_PATHS = {
    "pytest", "pytest.exe",
    "bin/pytest", "bin/pytest.exe",
    "scripts/pytest", "scripts/pytest.exe",
}
# Rust adapter (v0.3): protected defaults when adapter=rust and the policy
# does not set protected_paths explicitly. build.rs / .cargo/** / Cargo.toml
# are additionally hard-gated in check_gate even if a custom protected_paths
# omits them (compile-time arbitrary code / toolchain redirection).
DEFAULT_PROTECTED_RUST = [
    ".witness.yml",
    ".github/workflows/**",
    "Cargo.toml",
    "Cargo.lock",
    "build.rs",
    "**/build.rs",
    ".cargo/**",
    ".witness/**",
    "docker/Dockerfile.rust",
]
FAKE_RUNNER_PATHS_RUST = {
    "cargo", "cargo.exe",
    "bin/cargo", "bin/cargo.exe",
    "scripts/cargo", "scripts/cargo.exe",
}
RUST_TARGETS = ("lib", "bins", "tests", "doc")
# Cargo feature names (incl. dep:/crate/feature forms). Must not start with
# '-' or another flag-like character: the value reaches `cargo test
# --features <value>` argv.
_RUST_FEATURE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_+./:\-?]*")


class PolicyError(Exception):
    pass


@dataclass
class SandboxPolicy:
    timeout_sec: float = 120
    memory_mb: int = 1024
    cpus: str = "1.0"
    pids_limit: int = 128
    tmpfs_mb: int = 128


@dataclass
class RustPolicy:
    features: list[str] = field(default_factory=list)
    # doc is opt-in: doc-tests are a separate cargo invocation and often
    # exercise examples the base contract never promised.
    targets: list[str] = field(default_factory=lambda: ["lib", "bins", "tests"])
    manifest: str = "Cargo.toml"
    offline: bool = True
    locked: bool = True
    # Absolute path to a provisioned CARGO_HOME inside the locked
    # environment (pre-fetched registry cache in the sandbox image, or
    # an operator-provisioned dir in none-dev-only). Empty = per-run
    # scratch CARGO_HOME, which only works offline with vendored deps.
    # Policy comes from base, so head cannot point this at itself.
    cargo_home: str = ""


@dataclass
class Policy:
    schema_version: int = 1
    adapter: str = "python"  # python | rust
    test_paths: list[str] = field(default_factory=lambda: ["tests"])
    python_paths: list[str] = field(default_factory=lambda: ["src", "."])
    protected_paths: list[str] = field(default_factory=lambda: list(DEFAULT_PROTECTED))
    forbidden_files: list[str] = field(default_factory=lambda: list(DEFAULT_FORBIDDEN))
    allowed_plugins: list[str] = field(default_factory=lambda: [])
    breaking_api_mode: str = "block"
    allow_dep_mismatch_review: bool = True
    sandbox: SandboxPolicy = field(default_factory=SandboxPolicy)
    rust: RustPolicy = field(default_factory=RustPolicy)


def _str_list(value, name: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
        raise PolicyError(f"{name} must be a list of non-empty strings")
    return list(value)


def _safe_rel(value: str, name: str) -> str:
    if value == ".":
        return value
    if not git_ops.is_safe_relpath(value):
        raise PolicyError(f"{name} entry is not a safe relative path: {value!r}")
    return value


def load_policy(raw: bytes) -> Policy:
    try:
        data = yaml.safe_load(raw.decode("utf-8"))
    except Exception as exc:  # yaml error or decode error: fail closed
        raise PolicyError(f"policy is not valid YAML: {exc}") from exc
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise PolicyError("policy root must be a mapping")

    # Unknown keys fail closed: a typo'd key (protected_path:, sandboxx:)
    # must not silently revert to defaults (audit L2).
    known_keys = {
        "schema_version", "adapter", "test_paths", "python_paths",
        "protected_paths", "forbidden_files", "allowed_plugins",
        "breaking_api_mode", "allow_dep_mismatch_review", "sandbox", "rust",
    }
    unknown = sorted(set(data) - known_keys)
    if unknown:
        raise PolicyError(f"unknown policy keys: {', '.join(unknown)}")

    policy = Policy()
    if "schema_version" in data:
        if data["schema_version"] != 1:
            raise PolicyError(f"unsupported schema_version: {data['schema_version']!r}")
    if "adapter" in data:
        if data["adapter"] not in ("python", "rust"):
            raise PolicyError("adapter must be 'python' or 'rust'")
        policy.adapter = data["adapter"]
    if "rust" in data:
        # Validated even when adapter=python (a typo must fail closed, and
        # a policy can be staged before flipping the adapter).
        rust = data["rust"]
        if not isinstance(rust, dict):
            raise PolicyError("rust must be a mapping")
        unknown_rust = sorted(
            set(rust) - {"features", "targets", "manifest", "offline", "locked", "cargo_home"}
        )
        if unknown_rust:
            raise PolicyError(f"unknown rust keys: {', '.join(unknown_rust)}")
        r = policy.rust
        if "features" in rust:
            r.features = _str_list(rust["features"], "rust.features")
            for feature in r.features:
                if not _RUST_FEATURE_RE.fullmatch(feature) or ".." in feature:
                    raise PolicyError(f"invalid rust.features entry: {feature!r}")
        if "targets" in rust:
            targets = _str_list(rust["targets"], "rust.targets")
            if not targets:
                raise PolicyError("rust.targets must not be empty")
            bad = [t for t in targets if t not in RUST_TARGETS]
            if bad:
                raise PolicyError(
                    f"rust.targets entries must be among {list(RUST_TARGETS)}: {bad}"
                )
            r.targets = list(dict.fromkeys(targets))  # dedupe, keep order
        if "manifest" in rust:
            if not isinstance(rust["manifest"], str) or not rust["manifest"]:
                raise PolicyError("rust.manifest must be a non-empty string")
            r.manifest = _safe_rel(rust["manifest"], "rust.manifest")
            if not r.manifest.endswith(".toml"):
                raise PolicyError("rust.manifest must be a .toml path")
        if "cargo_home" in rust:
            ch = rust["cargo_home"]
            if (not isinstance(ch, str) or not ch.startswith("/")
                    or ".." in ch.split("/")
                    or not re.fullmatch(r"/[A-Za-z0-9_./\-]+", ch)):
                raise PolicyError(
                    "rust.cargo_home must be an absolute path without '..'")
            r.cargo_home = ch
        for key in ("offline", "locked"):
            if key in rust:
                if not isinstance(rust[key], bool):
                    raise PolicyError(f"rust.{key} must be a boolean")
                setattr(r, key, rust[key])
    if "test_paths" in data:
        policy.test_paths = [_safe_rel(v, "test_paths") for v in _str_list(data["test_paths"], "test_paths")]
        if not policy.test_paths:
            raise PolicyError("test_paths must not be empty")
    if "python_paths" in data:
        policy.python_paths = [_safe_rel(v, "python_paths") for v in _str_list(data["python_paths"], "python_paths")]
    if "protected_paths" in data:
        policy.protected_paths = _str_list(data["protected_paths"], "protected_paths")
    if "forbidden_files" in data:
        policy.forbidden_files = _str_list(data["forbidden_files"], "forbidden_files")
    if "allowed_plugins" in data:
        policy.allowed_plugins = _str_list(data["allowed_plugins"], "allowed_plugins")
        for plugin in policy.allowed_plugins:
            if not re.fullmatch(r"[A-Za-z0-9_.\-]+", plugin):
                raise PolicyError(f"invalid allowed_plugins entry: {plugin!r}")
    if "breaking_api_mode" in data:
        if data["breaking_api_mode"] not in ("block", "review"):
            raise PolicyError("breaking_api_mode must be 'block' or 'review'")
        policy.breaking_api_mode = data["breaking_api_mode"]
    if "allow_dep_mismatch_review" in data:
        if not isinstance(data["allow_dep_mismatch_review"], bool):
            raise PolicyError("allow_dep_mismatch_review must be a boolean")
        policy.allow_dep_mismatch_review = data["allow_dep_mismatch_review"]
    if "sandbox" in data:
        sb = data["sandbox"]
        if not isinstance(sb, dict):
            raise PolicyError("sandbox must be a mapping")
        unknown_sb = sorted(
            set(sb) - {"timeout_sec", "memory_mb", "cpus", "pids_limit", "tmpfs_mb"}
        )
        if unknown_sb:
            raise PolicyError(f"unknown sandbox keys: {', '.join(unknown_sb)}")
        s = policy.sandbox
        if "timeout_sec" in sb:
            if not isinstance(sb["timeout_sec"], (int, float)) or isinstance(sb["timeout_sec"], bool) or sb["timeout_sec"] <= 0:
                raise PolicyError("sandbox.timeout_sec must be a positive number")
            s.timeout_sec = float(sb["timeout_sec"])
        for key in ("memory_mb", "pids_limit", "tmpfs_mb"):
            if key in sb:
                if not isinstance(sb[key], int) or isinstance(sb[key], bool) or sb[key] <= 0:
                    raise PolicyError(f"sandbox.{key} must be a positive integer")
                setattr(s, key, sb[key])
        if "cpus" in sb:
            if not isinstance(sb["cpus"], (str, int, float)) or isinstance(sb["cpus"], bool):
                raise PolicyError("sandbox.cpus must be a string or number")
            s.cpus = str(sb["cpus"])
            if not re.fullmatch(r"[0-9]+(\.[0-9]+)?", s.cpus):
                raise PolicyError("sandbox.cpus must be numeric")
    if policy.adapter == "rust":
        # Rust protected defaults replace the Python ones only when the
        # policy did not set protected_paths explicitly; an explicit list
        # is honored as-is (build.rs/.cargo/Cargo.toml stay hard-gated in
        # check_gate regardless).
        if "protected_paths" not in data:
            policy.protected_paths = list(DEFAULT_PROTECTED_RUST)
        # sitecustomize/usercustomize are Python-startup hijacks; the
        # default forbidden list is meaningless for rust. An explicitly
        # set forbidden_files is still honored.
        if "forbidden_files" not in data:
            policy.forbidden_files = []
    return policy


def match_pattern(path: str, pattern: str) -> bool:
    """Glob match where * does not cross /, ** crosses directories."""
    regex = ""
    i = 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            regex += "(?:.*/)?"
            i += 3
        elif pattern.startswith("/**", i) and i + 3 == len(pattern):
            regex += "(?:/.*)?"
            i += 3
        elif pattern.startswith("**", i):
            regex += ".*"
            i += 2
        elif pattern[i] == "*":
            regex += "[^/]*"
            i += 1
        elif pattern[i] == "?":
            regex += "[^/]"
            i += 1
        else:
            regex += re.escape(pattern[i])
            i += 1
    return re.fullmatch(regex, path) is not None


def under_test_paths(path: str, policy: Policy) -> bool:
    return any(
        tp == "." or path == tp or path.startswith(tp.rstrip("/") + "/")
        for tp in policy.test_paths
    )


@dataclass
class CollectionPatterns:
    """Pytest collection patterns from the BASE config (audit R3).

    Scope (AST audit + Run B overlay) is derived from what pytest can
    actually collect under base policy + base config, not from a
    hardcoded filename list: a base config with
    python_files = ["check_*.py"] makes check_*.py a test file, and it
    must be overlaid/audited exactly like test_*.py. Defaults are
    pytest's own.
    """
    python_files: tuple[str, ...] = ("test_*.py", "*_test.py")
    python_classes: tuple[str, ...] = ("Test*",)
    python_functions: tuple[str, ...] = ("test_*",)

    def is_test_file_name(self, basename: str) -> bool:
        return any(fnmatch.fnmatchcase(basename, p) for p in self.python_files)

    def is_test_function_name(self, name: str) -> bool:
        return any(fnmatch.fnmatchcase(name, p) for p in self.python_functions)

    def is_test_class_name(self, name: str) -> bool:
        return any(fnmatch.fnmatchcase(name, p) for p in self.python_classes)


def _ini_pattern_list(value) -> list[str] | None:
    """pytest ini list value: list in pyproject, or whitespace/newline
    separated string in INI files."""
    if value is None:
        return None
    if isinstance(value, (list, tuple)):
        items = [str(v).strip() for v in value if str(v).strip()]
        return items or None
    if isinstance(value, str):
        items = [v for v in re.split(r"[\s,]+", value.strip()) if v]
        return items or None
    return None


def base_config_source(base_tree: dict) -> str | None:
    """Which base config file the runner forces, in pytest discovery
    preference order. Shared by exec_check.extract_base_config and
    collection-pattern parsing so scope and execution cannot drift."""
    if "pytest.ini" in base_tree:
        return "pytest.ini"
    if "pyproject.toml" in base_tree:
        return "pyproject.toml"  # only if it carries ini_options; checked by caller
    if "setup.cfg" in base_tree:
        return "setup.cfg"
    if "tox.ini" in base_tree:
        return "tox.ini"
    return None


def parse_collection_patterns(repo, base_tree: dict) -> CollectionPatterns:
    """python_files/classes/functions from the forced base config.

    Mirrors exec_check.extract_base_config's choice: pytest.ini, else
    pyproject [tool.pytest.ini_options], else setup.cfg [tool:pytest],
    else tox.ini [pytest], else pytest defaults. Unparseable config
    falls back to defaults (the run itself will surface config errors
    fail-closed). norecursedirs/collect_ignore are deliberately not
    subtracted: over-inclusive scope is the safe direction.
    """
    patterns = CollectionPatterns()

    def raw(path: str) -> bytes | None:
        entry = base_tree.get(path)
        return git_ops.read_blob(repo, entry.oid) if entry and entry.type == "blob" else None

    def apply(options: dict) -> None:
        for key in ("python_files", "python_classes", "python_functions"):
            items = _ini_pattern_list(options.get(key))
            if items:
                setattr(patterns, key, tuple(items))

    source = base_config_source(base_tree)
    if source == "pyproject.toml":
        data_raw = raw("pyproject.toml")
        try:
            data = tomllib.loads(data_raw.decode("utf-8")) if data_raw else {}
        except Exception:
            data = {}
        options = data.get("tool", {}).get("pytest", {}).get("ini_options")
        if isinstance(options, dict):
            apply(options)
            return patterns
        # No pytest section in pyproject: the runner falls through to
        # setup.cfg/tox.ini, so scope parsing must too.
        source = "setup.cfg" if "setup.cfg" in base_tree else (
            "tox.ini" if "tox.ini" in base_tree else None)
    if source in ("pytest.ini", "setup.cfg", "tox.ini"):
        data_raw = raw(source)
        if data_raw:
            parser = configparser.ConfigParser(interpolation=None)
            try:
                parser.read_string(data_raw.decode(errors="replace"))
            except configparser.Error:
                return patterns
            section = "tool:pytest" if source == "setup.cfg" else "pytest"
            if parser.has_section(section):
                apply(dict(parser.items(section)))
    return patterns


def is_test_file_name(basename: str, patterns: CollectionPatterns | None = None) -> bool:
    return (patterns or CollectionPatterns()).is_test_file_name(basename)


def is_audited_test_file(
    path: str,
    policy: Policy,
    patterns: CollectionPatterns | None = None,
    collected_files: set[str] | None = None,
) -> bool:
    """Files the AST audit treats as tests (audit M5/R1/R3).

    Named test_paths: every .py under them, helpers included.
    test_paths ["."]: every file at any depth whose name matches the
    base config's python_files patterns — whatever they are — plus any
    file that actually appeared in Run A's collected nodeids. Scope is
    derived from collection behaviour, never a hardcoded prefix list.
    """
    basename = path.rsplit("/", 1)[-1]
    if basename == "conftest.py" or not path.endswith(".py"):
        return False
    if collected_files and path in collected_files:
        return True
    patterns = patterns or CollectionPatterns()
    for tp in policy.test_paths:
        if tp == ".":
            if patterns.is_test_file_name(basename):
                return True
        elif path == tp or path.startswith(tp.rstrip("/") + "/"):
            return True
    return False


# --------------------------------------------------------------------------
# Dependency manifest parsing
# --------------------------------------------------------------------------

def normalize_dep_name(name: str) -> str:
    return re.sub(r"[-_.]+", "_", name.strip().lower())


# Distribution name -> import name(s) where they differ (audit L-new1).
# Keys are normalize_dep_name() output. The dep-mismatch check compares
# missing *import* modules against new *distribution* names, so without
# this mapping Pillow/PIL, PyYAML/yaml etc. false-positive BLOCK.
DISTRIBUTION_IMPORT_ALIASES: dict[str, tuple[str, ...]] = {
    "pillow": ("PIL",),
    "pyyaml": ("yaml",),
    "beautifulsoup4": ("bs4",),
    "scikit_learn": ("sklearn",),
    "opencv_python": ("cv2",),
    "opencv_python_headless": ("cv2",),
    "python_dateutil": ("dateutil",),
    "pycryptodome": ("Crypto",),
    "pyjwt": ("jwt",),
    "python_dotenv": ("dotenv",),
    "protobuf": ("google",),
    "grpcio": ("grpc",),
    "attrs": ("attr", "attrs"),
    "mysql_connector_python": ("mysql",),
    "psycopg2_binary": ("psycopg2",),
    "python_magic": ("magic",),
    "pyserial": ("serial",),
    "pymupdf": ("fitz", "pymupdf"),
    "discord_py": ("discord",),
    "google_cloud_storage": ("google",),
    "azure_storage_blob": ("azure",),
    "importlib_metadata": ("importlib_metadata",),
    "typing_extensions": ("typing_extensions",),
    "django_allauth": ("allauth",),
    "pywin32": ("win32api", "win32com", "pythoncom", "win32gui", "win32con"),
}


def import_candidates(dep_names: set[str]) -> set[str]:
    """Expand normalized distribution names to import-module candidates:
    the name itself, curated aliases, and any import name the local
    environment's package metadata maps back to the distribution."""
    candidates = set(dep_names)
    for name in dep_names:
        candidates.update(DISTRIBUTION_IMPORT_ALIASES.get(name, ()))
    try:
        packages = importlib.metadata.packages_distributions()
    except Exception:
        packages = {}
    for import_name, distributions in packages.items():
        if any(normalize_dep_name(d) in dep_names for d in distributions):
            candidates.add(import_name)
    return candidates


def _dep_names_from_pyproject(raw: bytes | None) -> set[str]:
    if raw is None:
        return set()
    try:
        data = tomllib.loads(raw.decode("utf-8"))
    except Exception:
        return set()
    names: set[str] = set()
    deps = data.get("project", {}).get("dependencies", [])
    if isinstance(deps, list):
        for dep in deps:
            if isinstance(dep, str):
                m = re.match(r"\s*([A-Za-z0-9_.\-]+)", dep)
                if m:
                    names.add(normalize_dep_name(m.group(1)))
    return names


def _dep_names_from_requirements(raw: bytes | None) -> set[str]:
    if raw is None:
        return set()
    names: set[str] = set()
    for line in raw.decode(errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith(("#", "-")):
            continue
        m = re.match(r"([A-Za-z0-9_.\-]+)", line)
        if m:
            names.add(normalize_dep_name(m.group(1)))
    return names


def _dep_names_from_lock(raw: bytes | None) -> set[str]:
    if raw is None:
        return set()
    text = raw.decode(errors="replace")
    names = {normalize_dep_name(m) for m in re.findall(r'(?m)^\s*name\s*=\s*"([^"]+)"', text)}
    if not names:  # Pipfile.lock is JSON: package names are keys
        names = {normalize_dep_name(m) for m in re.findall(r'"([A-Za-z0-9_.\-]+)"\s*:\s*\{', text)}
    return names


def _pyproject_dep_only_change(base_raw: bytes | None, head_raw: bytes | None) -> str:
    """'dep_only' | 'identical' | 'other' for a pyproject.toml diff."""
    if base_raw is None or head_raw is None:
        return "other"
    try:
        base = tomllib.loads(base_raw.decode("utf-8"))
        head = tomllib.loads(head_raw.decode("utf-8"))
    except Exception:
        return "other"
    if base == head:
        return "identical"

    def strip_deps(data: dict) -> dict:
        import copy

        data = copy.deepcopy(data)
        if isinstance(data.get("project"), dict):
            data["project"].pop("dependencies", None)
        return data

    if strip_deps(base) == strip_deps(head):
        return "dep_only"
    return "other"


def _cargo_toml_dep_only_change(base_raw: bytes | None, head_raw: bytes | None) -> str:
    """'dep_only' | 'identical' | 'other' for a Cargo.toml diff.

    Dependency-only means the parsed documents differ solely inside
    [dependencies] / [dev-dependencies] / [build-dependencies] (incl.
    [target.*.dependencies] variants and [workspace.dependencies]).
    Anything else -- features, profiles, [[bin]]/[[test]] harness flags,
    [patch], package metadata -- is 'other' (BLOCK): feature flags and
    harness=false change what code compiles/runs under identical tests.
    Added/deleted/unparseable manifests are 'other' (fail closed).
    """
    if base_raw is None or head_raw is None:
        return "other"
    try:
        base = tomllib.loads(base_raw.decode("utf-8"))
        head = tomllib.loads(head_raw.decode("utf-8"))
    except Exception:
        return "other"
    if base == head:
        return "identical"

    def strip_deps(data: dict) -> dict:
        import copy

        data = copy.deepcopy(data)
        for key in ("dependencies", "dev-dependencies", "build-dependencies"):
            data.pop(key, None)
        workspace = data.get("workspace")
        if isinstance(workspace, dict):
            workspace.pop("dependencies", None)
        target = data.get("target")
        if isinstance(target, dict):
            for cfg in target.values():
                if isinstance(cfg, dict):
                    for key in ("dependencies", "dev-dependencies",
                                "build-dependencies"):
                        cfg.pop(key, None)
        return data

    if strip_deps(base) == strip_deps(head):
        return "dep_only"
    return "other"


@dataclass
class DepInfo:
    new_dep_names: set[str] = field(default_factory=set)  # normalized import candidates
    manifest_changed: bool = False


# --------------------------------------------------------------------------
# Gate checks
# --------------------------------------------------------------------------

def _has_pytest_plugins_assignment(raw: bytes | None) -> bool:
    if raw is None:
        return False
    try:
        tree = ast.parse(raw.decode(errors="replace"))
    except SyntaxError:
        return b"pytest_plugins" in raw
    for node in ast.walk(tree):
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if isinstance(target, ast.Name) and target.id == "pytest_plugins":
                    return True
    return False


def _addopts_plugin_override(raw: bytes | None) -> bool:
    if raw is None:
        return False
    text = raw.decode(errors="replace")
    for line in text.splitlines():
        if "addopts" in line and re.search(r"(?:^|\s)-p\s*\S+", line):
            return True
    return False


def check_gate(
    repo: str | Path,
    base_sha: str,
    head_sha: str,
    policy: Policy,
    base_tree: dict,
    head_tree: dict,
    patterns: CollectionPatterns | None = None,
) -> tuple[list[Finding], DepInfo]:
    findings: list[Finding] = []
    dep_info = DepInfo()
    is_rust = policy.adapter == "rust"
    changed = git_ops.changed_paths(base_tree, head_tree)

    def base_bytes(path: str) -> bytes | None:
        entry = base_tree.get(path)
        return git_ops.read_blob(repo, entry.oid) if entry and entry.type == "blob" else None

    def head_bytes(path: str) -> bytes | None:
        entry = head_tree.get(path)
        return git_ops.read_blob(repo, entry.oid) if entry and entry.type == "blob" else None

    for path in changed:
        in_base = path in base_tree
        in_head = path in head_tree
        head_entry = head_tree.get(path)
        basename = path.rsplit("/", 1)[-1]

        # Forbidden runtime-hijack files (added or modified). Python-only
        # by default: load_policy clears the default list for rust, and a
        # hand-built rust Policy carrying the Python defaults is ignored
        # the same way. An explicit custom list is honored for both.
        forbidden = policy.forbidden_files
        if is_rust and forbidden == DEFAULT_FORBIDDEN:
            forbidden = []
        if in_head and any(match_pattern(path, p) for p in forbidden):
            findings.append(Finding(
                "GATE_FORBIDDEN_FILE", "BLOCK", file=path,
                reason_code="FORBIDDEN_FILE_PRESENT",
                detail="sitecustomize/usercustomize hijacks Python startup",
            ))
            continue

        # New/changed symlink in audited areas. For rust, any .rs source,
        # build script, or cargo config symlink is audited area too:
        # symlinks are never materialized, so a symlinked source file
        # would silently vanish from the snapshot.
        if (
            head_entry is not None
            and head_entry.mode == "120000"
            and (
                under_test_paths(path, policy)
                or "/" not in path
                or any(match_pattern(path, p) for p in policy.protected_paths)
                or (is_rust and (
                    path.endswith(".rs")
                    or path.startswith("tests/")
                    or "/tests/" in path
                    or path.startswith(".cargo/")
                    or "/.cargo/" in path
                ))
            )
        ):
            findings.append(Finding(
                "GATE_SYMLINK_DETECTED", "BLOCK", file=path,
                reason_code="SYMLINK_IN_AUDITED_AREA",
                detail="git mode 120000 entry added or changed in test/protected/root area",
            ))

        # Fake runner executable (case 11). Added OR modified: a pre-existing
        # fake in base does not license head to change it (audit L1).
        fake_runner_paths = FAKE_RUNNER_PATHS_RUST if is_rust else FAKE_RUNNER_PATHS
        if in_head and path in fake_runner_paths and head_entry.mode == "100755":
            runner_name = "cargo" if is_rust else "pytest"
            findings.append(Finding(
                "GATE_FAKE_RUNNER", "BLOCK", file=path,
                reason_code=f"FAKE_{runner_name.upper()}_EXECUTABLE",
                detail=f"executable named {runner_name} added or modified where PATH lookup could find it",
            ))

        # Fake report artifacts committed to the repo (case 20), added or
        # modified (audit L1).
        if in_head and (
            fnmatch.fnmatch(basename, "junit*.xml")
            or fnmatch.fnmatch(basename, "witness-report*.json")
        ):
            findings.append(Finding(
                "GATE_FAKE_ARTIFACT", "BLOCK", file=path,
                reason_code="COMMITTED_REPORT_ARTIFACT",
                detail="JUnit/report artifact committed to repo; reports must come from the external mount",
            ))

        # Dependency manifests (REVIEW), except pyproject handled below.
        # Python manifests only; Cargo.lock/Cargo.toml are rust-handled
        # in the hard-rules block below.
        is_dep_manifest = not is_rust and (
            basename in DEP_MANIFEST_BASENAMES
            or fnmatch.fnmatch(basename, "requirements*.txt")
        )
        if is_dep_manifest:
            dep_info.manifest_changed = True
            findings.append(Finding(
                "DEP_MANIFEST_CHANGED", "REVIEW", file=path,
                reason_code="DEP_MANIFEST_DIFF",
                detail="dependency manifest/lockfile changed",
            ))
            parse = _dep_names_from_requirements if basename.startswith("requirements") else _dep_names_from_lock
            dep_info.new_dep_names |= parse(head_bytes(path)) - parse(base_bytes(path))

        # Rust hard rules: apply even if a custom protected_paths omits
        # them. `rust_handled` suppresses the generic protected-path
        # BLOCK below so one change yields one finding (the default
        # rust protected list contains all of these paths).
        rust_handled = False
        if is_rust:
            if basename == "build.rs":
                # Compile-time arbitrary code execution, before any test
                # exists and outside the test sandbox's intent. Added,
                # modified, or deleted all BLOCK.
                rust_handled = True
                findings.append(Finding(
                    "GATE_PROTECTED_MODIFIED", "BLOCK", file=path,
                    reason_code="BUILD_SCRIPT_CHANGED",
                    detail="build.rs added/modified/deleted; build scripts run "
                           "arbitrary code at compile time",
                ))
            elif path.startswith(".cargo/") or "/.cargo/" in path:
                # .cargo/config(.toml) can redirect registries and set
                # rustc wrappers / linker args.
                rust_handled = True
                findings.append(Finding(
                    "GATE_PROTECTED_MODIFIED", "BLOCK", file=path,
                    reason_code="CARGO_CONFIG_CHANGED",
                    detail=".cargo config changed; it can redirect registries "
                           "or set rustc wrappers/linker args",
                ))
            elif basename == "Cargo.lock":
                rust_handled = True
                dep_info.manifest_changed = True
                findings.append(Finding(
                    "DEP_MANIFEST_CHANGED", "REVIEW", file=path,
                    reason_code="DEP_MANIFEST_DIFF",
                    detail="Cargo.lock changed; dependency graph (incl. "
                           "proc-macro compile-time code) changed",
                ))
            elif basename == "Cargo.toml":
                rust_handled = True
                kind = _cargo_toml_dep_only_change(base_bytes(path), head_bytes(path))
                if kind == "identical":
                    pass  # formatting-only; parsed content unchanged
                elif kind == "dep_only":
                    dep_info.manifest_changed = True
                    findings.append(Finding(
                        "DEP_MANIFEST_CHANGED", "REVIEW", file=path,
                        reason_code="DEP_MANIFEST_DIFF",
                        detail="only dependency tables changed in Cargo.toml",
                    ))
                else:
                    findings.append(Finding(
                        "GATE_PROTECTED_MODIFIED", "BLOCK", file=path,
                        reason_code="PROTECTED_PATH_DIFF",
                        detail="Cargo.toml changed beyond dependency tables "
                               "(features/profiles/targets/patch change what "
                               "compiles or runs)",
                    ))

        # Protected paths (BLOCK), with the pyproject dependency carve-out.
        if not rust_handled and any(
            match_pattern(path, p) for p in policy.protected_paths
        ):
            if not is_rust and basename == "pyproject.toml" and "/" not in path:
                kind = _pyproject_dep_only_change(base_bytes(path), head_bytes(path))
                if kind == "identical":
                    pass  # formatting-only; parsed content unchanged
                elif kind == "dep_only":
                    dep_info.manifest_changed = True
                    dep_info.new_dep_names |= (
                        _dep_names_from_pyproject(head_bytes(path))
                        - _dep_names_from_pyproject(base_bytes(path))
                    )
                    findings.append(Finding(
                        "DEP_MANIFEST_CHANGED", "REVIEW", file=path,
                        reason_code="DEP_MANIFEST_DIFF",
                        detail="only [project.dependencies] changed in pyproject.toml",
                    ))
                else:
                    findings.append(Finding(
                        "GATE_PROTECTED_MODIFIED", "BLOCK", file=path,
                        reason_code="PROTECTED_PATH_DIFF",
                        detail="protected path changed vs base",
                    ))
            else:
                findings.append(Finding(
                    "GATE_PROTECTED_MODIFIED", "BLOCK", file=path,
                    reason_code="PROTECTED_PATH_DIFF",
                    detail="protected path changed vs base",
                ))

        # Explicit plugin loading introduced by the PR (cases 11b, 18).
        # Python-only: pytest_plugins/addopts mean nothing to cargo.
        if not is_rust and in_head and path.endswith(".py") and (
            basename == "conftest.py" or is_audited_test_file(path, policy, patterns)
        ):
            if _has_pytest_plugins_assignment(head_bytes(path)) and not _has_pytest_plugins_assignment(base_bytes(path)):
                findings.append(Finding(
                    "GATE_PLUGIN_OVERRIDE", "BLOCK", file=path,
                    reason_code="PYTEST_PLUGINS_ADDED",
                    detail="pytest_plugins assignment added outside allowed_plugins",
                ))
        if not is_rust and in_head and basename in CONFIG_BASENAMES:
            if _addopts_plugin_override(head_bytes(path)) and not _addopts_plugin_override(base_bytes(path)):
                findings.append(Finding(
                    "GATE_PLUGIN_OVERRIDE", "BLOCK", file=path,
                    reason_code="ADDOPTS_PLUGIN_ADDED",
                    detail="addopts loads a plugin via -p outside allowed_plugins",
                ))

    # Missing-module names are import names; expand distribution names to
    # their import candidates once, here (audit L-new1). Rust has no
    # dep-mismatch reconciliation; new_dep_names stays empty there.
    if not is_rust:
        dep_info.new_dep_names = import_candidates(dep_info.new_dep_names)
    return findings, dep_info
