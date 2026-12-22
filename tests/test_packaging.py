"""Packaging metadata invariants for the PyPI distribution."""
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _project():
    with open(ROOT / "pyproject.toml", "rb") as f:
        return tomllib.load(f)["project"]


def test_distribution_identity():
    project = _project()
    assert project["name"] == "witness-gate"
    assert project["version"] == "0.3.0"
    assert project["license"] == "MIT"
    assert project["license-files"] == ["LICENSE"]
    assert (ROOT / "LICENSE").is_file()
    assert project["scripts"] == {"witness": "witness.cli:main"}


def test_runtime_deps_stay_minimal():
    # Spec section 1: runtime deps are stdlib + PyYAML only.
    assert _project()["dependencies"] == ["PyYAML>=6"]


def test_urls_and_classifiers():
    project = _project()
    assert project["urls"]["Repository"] == "https://github.com/ZyeL13/witness"
    assert "Development Status :: 3 - Alpha" in project["classifiers"]
    assert "Programming Language :: Python :: 3.11" in project["classifiers"]
    assert "Programming Language :: Python :: 3.12" in project["classifiers"]


def test_reusable_workflow_pins_match_version():
    # The reusable workflow default and the example caller must pin the
    # same version the package declares; a drift would install a
    # different verifier than the workflow was reviewed with.
    version = _project()["version"]
    reusable = (ROOT / ".github/workflows/witness-verify.yml").read_text()
    example = (ROOT / "examples/github-workflow.yml").read_text()
    assert f'default: "{version}"' in reusable
    assert f"witness-verify.yml@v{version}" in example
    assert f'witness-version: "{version}"' in example


def test_rust_runner_dockerfile_packaged():
    # v0.3 Rust adapter: the locked Rust sandbox image definition ships
    # in the sdist alongside the Python one, so adopters can build
    # witness-runner-rust from the same release they pinned.
    assert (ROOT / "docker/Dockerfile.rust").is_file()
    assert (ROOT / "examples/rust-witness.yml").is_file()
    manifest = (ROOT / "MANIFEST.in").read_text()
    assert "Dockerfile.rust" in manifest
