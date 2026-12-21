"""Safe git access: immutable SHAs, blob extraction, snapshot materialization.

Everything is read from resolved commit SHAs, never from a moving ref or the
working tree. Symlink (mode 120000) and submodule (mode 160000) entries are
never followed or materialized.
"""
from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from pathlib import Path


class GitError(Exception):
    pass


@dataclass(frozen=True)
class TreeEntry:
    mode: str
    type: str  # blob | tree | commit
    oid: str


def _git(repo: str | Path, args: list[str], check: bool = True) -> subprocess.CompletedProcess:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
    )
    if check and proc.returncode != 0:
        raise GitError(
            f"git {' '.join(args[:2])} failed: "
            + proc.stderr.decode(errors="replace").strip()[:300]
        )
    return proc


def resolve_sha(repo: str | Path, ref: str) -> str:
    """Resolve a ref to an immutable commit SHA, once, at start (TOCTOU)."""
    if not ref or ref.startswith("-"):
        raise GitError(f"invalid ref: {ref!r}")
    proc = _git(repo, ["rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"], check=False)
    sha = proc.stdout.decode().strip()
    if proc.returncode != 0 or len(sha) != 40:
        raise GitError(f"cannot resolve ref to a commit: {ref!r}")
    return sha


def show_file(repo: str | Path, sha: str, path: str) -> bytes | None:
    """Bytes of `path` at `sha`, or None if absent. Never follows symlinks
    beyond returning the link target bytes for a symlink entry; callers that
    care check the tree mode first."""
    proc = _git(repo, ["show", f"{sha}:{path}"], check=False)
    if proc.returncode != 0:
        return None
    return proc.stdout


def worktree_root(repo: str | Path) -> Path:
    """Top level of the worktree containing `repo` (audit H4: --repo may
    point at a subdirectory; the whole worktree is what gets audited)."""
    proc = _git(repo, ["rev-parse", "--show-toplevel"])
    return Path(proc.stdout.decode().strip()).resolve()


def list_tree(repo: str | Path, sha: str) -> dict[str, TreeEntry]:
    # --full-tree: without it, ls-tree is scoped to the cwd prefix, so a
    # --repo subdirectory would silently audit only that subtree (H4).
    proc = _git(repo, ["ls-tree", "-r", "-z", "--full-tree", sha])
    tree: dict[str, TreeEntry] = {}
    for record in proc.stdout.split(b"\x00"):
        if not record:
            continue
        meta, _, path_b = record.partition(b"\t")
        mode, typ, oid = meta.decode().split()
        path = path_b.decode(errors="surrogateescape")
        tree[path] = TreeEntry(mode=mode, type=typ, oid=oid)
    return tree


def changed_paths(base: dict[str, TreeEntry], head: dict[str, TreeEntry]) -> list[str]:
    out = []
    for path in sorted(set(base) | set(head)):
        if base.get(path) != head.get(path):
            out.append(path)
    return out


def is_safe_relpath(path: str) -> bool:
    if not path or path.startswith("/") or "\\" in path or "\x00" in path:
        return False
    parts = path.split("/")
    return all(part not in ("", ".", "..") for part in parts)


def read_blob(repo: str | Path, oid: str) -> bytes:
    return _git(repo, ["cat-file", "blob", oid]).stdout


def write_entry(repo: str | Path, dest_root: Path, path: str, entry: TreeEntry) -> bool:
    """Materialize one blob entry under dest_root. Returns False for entries
    that must never be materialized (symlink, submodule, unsafe path)."""
    if entry.type != "blob" or entry.mode == "120000":
        return False
    if not is_safe_relpath(path):
        return False
    target = dest_root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(read_blob(repo, entry.oid))
    if entry.mode == "100755":
        target.chmod(0o755)
    return True


def materialize(repo: str | Path, tree: dict[str, TreeEntry], dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    for path in sorted(tree):
        write_entry(repo, dest, path, tree[path])


def make_readonly(root: Path) -> None:
    for dirpath, dirnames, filenames in os.walk(root):
        for name in filenames:
            p = Path(dirpath) / name
            try:
                p.chmod(0o444)
            except OSError:
                pass
        Path(dirpath).chmod(0o555)


def restore_writable(root: Path) -> None:
    if not root.exists():
        return
    for dirpath, dirnames, filenames in os.walk(root):
        try:
            Path(dirpath).chmod(0o755)
        except OSError:
            pass
        for name in filenames:
            try:
                (Path(dirpath) / name).chmod(0o644)
            except OSError:
                pass


def snapshot_manifest(root: Path) -> dict[str, str]:
    """relpath -> sha256 for every regular file. Used to prove a run did not
    modify its snapshot (chmod read-only does not stop root)."""
    import hashlib

    manifest: dict[str, str] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d != "__pycache__"]
        for name in filenames:
            p = Path(dirpath) / name
            if p.is_symlink():
                manifest[str(p.relative_to(root))] = "symlink"
                continue
            manifest[str(p.relative_to(root))] = hashlib.sha256(p.read_bytes()).hexdigest()
    return manifest
