"""Print one SHA-256 over the source tree (Sentinel L-8: bind evidence to code).

Hashes every tracked-looking file (sorted relative path + NUL + content hash),
skipping caches, virtualenvs, build output, evidence and Markdown documents (the docs
describe the evidence and are written after it; the hash covers everything that runs or
is tested). Round 5b (Sentinel R5-L3): review/ (generated diffs), *.diff, TESTLOG*.txt and
MANIFEST* are generated after the code is final, so they are excluded too; the recorded hash
reproduces from the delivered tree. Usage:
    python tools/tree_hash.py [ROOT] [--list]   (--list prints the per-file hashes)
"""
from __future__ import annotations

import hashlib
import sys
from pathlib import Path

SKIP_DIRS = {".git", ".venv", "venv", "__pycache__", ".pytest_cache", ".mypy_cache",
             ".ruff_cache", ".hypothesis", "build", "dist", "evidence", ".secrets",
             "node_modules", "review"}
SKIP_SUFFIXES = {".pyc", ".pyo", ".md", ".diff"}
SKIP_PREFIXES = ("TESTLOG", "MANIFEST")


def files(root: Path) -> list[tuple[str, str]]:
    out = []
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root)
        if any(part in SKIP_DIRS or part.endswith(".egg-info") for part in rel.parts):
            continue
        if not p.is_file() or p.suffix in SKIP_SUFFIXES or p.name.startswith(SKIP_PREFIXES):
            continue
        out.append((rel.as_posix(), hashlib.sha256(p.read_bytes()).hexdigest()))
    return out


def tree_hash(root: Path) -> tuple[str, int]:
    h = hashlib.sha256()
    entries = files(root)
    for rel, digest in entries:
        h.update(rel.encode() + b"\0")
        h.update(digest.encode() + b"\n")
    return h.hexdigest(), len(entries)


def main() -> int:
    args = [a for a in sys.argv[1:] if a != "--list"]
    root = Path(args[0] if args else ".").resolve()
    if "--list" in sys.argv[1:]:
        for rel, d in files(root):
            print(f"{d}  {rel}")
    digest, n = tree_hash(root)
    print(f"{digest}  {n} files  {root.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
