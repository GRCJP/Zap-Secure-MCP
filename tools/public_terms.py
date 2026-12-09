"""Fail if the public tree names a specific government customer (round 6g4).

zap-mcp is a general product. The public tree may not contain the names below, matched
case-insensitively as whole tokens (a letter or digit on either side does not count, so
"cosmos" or "doitall" do not trip it). The names are stored ROT13-encoded so this file does
not trip its own check. The internal review package keeps its customer profile and review
documents; it lists them in internal/PUBLIC-EXCLUDE.txt, which this check reads when it is
present (it is never shipped publicly, so the public tree is checked in full).

Usage: python tools/public_terms.py [ROOT] [--counts]
Exit status 1 when a name is found; --counts prints the per-name totals either way.
"""
from __future__ import annotations

import codecs
import fnmatch
import re
import sys
from pathlib import Path

_ENCODED = ("znelynaq", "qbvg", "zq.tbi", "fgngr.zq.hf", "zqguvax", "zlzqguvax", "fgt1",
            "zq-nves", "bfz", "zrqvpnvq", "czz")
TERMS = tuple(codecs.decode(t, "rot13") for t in _ENCODED)
PATTERN = re.compile(r"(?<![A-Za-z0-9])(" + "|".join(re.escape(t) for t in TERMS)
                     + r")(?![A-Za-z0-9])", re.IGNORECASE)
# Generated or third-party folders at the repository ROOT only (a nested folder with the
# same name is scanned); any root folder whose name starts with "venv" or ".venv" too.
SKIP_ROOT = {".git", ".venv", "venv", ".tox", "node_modules", "build", "dist",
             "security-out", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".hypothesis"}
EXCLUDE_LIST = "internal/PUBLIC-EXCLUDE.txt"


def _excluded(root: Path) -> list[str]:
    f = root / EXCLUDE_LIST
    if not f.is_file():
        return []
    lines = [ln.strip() for ln in f.read_text(encoding="utf-8").splitlines()]
    return [ln for ln in lines if ln and not ln.startswith("#")]


def public_files(root: Path) -> list[Path]:
    """Every file the public tree would carry (internal-only paths left out)."""
    globs = _excluded(root)
    out = []
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root)
        top = rel.parts[0]
        if not p.is_file() or top in SKIP_ROOT or top.lstrip(".").startswith("venv") \
                or top.endswith(".egg-info") or "__pycache__" in rel.parts \
                or p.suffix in {".pyc", ".class", ".whl"} \
                or any(x.endswith(".egg-info") for x in rel.parts):
            continue
        r = rel.as_posix()
        if any(fnmatch.fnmatch(r, g) or r.startswith(g.rstrip("*").rstrip("/") + "/")
               and g.endswith("/") for g in globs):
            continue
        out.append(p)
    return out


def scan(root: Path) -> tuple[dict[str, int], list[str]]:
    counts = {t: 0 for t in TERMS}
    hits: list[str] = []
    for p in public_files(root):
        text = p.read_bytes().decode("utf-8", errors="replace")
        for m in PATTERN.finditer(text):
            counts[m.group(1).lower()] += 1
            line = text.count("\n", 0, m.start()) + 1
            hits.append(f"{p.relative_to(root).as_posix()}:{line}: {m.group(1)}")
        name_hits = PATTERN.findall(p.relative_to(root).as_posix())
        for h in name_hits:
            counts[h.lower()] += 1
            hits.append(f"{p.relative_to(root).as_posix()}: file name contains {h}")
    return counts, hits


def main(argv: list[str]) -> int:
    args = [a for a in argv if not a.startswith("--")]
    root = Path(args[0] if args else ".").resolve()
    counts, hits = scan(root)
    if "--counts" in argv:
        for t in TERMS:
            print(f"{t}: {counts[t]}")
    for h in hits[:200]:
        print(h)
    print(f"public-terms: {len(hits)} hit(s) in {len(public_files(root))} files")
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
