"""Build the review upload package from ONE tree, with a SHA-256 manifest.

    python scripts/build-upload-package.py <output.zip>

* Refuses if the tree has stray build/cache files or a config.json/secret-looking file.
* Runs the full test suite first and stores its log inside the package (TESTLOG.txt).
* Writes MANIFEST.sha256 (every file in the zip) into the zip and next to it.
Verify a Drive copy against the manifest with:
    python scripts/build-upload-package.py --verify <folder or zip> <MANIFEST.sha256>
so a mixed or stale copy (the round 2 Drive problem) is caught before review.
"""
from __future__ import annotations

import hashlib

# Bandit B404/B603: subprocess runs only this repo's pytest with a fixed argv, no shell.
import subprocess  # nosec B404
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKIP_DIRS = {"__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".hypothesis",
             ".venv", "dist", "build", ".git", "zap_mcp.egg-info", "zap_mcp_egg_info"}
FORBIDDEN = {"config.json", "config.local.json", "config.server.json", ".env"}


def files(root: Path) -> list[Path]:
    out = []
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root)
        if any(part in SKIP_DIRS or part.endswith(".egg-info") for part in rel.parts):
            continue
        if p.is_file():
            if p.name in FORBIDDEN or p.suffix in (".pem", ".key", ".pfx", ".p12"):
                raise SystemExit(f"Refusing: {rel} looks like a live config or a secret.")
            out.append(p)
    return out


def sha(p: Path | bytes) -> str:
    data = p if isinstance(p, bytes) else p.read_bytes()
    return hashlib.sha256(data).hexdigest()


def build(out: Path) -> None:
    test = subprocess.run(  # nosec B603
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"],
        cwd=ROOT, capture_output=True, text=True, check=False)
    if test.returncode != 0:
        print(test.stdout[-3000:])
        raise SystemExit("Tests failed: no package built.")
    entries = {str(p.relative_to(ROOT)).replace("\\", "/"): p.read_bytes() for p in files(ROOT)}
    entries["TESTLOG.txt"] = test.stdout.encode()
    manifest = "".join(f"{sha(b)}  {name}\n" for name, b in sorted(entries.items()))
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in sorted(entries.items()):
            z.writestr(f"zap-mcp/{name}", data)
        z.writestr("zap-mcp/MANIFEST.sha256", manifest)
    out.with_suffix(".MANIFEST.sha256").write_text(manifest)
    print(f"{out}: {len(entries)} files, zip sha256 {sha(out)}")
    print(test.stdout.strip().splitlines()[-1])


def verify(target: Path, manifest: Path) -> None:
    expected = dict(reversed(line.split("  ", 1)) for line in
                    manifest.read_text().splitlines() if line.strip())
    expected = {k.strip(): v for k, v in expected.items()}
    if target.suffix == ".zip":
        with zipfile.ZipFile(target) as z:
            got = {n.split("/", 1)[1]: sha(z.read(n)) for n in z.namelist()
                   if not n.endswith("/") and not n.endswith("MANIFEST.sha256")}
    else:
        got = {str(p.relative_to(target)).replace("\\", "/"): sha(p)
               for p in target.rglob("*") if p.is_file() and p.name != "MANIFEST.sha256"
               and not any(s in p.parts for s in SKIP_DIRS)}
    missing = sorted(set(expected) - set(got))
    extra = sorted(set(got) - set(expected))
    changed = sorted(k for k in set(expected) & set(got) if expected[k] != got[k])
    for label, items in (("MISSING", missing), ("EXTRA", extra), ("CHANGED", changed)):
        for i in items:
            print(f"{label}: {i}")
    if missing or extra or changed:
        raise SystemExit("Copy does NOT match the tested tree.")
    print(f"OK: {len(got)} files match the manifest.")


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--verify":
        verify(Path(sys.argv[2]), Path(sys.argv[3]))
    elif len(sys.argv) == 2:
        build(Path(sys.argv[1]))
    else:
        raise SystemExit(__doc__)
