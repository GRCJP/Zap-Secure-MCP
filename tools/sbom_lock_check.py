"""Round 6g4 (Sentinel I-6g3-1): check a release SBOM against requirements.lock.

Standard library only, so the release workflow's verify job can run it without installing
anything. The SBOM must list exactly the packages and versions pinned in the lock (as
pkg:pypi purls) plus ZAP (pkg:generic/zaproxy@<ZAP_VERSION>), and nothing else.

Usage: python tools/sbom_lock_check.py SBOM [--lock requirements.lock] [--zap-version X]
Exit 0 when they agree; 1 with the differences printed otherwise.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s;\\]+)")


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def lock_pins(text: str) -> set[tuple[str, str]]:
    return {(_norm(m.group(1)), m.group(2)) for line in text.splitlines()
            if (m := _PIN.match(line.strip()))}


def sbom_pins(doc: dict) -> tuple[set[tuple[str, str]], set[str]]:
    pypi: set[tuple[str, str]] = set()
    other: set[str] = set()
    for comp in doc.get("components", []):
        purl = str(comp.get("purl", ""))
        m = re.fullmatch(r"pkg:pypi/([^@]+)@([^?#]+)", purl)
        if m:
            pypi.add((_norm(m.group(1)), m.group(2)))
        else:
            other.add(purl)
    return pypi, other


def check(sbom: dict, lock_text: str, zap_version: str) -> list[str]:
    want = lock_pins(lock_text)
    got, other = sbom_pins(sbom)
    problems = [f"in requirements.lock, not in the SBOM: {n}=={v}" for n, v in sorted(want - got)]
    problems += [f"in the SBOM, not in requirements.lock: {n}=={v}" for n, v in sorted(got - want)]
    zap = f"pkg:generic/zaproxy@{zap_version}"
    if other != {zap}:
        problems.append(f"non-PyPI components {sorted(other)} != [{zap!r}]")
    if not want:
        problems.append("requirements.lock pins no package")
    return problems


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("sbom")
    ap.add_argument("--lock", default=str(ROOT / "requirements.lock"))
    ap.add_argument("--zap-version", default=None)
    a = ap.parse_args(argv)
    zap = a.zap_version or (ROOT / "ZAP_VERSION").read_text(encoding="utf-8").strip()
    problems = check(json.loads(Path(a.sbom).read_text(encoding="utf-8")),
                     Path(a.lock).read_text(encoding="utf-8"), zap)
    for p in problems:
        print(f"SBOM: {p}")
    print(f"sbom-lock check: {len(problems)} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
