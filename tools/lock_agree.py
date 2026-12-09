"""Sentinel R5-M2: the tested environment must be the shipped one.

Checks that every package pinned in requirements.lock is pinned to the same version in
requirements-dev.lock, and (with --installed) that the running interpreter has exactly the
runtime-lock versions installed. Exit 0 = agree. Usage:
    python tools/lock_agree.py [--installed]
"""
from __future__ import annotations

import re
import sys
from importlib import metadata
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s;\\]+)\s*(?:;\s*([^\\]+?))?\s*\\?$")


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def pins(path: Path) -> dict[str, tuple[str, str]]:
    out = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        m = _PIN.match(line.strip())
        if m:
            out[_norm(m.group(1))] = (m.group(2), (m.group(3) or "").strip())
    return out


def problems(runtime: Path, dev: Path, installed: bool = False) -> list[str]:
    rt, dv = pins(runtime), pins(dev)
    out = [f"{n}: runtime {v} but dev lock {dv[n][0] if n in dv else 'missing'}"
           for n, (v, _m) in sorted(rt.items()) if dv.get(n, ("",))[0] != v]
    if installed:
        for n, (v, marker) in sorted(rt.items()):
            try:
                have = metadata.version(n)
            except metadata.PackageNotFoundError:
                if marker:  # platform-specific (e.g. pywin32 on win32): fine when absent
                    continue
                out.append(f"{n}: not installed (runtime lock {v})")
                continue
            if have != v:
                out.append(f"{n}: installed {have} but runtime lock {v}")
    return out


def main() -> int:
    found = problems(ROOT / "requirements.lock", ROOT / "requirements-dev.lock",
                     "--installed" in sys.argv[1:])
    for p in found:
        print(p)
    print("LOCKS AGREE" if not found else f"{len(found)} mismatch(es)")
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main())
