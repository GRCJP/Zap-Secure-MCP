"""Verify the zap-mcp audit log (hash chain + optional HMAC + external head).

Usage:
  python tools/verify_audit_chain.py <zap-mcp-audit.log> [options]

Options:
  --key-env NAME       HMAC key from this environment variable (repeatable)
  --key-file PATH      HMAC key from this file (repeatable)
  --require-mac        fail if records are not sealed with an HMAC
  --anchor SEQ:HASH    the last record before this log (when older files were archived),
                       e.g. taken from the SIEM; without it the log must start at seq 1
  --head PATH          head file written by the server (audit.head_file)
  --expect-head SEQ:HASH  newest seq/hash as recorded outside the host (e.g. the SIEM)

Reads <log>.N ... <log>.1, <log> (oldest first). Exit code 0 = intact.
Without a key, a full recompute by someone with write access to the file cannot be
detected; with the key (held in the secrets manager, not on the log host) it can.
Without --head/--expect-head, removal of the newest records cannot be detected.
"""
import argparse
import json
import os
import sys
from pathlib import Path

# Runnable from a checkout without installing the package.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from zap_mcp.audit import key_id_for, verify_lines  # noqa: E402


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Verify a zap-mcp audit log.")
    ap.add_argument("log")
    ap.add_argument("--key-env", action="append", default=[])
    ap.add_argument("--key-file", action="append", default=[])
    ap.add_argument("--require-mac", action="store_true")
    ap.add_argument("--anchor")
    ap.add_argument("--head")
    ap.add_argument("--expect-head")
    a = ap.parse_args(argv)
    keys: dict[str, bytes] = {}
    for name in a.key_env:
        val = os.environ.get(name, "")
        if not val:
            raise SystemExit(f"{name} is not set.")
        keys[key_id_for(val.encode())] = val.encode()
    for path in a.key_file:
        val = Path(path).read_text(encoding="utf-8").strip()
        keys[key_id_for(val.encode())] = val.encode()
    head = a.expect_head
    if a.head:
        h = json.loads(Path(a.head).read_text(encoding="utf-8"))
        head = f"{h['seq']}:{h['hash']}"
    base = Path(a.log)
    backups = [p for p in base.parent.glob(base.name + ".*") if p.suffix[1:].isdigit()]
    files = sorted(backups, key=lambda p: -int(p.suffix[1:])) + [base]
    lines = [ln for f in files for ln in f.read_text(encoding="utf-8").splitlines()]
    ok, n, msg = verify_lines(lines, keys=keys or None, require_mac=a.require_mac,
                              anchor=a.anchor, expect_head=head)
    print(f"{'OK' if ok else 'BROKEN'}: {n} chained records in {len(files)} file(s): {msg}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
