"""Reconcile what reached the target with what zap-mcp audited (Sentinel R6-I6).

Inputs: the target-side request log (JSON lines with "method" and "path", e.g. the lab
logging proxy) and the zap-mcp audit log (JSON lines). Checks, and prints, that
  * every unsafe (non GET/HEAD/OPTIONS) method/path seen at the target has at least one
    write_request audit record for the same method and path;
  * write_seq values are contiguous (no gap) and "missing" records are reported;
  * unsafe requests at the target <= wire_factor x audited (sent + auth) records, where
    wire_factor (2, or 4 with an auth profile on the host) bounds ZAP's below-the-listener
    re-sends (redirects, re-login, 401 retries) - in total AND, round 6c (Sentinel
    I-6b-6), for every (method, path) on its own, so unaudited duplicates cannot hide
    behind other paths' headroom;
  * no request reached an excluded path (optional --exclude regex, repeatable).
Exit status 0 when every check holds, 1 otherwise. No request bodies are read.
Usage: python tools/reconcile_writes.py TARGET.jsonl AUDIT.log [--wire-factor 4]
       [--exclude REGEX ...]
"""
from __future__ import annotations

import argparse
import collections
import json
import re
import sys
from urllib.parse import urlsplit

SAFE = {"GET", "HEAD", "OPTIONS"}


def _jsonl(path: str) -> list[dict]:
    out = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line.startswith("{"):
                try:
                    out.append(json.loads(line))
                except ValueError:
                    continue
    return out


def _path(url_or_path: str) -> str:
    if "://" in url_or_path:
        return urlsplit(url_or_path).path or "/"
    return url_or_path.split("?", 1)[0].split("#", 1)[0] or "/"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("target")
    ap.add_argument("audit")
    ap.add_argument("--wire-factor", type=int, default=4)
    ap.add_argument("--exclude", action="append", default=[])
    a = ap.parse_args(argv)
    target = _jsonl(a.target)
    audit = [r for r in _jsonl(a.audit) if r.get("event") == "write_request"]
    unsafe = [r for r in target if str(r.get("method", "")).upper() not in SAFE]
    keys_t = collections.Counter((r["method"].upper(), _path(r.get("path", "/"))) for r in unsafe)
    real = [r for r in audit if r.get("kind") in ("sent", "auth", "dry")]
    missing = [r for r in audit if r.get("kind") == "missing"]
    keys_a = collections.Counter((str(r.get("method", "")).upper(), _path(str(r.get("url", ""))))
                                 for r in real)
    never = sorted(k for k in keys_t if k not in keys_a)
    seqs = sorted(int(r["write_seq"]) for r in audit if "write_seq" in r)
    span = [(int(r["write_seq"]), int(r.get("write_seq_last", r["write_seq"]))) for r in audit
            if "write_seq" in r]
    covered = sorted(x for lo, hi in span for x in range(lo, hi + 1))
    contiguous = covered == list(range(covered[0], covered[-1] + 1)) if covered else True
    sent = sum(1 for r in real if r.get("kind") in ("sent", "auth"))
    excluded = [r for r in target if any(re.search(x, str(r.get("path", ""))) for x in a.exclude)]
    by_kind = collections.Counter((r.get("method"), r.get("kind")) for r in audit)
    print(f"target requests {len(target)}; unsafe at target {len(unsafe)} "
          f"{dict(collections.Counter(r['method'].upper() for r in unsafe))}")
    print(f"write_request records {len(audit)} {dict(by_kind)}; missing-record events "
          f"{len(missing)}")
    print(f"write_seq contiguous {contiguous} (first {seqs[0] if seqs else None}, "
          f"last {covered[-1] if covered else None})")
    print(f"unsafe target (method, path) never audited: {never[:20]} ({len(never)})")
    ok_bound = len(unsafe) <= a.wire_factor * sent
    print(f"bound: unsafe_at_target {len(unsafe)} <= {a.wire_factor} x (sent+auth {sent}) = "
          f"{a.wire_factor * sent}: {ok_bound}")
    wire = collections.Counter((str(r.get("method", "")).upper(), _path(str(r.get("url", ""))))
                               for r in real if r.get("kind") in ("sent", "auth"))
    over = sorted((k, n, wire.get(k, 0)) for k, n in keys_t.items()
                  if n > a.wire_factor * wire.get(k, 0))
    ratios = [n / wire[k] for k, n in keys_t.items() if wire.get(k)]
    print(f"per-path bound: every (method, path) at target <= {a.wire_factor} x its own "
          f"sent+auth records: {not over} (max ratio "
          f"{max(ratios) if ratios else 0:.2f}; over: {over[:10]} ({len(over)}))")
    print(f"excluded paths reached {len(excluded)}")
    good = not never and contiguous and ok_bound and not over and not excluded and \
        not missing
    print("RECONCILED" if good else "NOT RECONCILED")
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())
