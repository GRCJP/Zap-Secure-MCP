"""Persisted scan ownership and deadlines (vetting conditions C-4, C-8 / F-4, F-13).

The file records every spider/AJAX/active scan this server started, who started it
(owner id + display name), when, and when it must end. It lets the server:
* refuse scan_status / stop_active_scan / get_alerts(scan_id) for scans the caller did
  not start (unless the caller has the admin role), and
* stop overdue scans after a restart (the watchdog), because deadlines survive the
  process. ZAP's own maxScanDuration options are the second, ZAP-side cap.

Round 5 (Sentinel M-7): several processes may share one state file (two stdio client
sessions, or a restart overlapping a live process). Every change takes an exclusive
OS file lock on <state>.lock, re-reads the file, applies the change and writes it back
atomically (temp file + rename, 0600), so no process overwrites another's records.
"""
from __future__ import annotations

import contextlib
import json
import os
import sys
import threading
import time
from collections.abc import Iterator
from pathlib import Path

if sys.platform == "win32":  # pragma: no cover - exercised on Windows only
    import msvcrt

    def _lock(fh) -> None:
        fh.seek(0)
        msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)

    def _unlock(fh) -> None:
        fh.seek(0)
        msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
else:
    import fcntl

    def _lock(fh) -> None:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)

    def _unlock(fh) -> None:
        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)

KEEP_FINISHED = 200


class StateStore:
    def __init__(self, path: Path | None):
        self.path = path
        self.lock = threading.RLock()
        self.data: dict = {"version": 2, "scans": {}, "context": None}
        # Sentinel R5-L7: ZAP restarts its scan ids at 0, so records are keyed by the ZAP
        # instance id (set by the server from a ZAP global variable) plus the scan id.
        self.instance: str = ""
        if path is not None:
            with self._locked():
                pass  # load (and quarantine a corrupt file) once at start-up

    # ------------------------------------------------------------------ file access
    def _read(self) -> None:
        if self.path is None or not self.path.exists():
            return
        try:
            loaded = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict) and isinstance(loaded.get("scans"), dict):
                self.data = {"version": 2, "context": loaded.get("context"),
                             "scans": loaded["scans"],
                             "owners_seen": list(loaded.get("owners_seen") or [])}
        except (OSError, ValueError):
            bad = self.path.with_name(self.path.name + f".corrupt-{int(time.time())}")
            self.path.replace(bad)
            self.data = {"version": 2, "scans": {}, "context": None}

    def _write(self) -> None:
        if self.path is None:
            return
        tmp = self.path.with_name(f"{self.path.name}.{os.getpid()}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(self.data, fh, indent=1, sort_keys=True)
        os.replace(tmp, self.path)

    @contextlib.contextmanager
    def _locked(self, write: bool = False) -> Iterator[None]:
        """Thread lock + OS file lock; re-read before, write back after (if write)."""
        with self.lock:
            if self.path is None:
                yield
                return
            self.path.parent.mkdir(parents=True, exist_ok=True)
            lock_path = self.path.with_name(self.path.name + ".lock")
            fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
            with os.fdopen(fd, "r+b") as fh:
                _lock(fh)
                try:
                    self._read()
                    yield
                    if write:
                        self._write()
                finally:
                    _unlock(fh)

    # ------------------------------------------------------------------ records
    @staticmethod
    def key_for(instance: str, kind: str, scan_id: str) -> str:
        return f"{instance}|{kind}:{scan_id}" if instance else f"{kind}:{scan_id}"

    def key(self, kind: str, scan_id: str) -> str:
        return self.key_for(self.instance, kind, scan_id)

    def record(self, kind: str, scan_id: str, user: str, target: str, max_minutes: int,
               owner: str | None = None) -> dict:
        now = time.time()
        entry = {"kind": kind, "scan_id": scan_id, "user": user, "owner": owner or user,
                 "target": target, "started_at": now, "deadline": now + max_minutes * 60,
                 "max_minutes": max_minutes, "ended_at": None, "end_reason": None,
                 "pid": os.getpid(), "zap_instance": self.instance}
        with self._locked(write=True):
            self.data["scans"][self.key(kind, scan_id)] = entry
            seen = self.data.setdefault("owners_seen", [])
            if entry["owner"] not in seen:  # never pruned: who has scanned this ZAP session
                seen.append(entry["owner"])
            done = sorted((k for k, v in self.data["scans"].items() if v.get("ended_at")),
                          key=lambda k: self.data["scans"][k]["ended_at"])
            for k in done[:-KEEP_FINISHED]:
                del self.data["scans"][k]
        return dict(entry)

    def get(self, kind: str, scan_id: str) -> dict | None:
        with self._locked():
            e = self.data["scans"].get(self.key(kind, scan_id))
            return dict(e) if e else None

    def end(self, kind: str, scan_id: str, reason: str) -> None:
        with self._locked(write=True):
            e = self.data["scans"].get(self.key(kind, scan_id))
            if e and not e.get("ended_at"):
                e["ended_at"], e["end_reason"] = time.time(), reason

    def end_entry(self, entry: dict, reason: str) -> None:
        """End a record by its own instance (used for records of another ZAP instance)."""
        k = self.key_for(entry.get("zap_instance", ""), entry["kind"], entry["scan_id"])
        with self._locked(write=True):
            e = self.data["scans"].get(k)
            if e and not e.get("ended_at"):
                e["ended_at"], e["end_reason"] = time.time(), reason

    def running(self) -> list[dict]:
        with self._locked():
            return [dict(v) for v in self.data["scans"].values() if not v.get("ended_at")]

    def latest(self, kind: str | None = None) -> dict | None:
        """Newest record of one kind, or of any kind when kind is None."""
        with self._locked():
            entries = [v for v in self.data["scans"].values()
                       if (kind is None or v["kind"] == kind)
                       and v.get("zap_instance", "") == self.instance]
            return dict(max(entries, key=lambda v: v["started_at"])) if entries else None

    def owners(self) -> set[str]:
        """Every owner that started a scan recorded here (H-2: session-wide reads)."""
        with self._locked():
            seen = set(self.data.get("owners_seen", []))
            return seen | {v.get("owner") or v.get("user") for v in self.data["scans"].values()}

    def set_context(self, info: dict | None) -> None:
        with self._locked(write=True):
            self.data["context"] = info

    def context(self) -> dict | None:
        with self._locked():
            return self.data.get("context")
