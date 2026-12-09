"""Round 6: persistent scan job queue and scan baselines (sqlite by default).

* Jobs survive a zap-mcp restart. A job is a request to run a scan through the SAME code
  path as the interactive tools (policy check, guard, forwarding gate, audit, ownership);
  the queue only decides WHEN. Concurrency limits: per user and global.
* ZAP cannot resume a half-finished scan; "resume" means a job that was running when
  zap-mcp or ZAP stopped is marked ``interrupted`` and, if it asked for it, re-queued.
* Baselines store only summary-safe fingerprints (rule id, risk, path template, keyed
  hash of the parameter name), never evidence, so a diff can be returned to the model in
  summary mode.
* Optional Postgres for several server replicas: set ``jobs.backend`` to ``postgres`` and
  install psycopg (not a default dependency). Without it, start-up refuses (fail closed).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import time
import uuid
from pathlib import Path

JOB_KINDS = ("spider", "ajax", "active", "full")
STATES = ("queued", "running", "finished", "failed", "cancelled", "interrupted")
TERMINAL = ("finished", "failed", "cancelled", "interrupted")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS jobs (
  id TEXT PRIMARY KEY, owner TEXT NOT NULL, user TEXT NOT NULL, kind TEXT NOT NULL,
  target TEXT NOT NULL, options TEXT NOT NULL, state TEXT NOT NULL,
  created REAL NOT NULL, started REAL, ended REAL, zap_scan_id TEXT, zap_instance TEXT,
  resume INTEGER NOT NULL DEFAULT 0, attempts INTEGER NOT NULL DEFAULT 0,
  result TEXT, error TEXT);
CREATE INDEX IF NOT EXISTS jobs_state ON jobs(state, created);
CREATE TABLE IF NOT EXISTS baselines (
  name TEXT PRIMARY KEY, owner TEXT NOT NULL, created REAL NOT NULL,
  fingerprints TEXT NOT NULL, counts TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
"""


class JobStore:
    def __init__(self, path: Path | None, max_running_global: int = 1,
                 max_running_per_user: int = 1, max_queued_per_user: int = 10):
        self.path = str(path) if path else ":memory:"
        self.max_global = max_running_global
        self.max_user = max_running_per_user
        self.max_queued_user = max_queued_per_user
        self._lock = threading.RLock()
        if path:
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            if not Path(path).exists():
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                os.close(fd)
        self._db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self._db.execute("PRAGMA journal_mode=WAL" if path else "PRAGMA journal_mode=MEMORY")
        self._db.executescript(_SCHEMA)
        self._fp_key = self._meta_key()

    def _meta_key(self) -> bytes:
        with self._lock:
            row = self._db.execute("SELECT v FROM meta WHERE k='fp_key'").fetchone()
            if row:
                return bytes.fromhex(row[0])
            key = secrets.token_bytes(32)
            self._db.execute("INSERT INTO meta(k, v) VALUES ('fp_key', ?)", (key.hex(),))
            return key

    # ------------------------------------------------------------------ jobs
    def enqueue(self, owner: str, user: str, kind: str, target: str, options: dict,
                resume: bool = False) -> dict:
        if kind not in JOB_KINDS:
            raise ValueError(f"kind must be one of {JOB_KINDS}.")
        with self._lock:
            n = self._db.execute("SELECT COUNT(*) FROM jobs WHERE owner=? AND state='queued'",
                                 (owner,)).fetchone()[0]
            if n >= self.max_queued_user:
                raise ValueError(f"You already have {n} queued jobs (limit "
                                 f"{self.max_queued_user}).")
            jid = uuid.uuid4().hex[:16]
            self._db.execute(
                "INSERT INTO jobs(id, owner, user, kind, target, options, state, created, resume)"
                " VALUES (?,?,?,?,?,?,?,?,?)",
                (jid, owner, user, kind, target, json.dumps(options, sort_keys=True), "queued",
                 time.time(), int(bool(resume))))
            return self.get(jid) or {}

    def get(self, jid: str) -> dict | None:
        with self._lock:
            cur = self._db.execute("SELECT * FROM jobs WHERE id=?", (jid,))
            row = cur.fetchone()
            return self._row(cur, row) if row else None

    @staticmethod
    def _row(cur, row) -> dict:
        d = {c[0]: v for c, v in zip(cur.description, row, strict=True)}
        d["options"] = json.loads(d["options"] or "{}")
        d["result"] = json.loads(d["result"]) if d.get("result") else None
        d["resume"] = bool(d["resume"])
        return d

    def list_jobs(self, owner: str | None = None, limit: int = 50) -> list[dict]:
        with self._lock:
            if owner is None:
                cur = self._db.execute("SELECT * FROM jobs ORDER BY created DESC LIMIT ?",
                                       (limit,))
            else:
                cur = self._db.execute("SELECT * FROM jobs WHERE owner=? ORDER BY created DESC"
                                       " LIMIT ?", (owner, limit))
            return [self._row(cur, r) for r in cur.fetchall()]

    def counts(self) -> dict:
        with self._lock:
            return {s: n for s, n in self._db.execute(
                "SELECT state, COUNT(*) FROM jobs GROUP BY state").fetchall()}

    def next_runnable(self) -> dict | None:
        """Oldest queued job allowed by the global and per-user limits."""
        with self._lock:
            running = self._db.execute(
                "SELECT owner, COUNT(*) FROM jobs WHERE state='running' GROUP BY owner").fetchall()
            total = sum(n for _, n in running)
            if total >= self.max_global:
                return None
            busy = {o for o, n in running if n >= self.max_user}
            cur = self._db.execute("SELECT * FROM jobs WHERE state='queued' ORDER BY created")
            for r in cur.fetchall():
                d = self._row(cur, r)
                if d["owner"] not in busy:
                    return d
            return None

    _SET_SQL = {  # fixed statements only (no SQL built from input)
        "zap_scan_id": "UPDATE jobs SET zap_scan_id=? WHERE id=?",
        "zap_instance": "UPDATE jobs SET zap_instance=? WHERE id=?",
        "error": "UPDATE jobs SET error=? WHERE id=?",
        "result": "UPDATE jobs SET result=? WHERE id=?",
    }

    def mark(self, jid: str, state: str, **fields) -> None:
        if state not in STATES:
            raise ValueError(state)
        with self._lock:
            self._db.execute("BEGIN")
            try:
                self._db.execute("UPDATE jobs SET state=? WHERE id=?", (state, jid))
                if state == "running" and "zap_scan_id" not in fields:
                    self._db.execute("UPDATE jobs SET started=?, attempts=attempts+1 WHERE id=?",
                                     (time.time(), jid))
                if state in TERMINAL:
                    self._db.execute("UPDATE jobs SET ended=? WHERE id=?", (time.time(), jid))
                for k, sql in self._SET_SQL.items():
                    if k in fields:
                        v = fields[k]
                        if k == "result":
                            v = json.dumps(v, sort_keys=True)
                        self._db.execute(sql, (v, jid))
                self._db.execute("COMMIT")
            except Exception:
                self._db.execute("ROLLBACK")
                raise

    def interrupt_stale(self, instance: str, max_attempts: int = 3) -> list[dict]:
        """Running jobs of another ZAP instance (or after a restart) -> interrupted;
        re-queued when they asked to resume and have attempts left."""
        out = []
        with self._lock:
            cur = self._db.execute("SELECT * FROM jobs WHERE state='running'")
            for r in cur.fetchall():
                d = self._row(cur, r)
                if d.get("zap_instance") == instance:
                    continue
                if d["resume"] and d["attempts"] < max_attempts:
                    self._db.execute("UPDATE jobs SET state='queued', zap_scan_id=NULL "
                                     "WHERE id=?", (d["id"],))
                    d["state"] = "queued"
                else:
                    self.mark(d["id"], "interrupted", error="zap_instance_changed")
                    d["state"] = "interrupted"
                out.append(d)
        return out

    # ------------------------------------------------------------------ baselines
    def fingerprint(self, row: dict) -> str:
        """Keyed, install-stable fingerprint of a summary alert row."""
        material = "|".join(str(row.get(k, "")) for k in
                            ("plugin_id", "risk", "url", "param_location", "param_name"))
        return hmac.new(self._fp_key, material.encode("utf-8"), hashlib.sha256).hexdigest()[:16]

    def save_baseline(self, name: str, owner: str, rows: list[dict]) -> dict:
        fps = sorted({self.fingerprint(r) for r in rows})
        counts: dict = {}
        for r in rows:
            counts[r.get("risk") or "Unknown"] = counts.get(r.get("risk") or "Unknown", 0) + 1
        with self._lock:
            if self._db.execute("SELECT 1 FROM baselines WHERE name=?", (name,)).fetchone():
                raise ValueError(f"Baseline {name} already exists; choose another name.")
            self._db.execute("INSERT INTO baselines VALUES (?,?,?,?,?)",
                             (name, owner, time.time(), json.dumps(fps), json.dumps(counts)))
        return {"name": name, "fingerprints": len(fps), "by_risk": counts}

    def baseline(self, name: str) -> dict | None:
        with self._lock:
            row = self._db.execute("SELECT name, owner, created, fingerprints, counts FROM "
                                   "baselines WHERE name=?", (name,)).fetchone()
        if not row:
            return None
        return {"name": row[0], "owner": row[1], "created": row[2],
                "fingerprints": json.loads(row[3]), "by_risk": json.loads(row[4])}

    def diff(self, name: str, rows: list[dict]) -> dict:
        base = self.baseline(name)
        if base is None:
            raise ValueError(f"No baseline named {name}.")
        old = set(base["fingerprints"])
        cur: dict = {}
        for r in rows:
            cur.setdefault(self.fingerprint(r), r)
        new_fps = [f for f in cur if f not in old]
        return {"baseline": name, "new": len(new_fps),
                "fixed": len(old - set(cur)), "unchanged": len(old & set(cur)),
                "new_findings": [cur[f] for f in sorted(new_fps)][:200]}
