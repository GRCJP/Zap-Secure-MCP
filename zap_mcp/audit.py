"""Tamper-evident audit trail (vetting condition C-2; round 5: Sentinel H-4 / M-8).

Every record is one JSON line:

    seq       1, 2, 3, ... (no gaps; continues across restarts and rotated files)
    prev_hash hash of the previous record; record 1 has prev_hash = GENESIS ("0" * 64)
    hash      sha256(canonical JSON of the record without "hash"/"mac")
    key_id    fingerprint of the HMAC key (when one is configured)
    mac       HMAC-SHA256(key, hash)

What tools/verify_audit_chain.py detects:

* an edited, inserted, deleted or reordered line anywhere (hash / prev_hash / seq break);
* deleted lines at the START: the log must begin at seq 1 with GENESIS, or at an anchor
  ("SEQ:HASH") recorded when older files were archived;
* deleted lines at the END: compare with the head (--head FILE, written atomically after
  every record to audit.head_file, or the last seq/hash seen by the SIEM);
* a fully recomputed chain: only with the HMAC key (audit.hmac_key_source). The key comes
  from a secrets manager or the service environment, never sits next to the log, and the
  verifier is run with --require-mac. Without a key, the chain only shows that the file
  is internally consistent, and the verifier says "UNKEYED".
* a line with no chain fields at all is a failure, not something to skip.

Lines go to:

* a local RotatingFileHandler (0600 file, size-based rotation) whose write errors raise:
  emit() raises AuditWriteError and the tool call is refused (M-8), and optionally
* an RFC 5424 syslog collector over TLS (or plain TCP to loopback only), framed with
  RFC 6587 octet counting, and/or
* an HTTPS JSON sink (one POST per record).

Forwarding runs on a background thread with a bounded queue, so a slow collector never
blocks a tool call. If the queue fills, records are counted as dropped and reported on
stderr; the local file is still complete, and the collector can spot the gap from seq.

The chain makes tampering *detectable*. It does not make the log write-once: that needs
the central platform's retention lock (SIEM / immutable storage), the organisation's
control (H-6).
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import logging
import logging.handlers
import os
import queue
import socket
import ssl
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests

audit_log = logging.getLogger("zap_mcp.audit")
audit_log.propagate = False  # audit lines go only to the audit handlers
GENESIS = "0" * 64
_diag = logging.getLogger("zap_mcp")


class AuditWriteError(RuntimeError):
    """The local audit file could not be written: the action must not go ahead (M-8)."""


class AuditIntegrityError(RuntimeError):
    """The existing audit log's last record does not verify: refuse to extend it (H-4)."""


def _canonical(record: dict) -> str:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def record_hash(record: dict) -> str:
    body = {k: v for k, v in record.items() if k not in ("hash", "mac")}
    return hashlib.sha256(_canonical(body).encode("utf-8")).hexdigest()


def record_mac(key: bytes, digest: str) -> str:
    return hmac.new(key, digest.encode("ascii"), hashlib.sha256).hexdigest()


def key_id_for(key: bytes) -> str:
    """Short public fingerprint so a verifier can tell which key sealed a record."""
    return hashlib.sha256(b"zap-mcp-audit-key-id:" + key).hexdigest()[:12]


class HashChain:
    """seq + prev_hash + SHA-256 hash, plus an HMAC-SHA256 'mac' when a key is configured.

    The chain is anchored: record 1 has prev_hash = GENESIS. With a key, the mac is
    HMAC(key, hash); the key comes from a secrets manager and never sits next to the log,
    so someone who can edit the file but does not hold the key cannot recompute a valid
    chain. An external head (head_file, or the SIEM's last seq/hash) catches truncation.
    """

    def __init__(self, prev_hash: str = GENESIS, seq: int = 0, key: bytes | None = None):
        self.prev_hash = prev_hash
        self.seq = seq
        self.key = key
        self.key_id = key_id_for(key) if key else None
        self.head_file: Path | None = None
        self.lock = threading.Lock()

    def build(self, event: dict) -> dict:
        """Compute the next record WITHOUT advancing the chain (commit after the write)."""
        record: dict[str, Any] = {"ts": datetime.now(timezone.utc).isoformat(), **event}
        for reserved in ("seq", "prev_hash", "hash", "mac", "key_id"):
            record.pop(reserved, None)
        record["seq"] = self.seq + 1
        record["prev_hash"] = self.prev_hash
        if self.key_id:
            record["key_id"] = self.key_id
        record["hash"] = record_hash(record)
        if self.key:
            record["mac"] = record_mac(self.key, record["hash"])
        return record

    def commit(self, record: dict) -> None:
        self.seq = int(record["seq"])
        self.prev_hash = str(record["hash"])
        if self.head_file is not None:
            write_head(self.head_file, record)

    def seal(self, event: dict) -> str:
        record = self.build(event)
        self.commit(record)
        return _canonical(record)


_chain = HashChain()


def configure_chain(key: bytes | None = None, head_file: Path | None = None) -> None:
    """Server start-up: set the HMAC key and the external head file (both optional)."""
    with _chain.lock:
        _chain.key = key
        _chain.key_id = key_id_for(key) if key else None
        _chain.head_file = head_file


def write_head(path: Path, record: dict) -> None:
    """Atomically record the newest seq/hash/mac (put it on another host or share)."""
    head = {"seq": record["seq"], "hash": record["hash"], "mac": record.get("mac"),
            "key_id": record.get("key_id"), "ts": record.get("ts")}
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(head, fh)
    os.replace(tmp, path)


def emit(event: dict, level: int = logging.INFO) -> None:
    """Write one chained audit record to every audit handler.

    Raises AuditWriteError if the local file could not be written; the chain only advances
    after a successful write, so a failed write leaves no gap.
    """
    with _chain.lock:
        record = _chain.build(event)
        try:
            audit_log.log(level, _canonical(record))
        except Exception as exc:  # noqa: BLE001 - any write failure must stop the action
            raise AuditWriteError(f"audit write failed ({type(exc).__name__})") from None
        _chain.commit(record)


def resume_chain(path: Path) -> None:
    """Continue the chain from the last record of an existing log, after verifying it.

    The last record must hash correctly (and carry a valid mac when a key is configured);
    otherwise the log was edited and the server refuses to extend it.
    """
    for candidate in (path, path.with_name(path.name + ".1")):
        last = _last_record(candidate)
        if last is None:
            continue
        with _chain.lock:
            if record_hash(last) != last.get("hash"):
                raise AuditIntegrityError(f"{candidate}: the last audit record does not match "
                                          "its hash. Investigate before restarting.")
            if _chain.key is not None and last.get("key_id") == _chain.key_id and \
                    not hmac.compare_digest(str(last.get("mac", "")),
                                            record_mac(_chain.key, last["hash"])):
                raise AuditIntegrityError(f"{candidate}: the last audit record's mac is "
                                          "invalid. Investigate before restarting.")
            _chain.prev_hash = str(last["hash"])
            _chain.seq = int(last.get("seq", 0))
        return


def check_head(path: Path, head_file: Path) -> None:
    """Start-up: the log's last record must be the one the head file recorded (catches
    truncation of the newest records while the server was down)."""
    if not head_file.exists():
        return
    try:
        head = json.loads(head_file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise AuditIntegrityError(f"{head_file}: the audit head file is unreadable.") from None
    last = _last_record(path)
    if last is None:
        raise AuditIntegrityError(f"{path} is empty or missing but {head_file} records seq "
                                  f"{head.get('seq')}. Investigate before restarting.")
    if int(last.get("seq", -1)) != int(head.get("seq", -2)) or \
            last.get("hash") != head.get("hash"):
        raise AuditIntegrityError(f"{path}: the last record (seq {last.get('seq')}) does not "
                                  f"match the head file (seq {head.get('seq')}). Records "
                                  "were removed or added. Investigate before restarting.")


def _last_record(path: Path) -> dict | None:
    try:
        with open(path, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            fh.seek(max(0, size - 65536))
            lines = [ln for ln in fh.read().splitlines() if ln.strip()]
    except OSError:
        return None
    for raw in reversed(lines):
        try:
            rec = json.loads(raw)
        except ValueError:
            continue
        if isinstance(rec, dict) and "hash" in rec:
            return rec
    return None


def _parse_ref(ref) -> tuple[int, str] | None:
    if ref is None:
        return None
    if isinstance(ref, dict):
        return int(ref["seq"]), str(ref["hash"])
    seq, _, digest = str(ref).partition(":")
    return int(seq), digest


def verify_lines(lines, keys: dict[str, bytes] | None = None, require_mac: bool = False,
                 anchor=None, expect_head=None) -> tuple[bool, int, str]:
    """Check audit lines (oldest first). Returns (ok, records, message).

    * every line must be a chained record (an un-chained line is an insertion);
    * the first record is the genesis record (seq 1, prev_hash GENESIS), unless an
      anchor "SEQ:HASH" (the last record before these lines, e.g. from the SIEM) is given;
    * hashes, prev_hash links and seq numbers must be continuous;
    * with keys {key_id: key}, every record must carry a valid mac (a recomputed chain
      without the key fails); require_mac fails unkeyed logs;
    * expect_head "SEQ:HASH" (head_file or the SIEM's newest record) catches truncation
      of the newest records.
    """
    anchor_ref = _parse_ref(anchor)
    head_ref = _parse_ref(expect_head)
    prev = anchor_ref[1] if anchor_ref else GENESIS
    seq = anchor_ref[0] if anchor_ref else 0
    n, macs = 0, 0
    by_seq: dict[int, str] = {}
    for i, raw in enumerate(lines, 1):
        raw = raw.strip()
        if not raw:
            continue
        try:
            rec = json.loads(raw)
        except ValueError:
            return False, n, f"line {i}: not JSON (inserted or damaged line)"
        if not isinstance(rec, dict) or "hash" not in rec:
            return False, n, f"line {i}: record is not chained (inserted line)"
        where = f"line {i} (seq {rec.get('seq')})"
        if record_hash(rec) != rec["hash"]:
            return False, n, f"{where}: hash does not match content"
        if rec.get("seq") != seq + 1:
            if n == 0 and anchor_ref is None:
                return False, n, (f"{where}: the log does not start at the genesis record "
                                  "(seq 1). Records were removed from the start, or a rotated "
                                  "file is missing; pass the SIEM's anchor (SEQ:HASH).")
            return False, n, f"{where}: sequence jumps from {seq} to {rec.get('seq')}"
        if rec.get("prev_hash") != prev:
            return False, n, f"{where}: prev_hash breaks the chain"
        if keys is not None or require_mac:
            kid = rec.get("key_id")
            if "mac" not in rec or not kid:
                return False, n, f"{where}: no mac (unkeyed or recomputed record)"
            if keys is not None:
                key = keys.get(kid)
                if key is None:
                    return False, n, f"{where}: sealed with unknown key {kid}"
                if not hmac.compare_digest(str(rec["mac"]), record_mac(key, rec["hash"])):
                    return False, n, f"{where}: mac is invalid (record forged or recomputed)"
                macs += 1
        prev, seq, n = rec["hash"], rec["seq"], n + 1
        by_seq[seq] = prev
    if n == 0:
        return False, 0, "no audit records"
    if head_ref is not None:
        hseq, hhash = head_ref
        if hseq > seq:
            return False, n, (f"log ends at seq {seq} but the external head is seq {hseq}: "
                              "records were removed from the end")
        if by_seq.get(hseq) != hhash:
            return False, n, f"record seq {hseq} does not match the external head"
    detail = (f"mac verified on {macs} records" if macs else
              "UNKEYED: a full recompute by someone with file access is not detectable "
              "without the HMAC key or an external head")
    return True, n, f"chain intact; {detail}" + ("; head matches" if head_ref else "")


# --------------------------------------------------------------------------- handlers
class _StrictFileHandler(logging.handlers.RotatingFileHandler):
    """logging swallows write errors by default; the audit file must not (M-8)."""

    def handleError(self, record: logging.LogRecord) -> None:  # noqa: N802 - logging API
        raise AuditWriteError("audit file write failed")


def secure_file(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    os.close(fd)
    if os.name == "posix":
        os.chmod(path, 0o600)


def file_handler(path: Path, max_bytes: int, backups: int) -> logging.Handler:
    secure_file(path)
    handler = _StrictFileHandler(path, maxBytes=max_bytes, backupCount=backups,
                                 encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(message)s"))
    return handler


def _is_loopback(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


# A forwarder that has not delivered for this long counts as failing (R5-L5).
FORWARD_GRACE_S = 60.0


def forwarding_health() -> list[dict]:
    """Health of every central forwarder attached to the audit logger."""
    return [h.health() for h in audit_log.handlers if isinstance(h, _QueueForwarder)]


class _QueueForwarder(logging.Handler):
    """Base: queue the line, send it from a daemon thread, retry with backoff."""

    name_for_log = "forwarder"

    def __init__(self, max_queue: int = 10000):
        super().__init__()
        self.q: queue.Queue[tuple[int, str] | None] = queue.Queue(max_queue)
        self.dropped = 0
        self.sent = 0
        self.enqueued = 0
        # R5-L5: visible forwarding health (zap_status, audit records, fail-closed option)
        self.failures = 0
        self.failing_since: float | None = None
        self.last_error = ""
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True,
                                        name=f"zap-mcp-{self.name_for_log}")
        self._thread.start()

    def emit(self, record: logging.LogRecord) -> None:
        try:
            self.q.put_nowait((record.levelno, record.getMessage()))
            self.enqueued += 1
        except queue.Full:
            self.dropped += 1
            print(f"zap-mcp: {self.name_for_log} queue full; {self.dropped} record(s) not "
                  "forwarded (still in the local log)", file=sys.stderr)

    def _run(self) -> None:
        backoff = 1.0
        pending: tuple[int, str] | None = None
        while not self._stop.is_set():
            if pending is None:
                try:
                    pending = self.q.get(timeout=0.5)
                except queue.Empty:
                    continue
                if pending is None:
                    return
            try:
                self.send(*pending)
                self.sent += 1
                pending, backoff = None, 1.0
                self.failing_since = None
            except Exception as exc:  # noqa: BLE001 - keep forwarding alive, report the type
                self.failures += 1
                self.last_error = type(exc).__name__
                if self.failing_since is None:
                    self.failing_since = time.monotonic()
                print(f"zap-mcp: {self.name_for_log} send failed ({type(exc).__name__}); "
                      f"retrying in {backoff:.0f}s", file=sys.stderr)
                self._reset()
                self._stop.wait(backoff)
                backoff = min(backoff * 2, 60.0)

    def health(self, grace_s: float = FORWARD_GRACE_S) -> dict:
        failing_for = (time.monotonic() - self.failing_since) if self.failing_since else 0.0
        # ok turns false at the first failed delivery (visible at once); blocking only after
        # grace_s of continuous failure, so a short collector blip does not stop the team.
        return {"forwarder": self.name_for_log, "ok": self.failing_since is None,
                "blocking": self.failing_since is not None and failing_for >= grace_s,
                "failing_for_s": round(failing_for, 1),
                "queued": self.q.qsize(), "sent": self.sent, "dropped": self.dropped,
                "failures": self.failures, "last_error": self.last_error}

    def drain(self, timeout: float = 5.0) -> bool:
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if self.sent >= self.enqueued:
                return True
            time.sleep(0.05)
        return self.sent >= self.enqueued

    def close(self) -> None:
        # logging.config.dictConfig() (uvicorn calls it at start-up) closes every existing
        # handler. Found in the live run: that used to stop the forwarder thread, so nothing
        # reached the collector after start-up. close() therefore only flushes; the thread
        # keeps running until stop() (server shutdown) or interpreter exit (daemon thread).
        self.drain(1.0)
        super().close()

    def stop(self, timeout: float = 3.0) -> None:
        """Flush what is queued (up to timeout), then end the sender thread."""
        self.drain(timeout)
        self._stop.set()
        self._thread.join(timeout=2.0)
        super().close()

    def send(self, levelno: int, line: str) -> None:  # pragma: no cover - abstract
        raise NotImplementedError

    def _reset(self) -> None:
        pass


class SyslogForwarder(_QueueForwarder):
    """RFC 5424 messages over TLS (RFC 5425) or TCP, octet-counted (RFC 6587)."""

    name_for_log = "syslog"

    def __init__(self, host: str, port: int, protocol: str = "tls", ca_file: str | None = None,
                 app_name: str = "zap-mcp", facility: int = 13, hostname: str | None = None,
                 client_cert: str | None = None, client_key: str | None = None):
        if protocol not in ("tls", "tcp"):
            raise ValueError("syslog protocol must be 'tls' or 'tcp'.")
        if protocol == "tcp" and not _is_loopback(host):
            raise ValueError("Plain-TCP syslog is allowed only to a loopback relay; use tls.")
        self.host, self.port, self.protocol = host, int(port), protocol
        self.app_name, self.facility = app_name, int(facility)
        self.hostname = hostname or socket.gethostname()
        self._ctx: ssl.SSLContext | None = None
        if protocol == "tls":
            self._ctx = ssl.create_default_context(cafile=ca_file)
            self._ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            if client_cert:
                self._ctx.load_cert_chain(client_cert, client_key)
        self._sock: socket.socket | None = None
        super().__init__()

    def format_5424(self, levelno: int, line: str) -> bytes:
        severity = 4 if levelno >= logging.WARNING else 6
        pri = self.facility * 8 + severity
        ts = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        try:
            rec = json.loads(line)
            msgid = str(rec.get("event") or rec.get("tool") or "audit")[:32]
            sd = f'[zapmcp@32473 seq="{rec.get("seq")}" hash="{rec.get("hash")}"]'
        except ValueError:
            msgid, sd = "audit", "-"
        msg = f"<{pri}>1 {ts} {self.hostname} {self.app_name} {os.getpid()} {msgid} {sd} {line}"
        data = msg.encode("utf-8")
        return str(len(data)).encode("ascii") + b" " + data

    def _connect(self) -> socket.socket:
        raw = socket.create_connection((self.host, self.port), timeout=10)
        if self._ctx is not None:
            return self._ctx.wrap_socket(raw, server_hostname=self.host)
        return raw

    def send(self, levelno: int, line: str) -> None:
        if self._sock is None:
            self._sock = self._connect()
        self._sock.sendall(self.format_5424(levelno, line))

    def _reset(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
        self._sock = None


class HttpsJsonForwarder(_QueueForwarder):
    """POST each record as JSON to a collector (Splunk HEC-style or any HTTPS endpoint)."""

    name_for_log = "https-sink"

    def __init__(self, url: str, token_env: str | None = None, ca_file: str | None = None,
                 timeout: float = 10.0):
        from urllib.parse import urlsplit

        parts = urlsplit(url)
        if parts.scheme != "https" and not (parts.scheme == "http"
                                            and _is_loopback(parts.hostname or "")):
            raise ValueError("audit https_sink url must be https (http only to loopback).")
        self.url, self.timeout = url, timeout
        self._session = requests.Session()
        self._session.trust_env = False
        self._session.verify = ca_file or True
        if token_env:
            token = os.environ.get(token_env, "")
            if not token:
                raise ValueError(f"audit https_sink token_env {token_env} is not set.")
            self._session.headers["Authorization"] = f"Bearer {token}"
        super().__init__()

    def send(self, levelno: int, line: str) -> None:
        r = self._session.post(self.url, data=line.encode("utf-8"), timeout=self.timeout,
                               headers={"Content-Type": "application/json"},
                               allow_redirects=False)
        if r.status_code >= 300:
            raise RuntimeError(f"sink returned HTTP {r.status_code}")
