"""C-2: hash chain, resume across restarts, rotation, syslog (RFC 5424) and HTTPS sink."""
import json
import logging
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from zap_mcp import audit


@pytest.fixture
def fresh_chain(monkeypatch):
    monkeypatch.setattr(audit, "_chain", audit.HashChain())
    handlers = list(audit.audit_log.handlers)
    yield
    for h in list(audit.audit_log.handlers):
        if h not in handlers:
            audit.audit_log.removeHandler(h)
            getattr(h, "stop", h.close)()


def _file(tmp_path, max_bytes=1 << 20, backups=5):
    h = audit.file_handler(tmp_path / "audit.log", max_bytes, backups)
    audit.audit_log.addHandler(h)
    audit.audit_log.setLevel(logging.INFO)
    return h


def test_chain_verifies_and_detects_tampering(tmp_path, fresh_chain):
    _file(tmp_path)
    for i in range(5):
        audit.emit({"tool": "zap_status", "user": "u", "client": "127.0.0.1", "ok": True, "i": i})
    lines = (tmp_path / "audit.log").read_text().splitlines()
    assert audit.verify_lines(lines)[:2] == (True, 5)
    recs = [json.loads(x) for x in lines]
    assert recs[0]["prev_hash"] == audit.GENESIS and recs[1]["prev_hash"] == recs[0]["hash"]
    edited = lines.copy()
    edited[2] = edited[2].replace('"ok":true', '"ok":false')
    assert audit.verify_lines(edited)[0] is False
    assert audit.verify_lines(lines[:2] + lines[3:])[0] is False      # deleted line
    assert audit.verify_lines([lines[1], lines[0]] + lines[2:])[0] is False  # reordered


def test_file_is_private(tmp_path, fresh_chain):
    import os
    _file(tmp_path)
    audit.emit({"event": "x"})
    if os.name == "posix":
        assert (os.stat(tmp_path / "audit.log").st_mode & 0o777) == 0o600


def test_chain_resumes_after_restart(tmp_path, fresh_chain, monkeypatch):
    h = _file(tmp_path)
    audit.emit({"event": "a"})
    audit.emit({"event": "b"})
    audit.audit_log.removeHandler(h)
    h.close()
    monkeypatch.setattr(audit, "_chain", audit.HashChain())   # new process
    audit.resume_chain(tmp_path / "audit.log")
    _file(tmp_path)
    audit.emit({"event": "c"})
    lines = (tmp_path / "audit.log").read_text().splitlines()
    assert audit.verify_lines(lines)[:2] == (True, 3)


def test_chain_continues_across_rotation(tmp_path, fresh_chain):
    _file(tmp_path, max_bytes=1500, backups=50)
    for i in range(40):
        audit.emit({"event": "filler", "i": i, "pad": "x" * 100})
    files = sorted(tmp_path.glob("audit.log.*"), key=lambda p: -int(p.suffix[1:]))
    lines = [ln for f in [*files, tmp_path / "audit.log"] for ln in f.read_text().splitlines()]
    assert len(files) > 2
    assert audit.verify_lines(lines)[:2] == (True, 40)


def test_syslog_tcp_forwarder_rfc5424(tmp_path, fresh_chain):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    got = []

    def accept():
        conn, _ = srv.accept()
        data = b""
        conn.settimeout(5)
        try:
            while data.count(b"<") < 2:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                data += chunk
        finally:
            conn.close()
        got.append(data)

    t = threading.Thread(target=accept, daemon=True)
    t.start()
    fwd = audit.SyslogForwarder("127.0.0.1", srv.getsockname()[1], protocol="tcp")
    audit.audit_log.addHandler(fwd)
    audit.audit_log.setLevel(logging.INFO)
    audit.emit({"tool": "zap_status", "ok": True})
    audit.emit({"event": "auth_denied"}, logging.WARNING)
    assert fwd.drain(5)
    t.join(5)
    frames = got[0].decode()
    first_len, rest = frames.split(" ", 1)
    msg1 = rest[: int(first_len)]
    assert msg1.startswith("<110>1 ")          # facility 13 (log audit) * 8 + info 6
    assert " zap-mcp " in msg1 and "zapmcp@32473" in msg1 and '"tool":"zap_status"' in msg1
    assert "<108>1 " in frames                  # warning severity 4


def test_plain_tcp_syslog_only_to_loopback():
    with pytest.raises(ValueError, match="loopback"):
        audit.SyslogForwarder("siem.example.com", 514, protocol="tcp")


def test_https_sink_requires_https_except_loopback(monkeypatch):
    with pytest.raises(ValueError):
        audit.HttpsJsonForwarder("http://siem.example.com/collect")
    monkeypatch.delenv("SINK_TOKEN", raising=False)
    with pytest.raises(ValueError, match="not set"):
        audit.HttpsJsonForwarder("https://siem.example.com/collect",
                                 token_env="SINK_TOKEN")  # noqa: S106 - env var name


def test_https_sink_posts_json(fresh_chain):
    received = []

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            received.append(json.loads(self.rfile.read(int(self.headers["content-length"]))))
            self.send_response(204)
            self.end_headers()

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    fwd = audit.HttpsJsonForwarder(f"http://127.0.0.1:{srv.server_port}/collect")
    audit.audit_log.addHandler(fwd)
    audit.audit_log.setLevel(logging.INFO)
    audit.emit({"tool": "get_alerts", "ok": True})
    assert fwd.drain(5)
    srv.shutdown()
    assert received[0]["tool"] == "get_alerts" and "hash" in received[0]


def test_forwarder_survives_logging_reconfiguration(tmp_path, fresh_chain):
    """Live-run regression: uvicorn's dictConfig() closes all handlers at start-up. The
    syslog forwarder must keep sending afterwards; only stop() ends it."""
    import logging.config

    import uvicorn.config

    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    got = []

    def accept():
        conn, _ = srv.accept()
        conn.settimeout(5)
        data = b""
        try:
            while b"after-reconfig" not in data:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                data += chunk
        finally:
            conn.close()
        got.append(data)

    t = threading.Thread(target=accept, daemon=True)
    t.start()
    fwd = audit.SyslogForwarder("127.0.0.1", srv.getsockname()[1], protocol="tcp")
    audit.audit_log.addHandler(fwd)
    audit.audit_log.setLevel(logging.INFO)
    audit.emit({"event": "before"})
    logging.config.dictConfig(uvicorn.config.LOGGING_CONFIG)   # what uvicorn.run() does
    assert fwd._thread.is_alive()
    audit.emit({"event": "after-reconfig"})
    assert fwd.drain(5)
    t.join(5)
    assert b"after-reconfig" in got[0]
    fwd.stop()
    assert not fwd._thread.is_alive()
