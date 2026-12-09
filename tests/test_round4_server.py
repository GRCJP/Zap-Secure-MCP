"""Round 4 server behaviour: annotations, ownership, watchdog, ZAP-side limits, rule
allow-list, report permissions, off-loop execution, context verification."""
import json
import os
import threading
import time

import pytest
from test_review_fixes import FakeTimer
from test_round2_zap import RecordingSession, _client
from test_server import HOST, FakeZap, _call, _settings, _tools

from zap_mcp import rules
from zap_mcp.server import TOOL_ROLES, build_mcp
from zap_mcp.state import StateStore
from zap_mcp.zap_client import ZapError

URL = f"https://{HOST}/"


def _with(settings, **over):
    return type(settings)(**{**settings.__dict__, **over})


def test_every_tool_has_annotations():
    tools = _tools(build_mcp(_settings_tmp(), zap=FakeZap()))
    ro = {n for n, t in tools.items() if t.annotations.readOnlyHint}
    assert ro == {"zap_status", "scan_status", "get_alerts",
                  # round 6 read-only tools
                  "scan_capabilities", "job_status", "list_jobs", "diff_baseline"}
    assert tools["start_active_scan"].annotations.destructiveHint is True
    assert tools["start_spider"].annotations.destructiveHint is True
    assert tools["start_active_scan"].annotations.openWorldHint is True
    assert all(t.annotations.destructiveHint is not None for t in tools.values())
    # Read-only tools are exactly the ones a viewer may call.
    assert ro == {n for n, r in TOOL_ROLES.items() if r == "viewer"}


def _settings_tmp():
    import tempfile
    from pathlib import Path
    return _settings(Path(tempfile.mkdtemp()))


def test_viewer_role_in_stdio_profile_is_read_only(tmp_path):
    mcp = build_mcp(_with(_settings(tmp_path), stdio_role="viewer"), zap=FakeZap())
    assert _call(mcp, "zap_status")["ok"] is True
    out = _call(mcp, "setup_context")
    assert out["ok"] is False and "scanner role" in out["error"]


def test_http_mode_without_identity_is_denied(tmp_path):
    mcp = build_mcp(_with(_settings(tmp_path), mode="http"), zap=FakeZap())
    out = _call(mcp, "zap_status")
    assert out["ok"] is False and "no role" in out["error"]


def test_scan_status_and_stop_only_for_own_scans(tmp_path):
    fake = FakeZap()
    mcp = build_mcp(_settings(tmp_path), zap=fake, timer_factory=FakeTimer)
    for kind in ("active", "spider"):
        out = _call(mcp, "scan_status", kind=kind, scan_id="7")
        assert out["ok"] is False and "not started by this server" in out["error"]
    assert "not started by this server" in _call(mcp, "stop_active_scan", scan_id="7")["error"]
    assert "has not started an AJAX" in _call(mcp, "scan_status", kind="ajax")["error"]
    assert not any(c == "stop" for c, _ in fake.calls)
    _call(mcp, "setup_context")
    sid = _call(mcp, "start_active_scan", target_url=URL)["result"]["scan_id"]
    st = _call(mcp, "scan_status", kind="active", scan_id=sid)["result"]
    assert st["started_by"] == "tester"


def test_stop_refuses_already_ended_scan(tmp_path):
    class Running(FakeZap):
        def active_status(self, sid):
            return 50
    store = StateStore(tmp_path / "state.json")
    mcp = build_mcp(_settings(tmp_path), zap=Running(), timer_factory=FakeTimer,
                    state_store=store)
    _call(mcp, "setup_context")
    sid = _call(mcp, "start_active_scan", target_url=URL)["result"]["scan_id"]
    assert _call(mcp, "stop_active_scan", scan_id=sid)["ok"] is True
    again = _call(mcp, "stop_active_scan", scan_id=sid)
    assert again["ok"] is False and "already ended" in again["error"]


class Clock(FakeZap):
    def __init__(self):
        super().__init__()
        self.running = True

    def active_status(self, sid):
        return 50 if self.running else 100

    def spider_status(self, sid):
        return 50 if self.running else 100


def test_state_survives_restart_and_watchdog_stops_overdue_scan(tmp_path):
    path = tmp_path / "state.json"
    fake = Clock()
    s = _settings(tmp_path)
    mcp = build_mcp(s, zap=fake, timer_factory=FakeTimer, state_store=StateStore(path))
    _call(mcp, "setup_context")
    sid = _call(mcp, "start_active_scan", target_url=URL)["result"]["scan_id"]
    if os.name == "posix":
        assert (os.stat(path).st_mode & 0o777) == 0o600
    # "Restart": a new server process with no timers, same state file.
    mcp2 = build_mcp(s, zap=fake, timer_factory=FakeTimer, state_store=StateStore(path))
    assert mcp2.zap_mcp_watchdog_tick() == []          # not overdue yet
    assert _call(mcp2, "scan_status", kind="active", scan_id=sid)["ok"] is True
    later = time.time() + s.max_active_scan_minutes * 60 + 1
    acts = mcp2.zap_mcp_watchdog_tick(now=later)
    assert acts and acts[0]["reason"] == "watchdog_overdue"
    assert ("stop", (sid,)) in fake.calls
    reread = StateStore(path)
    reread.instance = fake.global_vars["zmg.inst"]  # R5-L7: records are per ZAP instance
    assert reread.get("active", sid)["end_reason"] == "watchdog_overdue"
    # A second server also refuses a new scan while the first is running (one at a time).


def test_watchdog_marks_finished_and_gone_scans(tmp_path):
    fake = Clock()
    store = StateStore(tmp_path / "s.json")
    mcp = build_mcp(_settings(tmp_path), zap=fake, timer_factory=FakeTimer, state_store=store)
    _call(mcp, "setup_context")
    sid = _call(mcp, "start_spider", target_url=URL)["result"]["scan_id"]
    fake.running = False
    mcp.zap_mcp_watchdog_tick()
    assert store.get("spider", sid)["end_reason"] == "finished"

    class Gone(Clock):
        def active_status(self, sid):
            raise ZapError("ZAP error does_not_exist: Does Not Exist")
    store.record("active", "5", "x", URL, 1)
    gone = Gone()
    gone.global_vars = fake.global_vars  # same ZAP process (the fake's vars are per instance)
    build_mcp(_settings(tmp_path), zap=gone, state_store=store).zap_mcp_watchdog_tick(
        now=time.time() + 120)
    assert store.get("active", "5")["end_reason"] == "gone"


def test_zap_side_limits_and_rules_are_applied_before_scans(tmp_path):
    fake = FakeZap()
    s = _with(_settings(tmp_path), max_active_scan_minutes=10, scan_delay_ms=50)
    mcp = build_mcp(s, zap=fake, timer_factory=FakeTimer)
    ctx = _call(mcp, "setup_context")["result"]
    assert ctx["zap_limits"]["ascan_max_scan_minutes"] == 10
    out = _call(mcp, "start_active_scan", target_url=URL)["result"]
    assert out["rule_profile"] == "conservative"
    assert fake.rule_ids == rules.CONSERVATIVE
    limits = [a[0] for c, a in fake.calls if c == "limits"][-1]
    assert limits == {"ascan_max_scan_minutes": 10, "ascan_max_rule_minutes": 10,
                      "ascan_thread_per_host": 2, "ascan_delay_ms": 50,
                      "spider_max_minutes": 30, "spider_threads": 2, "ajax_max_minutes": 30}
    order = [c for c, _ in fake.calls if c in ("limits", "policy", "active")]
    assert order[-3:] == ["policy", "limits", "active"]


def test_zap_side_limits_can_be_disabled(tmp_path):
    fake = FakeZap()
    mcp = build_mcp(_with(_settings(tmp_path), zap_side_limits=False), zap=fake)
    _call(mcp, "setup_context")
    assert not any(c == "limits" for c, _ in fake.calls)


class LimitSession(RecordingSession):
    def __init__(self, ignore=None, enabled_extra=False, **kw):
        super().__init__(**kw)
        self.opts, self.ignore, self.extra = {}, ignore, enabled_extra
        self.enabled = {"40012": "true", "40018": "true"}

    def get(self, url, params=None, **kw):
        from urllib.parse import urlsplit

        from test_round2_zap import _Resp
        path = urlsplit(url).path
        params = dict(params or {})
        if "/action/setOption" in path:
            self.requests.append((path, params))
            name = path.split("setOption")[1].strip("/")
            if name != self.ignore:
                self.opts[name] = params["Integer"]
            return _Resp({"Result": "OK"})
        if "/view/option" in path:
            self.requests.append((path, params))
            name = path.split("/view/option")[1].strip("/")
            return _Resp({name: self.opts.get(name, "0")})
        if path.endswith("disableAllScanners/"):
            self.requests.append((path, params))
            self.enabled = {k: "false" for k in self.enabled}
            if self.extra:
                self.enabled["40018"] = "true"
            return _Resp({"Result": "OK"})
        if path.endswith("enableScanners/"):
            self.requests.append((path, params))
            for i in params["ids"].split(","):
                self.enabled[i] = "true"
            return _Resp({"Result": "OK"})
        if path.endswith("/ascan/view/scanners/"):
            self.requests.append((path, params))
            return _Resp({"scanners": [{"id": k, "enabled": v} for k, v in self.enabled.items()]})
        return super().get(url, params, **kw)


def test_client_apply_limits_sets_and_reads_back():
    s = LimitSession()
    out = _client(s).apply_limits({"ascan_max_scan_minutes": 10, "spider_max_minutes": 5,
                                   "ajax_max_minutes": 5, "ascan_thread_per_host": 2})
    assert out["ascan_max_scan_minutes"] == 10
    paths = [p for p, _ in s.requests]
    assert "/JSON/ascan/action/setOptionMaxScanDurationInMins/" in paths
    assert "/JSON/spider/action/setOptionMaxDuration/" in paths
    assert "/JSON/ajaxSpider/action/setOptionMaxDuration/" in paths
    with pytest.raises(ZapError, match="did not accept"):
        _client(LimitSession(ignore="ThreadPerHost")).apply_limits({"ascan_thread_per_host": 2})


def test_client_rule_allow_list():
    s = LimitSession()
    out = _client(s).ensure_scan_policy("p", "MEDIUM", "MEDIUM", rule_ids=(40012, 99999))
    assert out == {"enabled_rules": [40012], "missing_rules": [99999]}
    paths = [p for p, _ in s.requests]
    assert paths.index("/JSON/ascan/action/disableAllScanners/") < \
        paths.index("/JSON/ascan/action/enableScanners/")
    with pytest.raises(ZapError, match="outside the allow-list"):
        _client(LimitSession(enabled_extra=True)).ensure_scan_policy(
            "p", "MEDIUM", "MEDIUM", rule_ids=(40012,))


def test_report_folder_and_file_permissions(tmp_path):
    report_dir = tmp_path / "reports"
    mcp = build_mcp(_with(_settings(tmp_path), report_dir=report_dir), zap=FakeZap())
    _call(mcp, "setup_context")
    out = _call(mcp, "export_report", name="r1", fmt="json")
    assert out["ok"] is True, out
    if os.name == "posix":
        assert (os.stat(report_dir).st_mode & 0o777) == 0o700
        assert (os.stat(out["result"]["path"]).st_mode & 0o777) == 0o600


def test_tools_and_redaction_run_off_the_event_loop(tmp_path):
    seen = []

    class Where(FakeZap):
        def version(self):
            seen.append(threading.current_thread() is threading.main_thread())
            return "2.17.1"
    _call(build_mcp(_settings(tmp_path), zap=Where()), "zap_status")
    assert seen == [False]


def test_context_is_verified_in_zap_and_reused_after_restart(tmp_path):
    fake = FakeZap()
    store = StateStore(tmp_path / "s.json")
    out = _call(build_mcp(_settings(tmp_path), zap=fake, state_store=store), "setup_context")
    assert out["result"]["verified_in_zap"]["exclude"] == ["(?si)(?:.{2049}.*+|.*(?:/logout).*)"]
    again = _call(build_mcp(_settings(tmp_path), zap=fake, state_store=StateStore(
        tmp_path / "s.json")), "setup_context")
    assert again["result"]["reused"] is True

    class Tampered(FakeZap):
        def context_regexes(self, name):
            return {"include": [], "exclude": []}
    bad = _call(build_mcp(_settings(tmp_path), zap=Tampered()), "setup_context")
    assert bad["ok"] is False and "expected include/exclude" in bad["error"]


def test_audit_records_have_transport_and_client(tmp_path):
    import logging

    from zap_mcp.audit import audit_log
    lines = []

    class H(logging.Handler):
        def emit(self, r):
            lines.append(json.loads(r.getMessage()))
    h = H()
    audit_log.addHandler(h)
    audit_log.setLevel(logging.INFO)
    try:
        _call(build_mcp(_settings(tmp_path), zap=FakeZap()), "zap_status")
    finally:
        audit_log.removeHandler(h)
    rec = [x for x in lines if x.get("tool") == "zap_status"][0]
    assert rec["transport"] == "stdio" and rec["client"] == "stdio" and rec["user"] == "tester"
    assert rec["auth"] == "os-user" and len(rec["hash"]) == 64
