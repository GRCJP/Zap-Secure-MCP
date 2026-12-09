"""Round 2: dedicated scan policy, no global ZAP option changes, server-side timers,
and scoped report generation via the reports add-on."""
import json
from urllib.parse import urlsplit

import pytest
from _r5 import with_real_target
from test_review_fixes import FakeTimer, audit_lines  # noqa: F401  (fixture)
from test_server import API_KEY, HOST, FakeZap, _call, _settings

from zap_mcp import config as config_mod
from zap_mcp.auth import hash_token
from zap_mcp.server import REPORT_FORMATS, build_mcp
from zap_mcp.zap_client import ZapClient


class _Resp:
    def __init__(self, body):
        self.status_code, self._body, self.encoding = 200, json.dumps(body).encode(), "utf-8"

    def iter_content(self, chunk_size):
        yield self._body

    def close(self):
        pass


class RecordingSession:
    """Answers like ZAP for the endpoints the client uses and records every request."""

    def __init__(self, policies=()):
        self.headers, self.trust_env, self.requests = {}, True, []
        self.policies = list(policies)

    def get(self, url, params=None, **kw):
        path = urlsplit(url).path
        self.requests.append((path, dict(params or {})))
        if path.endswith("/scanPolicyNames/"):
            return _Resp({"scanPolicyNames": self.policies})
        if path.endswith("/ascan/view/scanners/"):
            return _Resp({"scanners": [{"id": "40012"}, {"id": "40018"}]})
        if path.endswith("/ascan/action/scan/"):
            return _Resp({"scan": "3"})
        if path.endswith("/reports/action/generate/"):
            return _Resp({"generate": params["reportDir"] + "/report.json"})
        return _Resp({"Result": "OK"})


def _client(session):
    return ZapClient("http://127.0.0.1:8080", "K", session=session)


# ---- scan policy ----------------------------------------------------------------------

def test_new_policy_is_created_and_only_that_policy_is_tuned():
    s = RecordingSession(policies=["Default Policy"])
    _client(s).ensure_scan_policy("zap-mcp-Staging", "MEDIUM", "MEDIUM")
    paths = [p for p, _ in s.requests]
    assert "/JSON/ascan/action/addScanPolicy/" in paths
    assert "/JSON/ascan/action/updateScanPolicy/" not in paths
    add = dict(s.requests)["/JSON/ascan/action/addScanPolicy/"]
    assert add == {"scanPolicyName": "zap-mcp-Staging", "attackStrength": "MEDIUM",
                   "alertThreshold": "MEDIUM"}
    tuned = [(p, q) for p, q in s.requests if "setScanner" in p or p.endswith("/scanners/")]
    # list scanners + 2 calls per scanner + read-back after the rule allow-list (round 4)
    assert len(tuned) == 1 + 2 * 2 + 1
    assert all(q.get("scanPolicyName") == "zap-mcp-Staging" for _, q in tuned)


def test_existing_policy_is_updated_not_recreated():
    s = RecordingSession(policies=["Default Policy", "zap-mcp-Staging"])
    _client(s).ensure_scan_policy("zap-mcp-Staging", "MEDIUM", "MEDIUM")
    paths = [p for p, _ in s.requests]
    assert "/JSON/ascan/action/updateScanPolicy/" in paths
    assert "/JSON/ascan/action/addScanPolicy/" not in paths


def test_client_never_touches_default_policy_or_global_options():
    # Policy setup and scan start never change global options. Round 4 sets ZAP-side
    # limits deliberately, through ZapClient.apply_limits only (test_round4_zap_limits).
    s = RecordingSession()
    c = _client(s)
    c.ensure_scan_policy("zap-mcp-Staging", "MEDIUM", "MEDIUM")
    c.active_scan(f"https://{HOST}/", "1", "zap-mcp-Staging")
    for path, params in s.requests:
        assert "setOption" not in path, path                      # global ZAP options
        if "ascan/action" in path and path != "/JSON/ascan/action/scan/":
            assert params.get("scanPolicyName") == "zap-mcp-Staging", path
    assert not any(hasattr(ZapClient, m) for m in (
        "set_active_levels", "set_active_max_minutes", "set_spider_max_minutes",
        "set_ajax_max_minutes"))


def test_active_scan_passes_scan_policy_name():
    s = RecordingSession()
    _client(s).active_scan(f"https://{HOST}/", "1", "zap-mcp-Staging")
    path, params = s.requests[-1]
    assert path == "/JSON/ascan/action/scan/"
    assert params == {"url": f"https://{HOST}/", "recurse": "true", "inScopeOnly": "true",
                      "contextId": "1", "scanPolicyName": "zap-mcp-Staging"}


def test_server_uses_configured_policy(tmp_path):
    fake = FakeZap()
    settings = _settings(tmp_path)
    settings = type(settings)(**{**settings.__dict__, "scan_policy_name": "zap-mcp-custom"})
    mcp = build_mcp(settings, zap=fake, timer_factory=FakeTimer)
    _call(mcp, "setup_context")
    out = _call(mcp, "start_active_scan", target_url=f"https://{HOST}/")
    assert out["result"]["scan_policy"] == "zap-mcp-custom"
    assert ("policy", ("zap-mcp-custom", "MEDIUM", "MEDIUM")) in fake.calls
    assert ("active", (f"https://{HOST}/", "zap-mcp-custom")) in fake.calls


def _cfg(tmp_path, **over):
    cfg = {"allowed_hosts": [HOST], "report_dir": str(tmp_path),
           "user_token_hashes": {"alice": hash_token("t")},
           "legacy_static_tokens": True, **over}
    cfg = with_real_target(cfg)
    p = tmp_path / "config.json"
    p.write_text(json.dumps(cfg), encoding="utf-8")
    return str(p)


def test_policy_name_defaults_from_context(tmp_path, monkeypatch, no_policy_gate):
    monkeypatch.setenv("ZAP_API_KEY", "k")
    s = config_mod.load_settings(_cfg(tmp_path, context_name="Staging2"))
    assert s.scan_policy_name == "zap-mcp-Staging2"


@pytest.mark.parametrize("bad", ["Default Policy", "default policy", "a/b", 'x"y', "a:b", ""])
def test_unsafe_policy_names_refused(tmp_path, monkeypatch, bad):
    monkeypatch.setenv("ZAP_API_KEY", "k")
    with pytest.raises(SystemExit):
        config_mod.load_settings(_cfg(tmp_path, scan_policy_name=bad))


# ---- server-side timers for spiders (ZAP's duration options are global) --------------

class RunningSpiders(FakeZap):
    def __init__(self):
        super().__init__()
        self.spider_progress, self.ajax = 10, "running"

    def spider_status(self, sid):
        return self.spider_progress

    def ajax_status(self):
        return self.ajax


def test_spider_auto_stops_on_server_timer(tmp_path, audit_lines):  # noqa: F811
    FakeTimer.created.clear()
    fake = RunningSpiders()
    mcp = build_mcp(_settings(tmp_path), zap=fake, timer_factory=FakeTimer)
    _call(mcp, "setup_context")
    out = _call(mcp, "start_spider", target_url=f"https://{HOST}/")
    assert out["result"]["max_minutes"] == 30
    timer = FakeTimer.created[-1]
    assert timer.interval == 30 * 60
    timer.fire()
    assert ("stop_spider", ("10",)) in fake.calls
    assert any(e.get("event") == "auto_stop" and e["kind"] == "spider" for e in audit_lines)


def test_ajax_spider_auto_stops_on_server_timer(tmp_path):
    FakeTimer.created.clear()
    fake = RunningSpiders()
    fake.ajax = "stopped"
    mcp = build_mcp(_settings(tmp_path), zap=fake, timer_factory=FakeTimer)
    _call(mcp, "setup_context")
    assert _call(mcp, "start_spider", target_url=f"https://{HOST}/", ajax=True)["ok"] is True
    fake.ajax = "running"
    FakeTimer.created[-1].fire()
    assert ("stop_ajax", ()) in fake.calls


def test_finished_spider_is_not_stopped(tmp_path):
    FakeTimer.created.clear()
    fake = RunningSpiders()
    mcp = build_mcp(_settings(tmp_path), zap=fake, timer_factory=FakeTimer)
    _call(mcp, "setup_context")
    _call(mcp, "start_spider", target_url=f"https://{HOST}/")
    fake.spider_progress = 100
    FakeTimer.created[-1].fire()
    assert not any(c[0] == "stop_spider" for c in fake.calls)


# ---- report generation ----------------------------------------------------------------

def test_generate_report_client_params():
    s = RecordingSession()
    _client(s).generate_report(template="traditional-html", title="t",
                               sites=f"https://{HOST}", contexts="Staging",
                               report_dir="/r/.zap-mcp-staging/x", file_name="report")
    path, params = s.requests[-1]
    assert path == "/JSON/reports/action/generate/"
    assert params == {"title": "t", "template": "traditional-html", "sites": f"https://{HOST}",
                      "contexts": "Staging", "reportDir": "/r/.zap-mcp-staging/x",
                      "reportFileName": "report", "display": "false"}


@pytest.mark.parametrize("fmt", sorted(REPORT_FORMATS))
def test_export_is_scoped_redacted_and_staging_is_cleaned(tmp_path, fmt):
    fake = FakeZap()
    fake.report_body = ("<td>Set-Cookie : JSESSIONID = S3CRET; Path=/</td>"
                        if fmt.endswith("html") else
                        json.dumps({"site": [{"@host": HOST, "x": "sessionid = S3CRET"},
                                             {"@host": "cdn.example", "x": "y"}],
                                    "k": API_KEY}))
    mcp = build_mcp(_settings(tmp_path), zap=fake)
    _call(mcp, "setup_context")
    out = _call(mcp, "export_report", name="run1", fmt=fmt)
    assert out["ok"] is True, out
    template, suffix = REPORT_FORMATS[fmt]
    gen = [c for c in fake.calls if c[0] == "generate"][0][1]
    assert gen[0] == template
    assert gen[1] == f"https://{HOST}" and gen[2] == "Staging"   # sites + context scope
    written = (tmp_path / f"run1.{suffix}").read_text(encoding="utf-8")
    assert "S3CRET" not in written and API_KEY not in written
    if not fmt.endswith("html"):
        assert "cdn.example" not in written and json.loads(written)
    staging = tmp_path / ".zap-mcp-staging"
    assert not staging.exists() or list(staging.iterdir()) == []


def test_export_refuses_overwrite_before_asking_zap(tmp_path):
    fake = FakeZap()
    mcp = build_mcp(_settings(tmp_path), zap=fake)
    _call(mcp, "setup_context")
    (tmp_path / "run1.html").write_text("keep", encoding="utf-8")
    out = _call(mcp, "export_report", name="run1", fmt="html")
    assert out["ok"] is False
    assert (tmp_path / "run1.html").read_text(encoding="utf-8") == "keep"
    assert not any(c[0] == "generate" for c in fake.calls)


def test_export_requires_context_and_known_format(tmp_path):
    mcp = build_mcp(_settings(tmp_path), zap=FakeZap())
    assert "setup_context" in _call(mcp, "export_report", name="r", fmt="json")["error"]
    _call(mcp, "setup_context")
    assert _call(mcp, "export_report", name="r", fmt="traditional-html-plus")["ok"] is False


def test_export_rejects_symlink_or_extra_files_from_zap(tmp_path):
    class Odd(FakeZap):
        def generate_report(self, **kw):
            super().generate_report(**kw)
            from pathlib import Path
            (Path(kw["report_dir"]) / "extra.txt").write_text("x", encoding="utf-8")
            return ""

    mcp = build_mcp(_settings(tmp_path), zap=Odd())
    _call(mcp, "setup_context")
    out = _call(mcp, "export_report", name="r", fmt="json")
    assert out["ok"] is False and not (tmp_path / "r.json").exists()
    assert list((tmp_path / ".zap-mcp-staging").iterdir()) == []


def test_zap_report_dir_is_used_for_zap_side_path(tmp_path):
    seen = {}

    class Remote(FakeZap):
        def generate_report(self, **kw):
            seen.update(kw)
            local = tmp_path / ".zap-mcp-staging" / kw["report_dir"].rsplit("/", 1)[-1]
            return super().generate_report(**{**kw, "report_dir": str(local)})

    settings = _settings(tmp_path)
    settings = type(settings)(**{**settings.__dict__, "zap_report_dir": "/zap/wrk/"})
    mcp = build_mcp(settings, zap=Remote())
    _call(mcp, "setup_context")
    assert _call(mcp, "export_report", name="r", fmt="json")["ok"] is True
    assert seen["report_dir"].startswith("/zap/wrk/.zap-mcp-staging/")


def test_zap_side_path_follows_zap_os():
    from pathlib import Path

    from zap_mcp.server import _zap_side_path
    assert _zap_side_path("/zap/wrk", Path("x"), "r") == "/zap/wrk/.zap-mcp-staging/r"
    assert _zap_side_path("D:\\ZAP-reports\\", Path("x"), "r") == \
        "D:\\ZAP-reports\\.zap-mcp-staging\\r"
