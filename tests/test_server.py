import asyncio
import json
from pathlib import Path

from zap_mcp.config import Settings
from zap_mcp.policy import Policy
from zap_mcp.server import build_mcp
from zap_mcp.zap_client import ZapError

HOST = "staging.example.com"
API_KEY = "UNIT-TEST-KEY-123"


class FakeZap:
    def __init__(self):
        self.calls = []
        self.global_vars = {}  # per ZAP process (was a class-level dict shared by all fakes)
        # ZAP started with the N10 JVM proxy properties (round 6c); None = not reported
        self.jvm_props = "127.0.0.1\t8080\t127.0.0.1\t8080\t"
        self.alerts_data = [
            {"risk": "High", "alert": "SQLi", "pluginId": "40018", "url": f"https://{HOST}/a",
             "param": "q",
             "solution": "parameterize"},
            {"risk": "Low", "alert": "Info leak", "url": "https://other.example/x"},
        ]

    def _rec(self, name, *args):
        self.calls.append((name, args))

    def version(self):
        return "2.17.0"

    def rule_names(self):
        # ZAP's static scanner names by plugin id (round 5d, R5c-L2).
        return {"40018": "SQLi", "40012": "Cross Site Scripting (Reflected)"}

    def new_context(self, name):
        self._rec("new_context", name)
        return "1"

    def include_in_context(self, name, regex):
        self._rec("include", regex)

    def exclude_from_context(self, name, regex):
        self._rec("exclude", regex)

    def spider(self, url, ctx):
        self._rec("spider", url)
        return "10"

    def spider_status(self, sid):
        return 100

    def ajax_spider(self, url, ctx):
        self._rec("ajax", url)

    def ajax_status(self):
        return "stopped"

    def ensure_scan_policy(self, name, strength, threshold, rule_ids=None):
        self._rec("policy", name, strength, threshold)
        self.rule_ids = rule_ids
        return {"enabled_rules": sorted(rule_ids or []), "missing_rules": []}

    # Round 4: ZAP-side limits and context read-back.
    def apply_limits(self, limits):
        self._rec("limits", dict(limits))
        return dict(limits)

    def context_names(self):
        return [n for (c, a) in self.calls if c == "new_context" for n in a]

    def context_regexes(self, name):
        return {"include": [a[0] for c, a in self.calls if c == "include"],
                "exclude": [a[0] for c, a in self.calls if c == "exclude"]}

    def active_scan(self, url, ctx, scan_policy):
        self._rec("active", url, scan_policy)
        return "20"

    def active_status(self, sid):
        return 100

    def stop_active(self, sid):
        self._rec("stop", sid)

    def stop_spider(self, sid):
        self._rec("stop_spider", sid)

    def stop_ajax(self):
        self._rec("stop_ajax")

    # Round 5: request guard (H-1/H-3) and spider form options. The fake emulates the
    # guard's verdicts for the two self-test requests; the real script is tested live.
    global_vars: dict = {}
    spider_form_opts: dict = {}
    loaded_scripts: dict = {}
    guard_works = True

    def set_spider_forms(self, process, post):
        self._rec("spider_forms", process, post)
        self.spider_form_opts = {"process": process, "post": post}
        return dict(self.spider_form_opts)

    def load_httpsender_script(self, name, file_name, description=""):
        self._rec("load_script", name, file_name)
        self.loaded_scripts = {name: {"name": name, "enabled": "true", "error": "false",
                                      "file": file_name}}
        # Real ZAP keeps ALL global script variables across a script reload (Sentinel
        # R6 E6); the double must too, or an ack jump over unaudited records goes unseen.
        # Round 6c (N10): the loaded guard reports ZAP's JVM proxy properties.
        if self.jvm_props is not None:
            self.global_vars["zmg.jvp"] = self.jvm_props

    def scripts(self):
        return list(self.loaded_scripts.values())

    # Round 6e (R6d-M1): what ZAP reports it is sending (empty = idle).
    busy: list = []

    def sending_now(self):
        return list(self.busy)

    def global_var(self, key):
        return self.global_vars.get(key)

    def set_global_var(self, key, value):
        self.global_vars[key] = str(value)

    def send_raw_request(self, request):
        self._rec("send_raw", request.split(" ", 2)[1])
        if not self.guard_works:
            return
        method, url = request.split(" ", 2)[:2]
        why = ("origin" if ".invalid" in url else "exclusion" if "logout" in url else
               "method" if method not in ("GET", "HEAD", "OPTIONS") else None)
        if why:
            n = int(self.global_vars.get("zmg.blocked", "0")) + 1
            self.global_vars["zmg.blocked"] = str(n)
            k = f"zmg.r.{why}"
            self.global_vars[k] = str(int(self.global_vars.get(k, "0")) + 1)
            self.global_vars["zmg.last"] = f"{why} {method} {url}"
            if "zap-mcp-selftest" in url:          # round 6e: the guard's self-test var
                self.global_vars["zmg.st"] = f"{why} {method} {url}"

    alert_ids_by_scan: dict = {}

    def active_scan_alert_ids(self, scan_id):
        return list(self.alert_ids_by_scan.get(scan_id, []))

    def alert(self, alert_id):
        return self.alerts_data[int(alert_id)]

    def alerts(self, baseurl="", start=0, count=5000):
        self._rec("alerts", baseurl)
        return self.alerts_data

    report_body = f'{{"site": "x", "note": "apikey={API_KEY}"}}'

    def generate_report(self, *, template, title, sites, contexts, report_dir, file_name):
        """Like ZAP: write <file_name>.<ext> into report_dir and return its path."""
        self._rec("generate", template, sites, contexts, report_dir, file_name)
        ext = "html" if template.endswith("-html") else "json"
        path = Path(report_dir) / f"{file_name}.{ext}"
        path.write_text(self.report_body, encoding="utf-8")
        return str(path)


def _settings(tmp_path: Path) -> Settings:
    return Settings(
        zap_url="http://127.0.0.1:8080",
        zap_api_key=API_KEY,
        policy=Policy(frozenset({HOST}), (r"(?i)/logout",)),
        context_name="Staging",
        report_dir=tmp_path,
        audit_log=tmp_path / "audit.log",
        user_token_hashes={},
        bind_host="127.0.0.1",
        bind_port=8765,
        # Round 4: in-process calls carry no HTTP identity, so unit tests use the stdio
        # profile (OS user, scanner role). HTTP identity is tested in test_round4_*.
        mode="stdio",
        stdio_user="tester",
        # In-process calls cannot elicit; round-5 "required" behaviour is tested in
        # test_round5_*.py.
        confirm_scans="if_supported",
    )


def _tools(mcp):
    return {t.name: t for t in asyncio.run(mcp.list_tools())}


def _call(mcp, tool, **kwargs):
    result = asyncio.run(mcp.call_tool(tool, kwargs))
    # FastMCP returns (content_blocks, structured) or a list of content blocks.
    if isinstance(result, tuple):
        result = result[0]
    return json.loads(result[0].text)


def test_tool_surface_is_narrow(tmp_path):
    names = set(_tools(build_mcp(_settings(tmp_path), zap=FakeZap())))
    assert names == {"zap_status", "setup_context", "start_spider", "scan_status",
                     "start_active_scan", "stop_active_scan", "get_alerts", "export_report",
                     # round 6: policy-controlled capabilities, jobs, baselines
                     "scan_capabilities", "setup_auth", "import_api_definition",
                     "queue_scan", "job_status", "list_jobs", "cancel_job",
                     "save_baseline", "diff_baseline"}


def test_out_of_scope_target_never_reaches_zap(tmp_path):
    fake = FakeZap()
    mcp = build_mcp(_settings(tmp_path), zap=fake)
    _call(mcp, "setup_context")
    out = _call(mcp, "start_active_scan", target_url="https://prod.example.com/")
    assert out["ok"] is False
    assert not any(c[0] == "active" for c in fake.calls)


def test_scan_requires_context_first(tmp_path):
    mcp = build_mcp(_settings(tmp_path), zap=FakeZap())
    out = _call(mcp, "start_spider", target_url=f"https://{HOST}/")
    assert out["ok"] is False
    assert "setup_context" in out["error"]


def test_active_scan_uses_medium_and_context(tmp_path):
    fake = FakeZap()
    mcp = build_mcp(_settings(tmp_path), zap=fake)
    _call(mcp, "setup_context")
    out = _call(mcp, "start_active_scan", target_url=f"https://{HOST}/app")
    assert out["ok"] is True
    assert out["result"]["attack_strength"] == "MEDIUM"
    assert ("policy", ("zap-mcp-Staging", "MEDIUM", "MEDIUM")) in fake.calls


def test_alerts_filtered_to_approved_host(tmp_path):
    mcp = build_mcp(_settings(tmp_path), zap=FakeZap())
    out = _call(mcp, "get_alerts")
    assert out["result"]["count"] == 1
    assert out["result"]["alerts"][0]["name"] == "SQLi"


def test_report_export_redacts_and_refuses_overwrite(tmp_path):
    mcp = build_mcp(_settings(tmp_path), zap=FakeZap())
    _call(mcp, "setup_context")
    out = _call(mcp, "export_report", name="run1", fmt="json")
    assert out["ok"] is True
    text = (tmp_path / "run1.json").read_text(encoding="utf-8")
    assert API_KEY not in text
    again = _call(mcp, "export_report", name="run1", fmt="json")
    assert again["ok"] is False


def test_zap_errors_are_reported_without_key(tmp_path):
    class Broken(FakeZap):
        def version(self):
            raise ZapError(f"ZAP unreachable {API_KEY}")

    out = _call(build_mcp(_settings(tmp_path), zap=Broken()), "zap_status")
    assert out["ok"] is False
    assert API_KEY not in out["error"]
