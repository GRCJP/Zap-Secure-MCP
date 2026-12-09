"""Round 5c: Sentinel round-5b findings (R5b-H1, R5b-M1, R5b-L3, R5b-L4, R5b-L5, R5b-L6)."""
import json
import logging
import re
from pathlib import Path

import pytest
from test_round5b_evidence import PLANTED, EvilZap, _every_tool_result, _evil_alert
from test_server import HOST, _call, _settings

from zap_mcp import audit, evidence
from zap_mcp import config as config_mod
from zap_mcp.server import build_mcp
from zap_mcp.setup import DEFAULT_EXCLUSIONS
from zap_mcp.zap_client import ZapApiError


@pytest.fixture
def records():
    lines = []

    class H(logging.Handler):
        def emit(self, record):
            lines.append(json.loads(record.getMessage()))
    h = H()
    audit.audit_log.addHandler(h)
    audit.audit_log.setLevel(logging.INFO)
    yield lines
    audit.audit_log.removeHandler(h)


STAGING = "staging.example.com"
RELAXED = {"evidence_mode": "full", "request_guard": "off", "confirm_scans": "off",
           "active_scan_rules": "full", "spider_forms": True,
           "allowed_methods": ["GET", "POST", "PUT", "DELETE"], "exclusion_regexes": []}
RELAXED2 = {k: v for k, v in RELAXED.items() if k != "active_scan_rules"}


@pytest.fixture
def cfgdir(tmp_path, monkeypatch):
    monkeypatch.setenv("ZAP_API_KEY", "dummy-not-a-secret-000000")
    monkeypatch.setattr(config_mod, "admin_owned", lambda p: True)
    monkeypatch.setattr(config_mod, "running_as_admin", lambda: True)  # R5c-M1
    return tmp_path


def _load(d: Path, cfg: dict, monkeypatch, policy: dict | None = None):
    monkeypatch.delenv(config_mod.SYSTEM_POLICY_ENV, raising=False)
    if policy is not None:
        sp = d / "policy.json"
        sp.write_text(json.dumps(policy))
        monkeypatch.setenv(config_mod.SYSTEM_POLICY_ENV, str(sp))
    p = d / "c.json"
    p.write_text(json.dumps({"zap_api_key_source": {"type": "env", "name": "ZAP_API_KEY"},
                             "report_dir": str(d / "r"),
                             "audit": {"file": str(d / "audit" / "a.log")}, **cfg}))
    return config_mod.load_settings(str(p), "stdio")


# ======================================================================= R5b-H1
# Sentinel's probe b1_testhost_classification.py, case for case. In 5b, 6 of these were
# ACCEPTED as "test hosts" with the safeguards off. All must now be refused.
B1_CASES = [
    ("baseline: STAGING as real target, relaxed", {"allowed_hosts": [STAGING], **RELAXED}, None),
    ("STAGING test host :80, no policy",
     {"allowed_hosts": [STAGING], "test_hosts_allow_http": [f"{STAGING}:80"], **RELAXED}, None),
    ("STAGING test host :443",
     {"allowed_hosts": [STAGING], "test_hosts_allow_http": [f"{STAGING}:443"], **RELAXED}, None),
    ("internal IP 10.20.30.40:8080, no policy",
     {"allowed_hosts": ["10.20.30.40"], "test_hosts_allow_http": ["10.20.30.40:8080"],
      **RELAXED}, None),
    ("policy STAGING; other host as test host",
     {"allowed_hosts": ["10.20.30.40"], "test_hosts_allow_http": ["10.20.30.40:8080"],
      **RELAXED}, {"allowed_hosts": [STAGING]}),
    ("policy STAGING; STAGING test host :80",
     {"allowed_hosts": [STAGING], "test_hosts_allow_http": [f"{STAGING}:80"], **RELAXED},
     {"allowed_hosts": [STAGING]}),
    ("policy STAGING; evidence full only, STAGING test host",
     {"allowed_hosts": [STAGING], "test_hosts_allow_http": [f"{STAGING}:80"],
      "evidence_mode": "full"}, {"allowed_hosts": [STAGING]}),
    ("policy STAGING; 10.20.30.40 test host, relaxed2",
     {"allowed_hosts": ["10.20.30.40"], "test_hosts_allow_http": ["10.20.30.40:8080"],
      **RELAXED2}, {"allowed_hosts": [STAGING]}),
    ("policy STAGING; STAGING test host, relaxed2",
     {"allowed_hosts": [STAGING], "test_hosts_allow_http": [f"{STAGING}:80"], **RELAXED2},
     {"allowed_hosts": [STAGING]}),
]


@pytest.mark.parametrize("label,cfg,policy", B1_CASES, ids=[c[0] for c in B1_CASES])
def test_r5bh1_sentinel_b1_probe_cases_all_refused(cfgdir, monkeypatch, label, cfg, policy):
    with pytest.raises(SystemExit) as e:
        _load(cfgdir, cfg, monkeypatch, policy)
    if cfg.get("test_hosts_allow_http"):
        assert "R5b-H1" in str(e.value), str(e.value)


@pytest.mark.parametrize("host", ["localhost", "127.0.0.1", "127.8.9.10"])
def test_r5bh1_loopback_without_policy_is_a_test_host(cfgdir, monkeypatch, host):
    # Round 5d (R5c-L1): without a policy only with the explicit dev flag, loudly.
    s = _load(cfgdir, {"allowed_hosts": [host], "test_hosts_allow_http": [f"{host}:3000"],
                       "evidence_mode": "full", "dev_no_system_policy": True}, monkeypatch)
    assert s.all_test_hosts is True
    assert any("DEV MODE" in w for w in s.startup_warnings)


@pytest.mark.parametrize("host", ["127.0.0.1.nip.io", "localhost.example.org", "0.0.0.0",
                                  "10.0.0.1", "192.168.1.5", "169.254.169.254", "lab-box"])
def test_r5bh1_non_loopback_without_policy_refused(cfgdir, monkeypatch, host):
    with pytest.raises(SystemExit, match="R5b-H1"):
        _load(cfgdir, {"allowed_hosts": [host], "test_hosts_allow_http": [f"{host}:80"]},
              monkeypatch)


def test_r5bh1_policy_lab_names_and_ranges(cfgdir, monkeypatch):
    pol = {"allowed_hosts": [STAGING], "lab_test_hosts": ["juice.lab.example"],
           "lab_test_ranges": ["10.99.0.0/24"]}
    s = _load(cfgdir, {"allowed_hosts": ["juice.lab.example", "10.99.0.7"],
                       "test_hosts_allow_http": ["juice.lab.example:3000", "10.99.0.7:8080"]},
              monkeypatch, pol)
    assert s.all_test_hosts is True
    for host in ("10.99.1.7", "juice2.lab.example", STAGING):
        with pytest.raises(SystemExit, match="R5b-H1"):
            _load(cfgdir, {"allowed_hosts": [host], "test_hosts_allow_http": [f"{host}:80"]},
                  monkeypatch, pol)


def test_r5bh1_loopback_with_policy_needs_the_admin(cfgdir, monkeypatch):
    # A local port forward can make loopback reach a real host: with a policy installed,
    # loopback counts only if the admin lists it.
    cfg = {"allowed_hosts": ["localhost"], "test_hosts_allow_http": ["localhost:3000"]}
    with pytest.raises(SystemExit, match="R5b-H1.*loopback"):
        _load(cfgdir, cfg, monkeypatch, {"allowed_hosts": [STAGING]})
    assert _load(cfgdir, cfg, monkeypatch, {"allowed_hosts": [STAGING],
                                            "lab_test_hosts": ["localhost"]}).all_test_hosts
    assert _load(cfgdir, cfg, monkeypatch, {"allowed_hosts": [STAGING, "localhost"]}
                 ).all_test_hosts


def test_r5bh1_test_host_entry_cannot_extend_policy_hosts(cfgdir, monkeypatch):
    # 5b config.py:483 exempted declared test hosts from the policy host list.
    with pytest.raises(SystemExit):
        _load(cfgdir, {"allowed_hosts": [STAGING, "localhost"],
                       "test_hosts_allow_http": ["localhost:3000"]},
              monkeypatch, {"allowed_hosts": [STAGING], "lab_test_ranges": ["10.1.2.0/24"]})
    with pytest.raises(SystemExit, match="not permitted by the system policy"):
        _load(cfgdir, {"allowed_hosts": [STAGING, "10.1.2.3", "other.example"],
                       "test_hosts_allow_http": ["10.1.2.3:80"]},
              monkeypatch, {"allowed_hosts": [STAGING], "lab_test_ranges": ["10.1.2.0/24"]})


def test_r5bh1_invalid_lab_range_refused(cfgdir, monkeypatch):
    with pytest.raises(SystemExit, match="lab_test_ranges"):
        _load(cfgdir, {"allowed_hosts": [STAGING]}, monkeypatch,
              {"allowed_hosts": [STAGING], "lab_test_ranges": ["10.0.0.1/8"]})


def test_r5bh1_dns_names_never_match_a_range():
    assert not config_mod._in_lab_range("ten.lab.example", (__import__("ipaddress")
                                                            .ip_network("10.0.0.0/8"),))
    assert config_mod.is_loopback_host("127.0.0.1") and config_mod.is_loopback_host("::1")
    assert not config_mod.is_loopback_host("127.0.0.1.nip.io")


# ======================================================================= R5b-M1
NAME, BARE, CASE = "Janeplanted-Testperson", "918273645", "MD-2024-000123"
SESS = "q1w2e3r4t5y6u7i8o9p0abcd"
EXTRA = {"sess": SESS, "case": CASE, "pname": NAME, "hdr": "X-Planted-Hdr-7f3a",
         "jsonkey": "plantedJsonKeyQZX", "desc": "PlantedDescriptionText",
         "sol": "PlantedSolutionText", "refurl": "planted-reference.example",
         "otherfield": "PlantedOtherQQ"}


def _sentinel_alerts() -> list[dict]:
    """Sentinel's b3 alerts plus every other field and location (cookie, header, JSON)."""
    a = _evil_alert(9)
    a.update({"url": f"https://{HOST}/patients/{NAME}/{BARE}/case/{CASE}?name=Jane+Doe",
              "param": "name", "attack": "Jane+Doe' AND '1'='1",
              "description": f"Comment found: {NAME} {BARE}"})
    b = _evil_alert(10)
    b.update({"url": f"https://{HOST}/a", "param": "ASP.NET_SessionId",
              "attack": SESS + "<script>", "inputVector": "cookie"})
    c = _evil_alert(11)
    c.update({"url": f"https://{HOST}/api", "param": f"applicant.{BARE}", "attack": "1",
              "inputVector": "json"})
    d = _evil_alert(12)
    d.update({"url": f"https://{HOST}/rest/x", "param": EXTRA["hdr"], "inputVector": "header",
              "attack": f"Cookie: SESSIONID={SESS}", "description": EXTRA["desc"],
              "solution": EXTRA["sol"], "reference": f"https://{EXTRA['refurl']}/x",
              "other": EXTRA["otherfield"], "evidence": f"Set-Cookie: sid={SESS}"})
    e = _evil_alert(13)
    e.update({"url": f"https://{HOST}/api/{EXTRA['jsonkey']}",
              "param": f"{EXTRA['jsonkey']}.ssn", "inputVector": "json",
              "alert": f"Information leak {CASE} in /patients/{NAME}",
              "name": f"Information leak {CASE}"})
    f = _evil_alert(14)
    f.update({"risk": f"High {NAME}", "confidence": SESS, "cweid": f"79 {BARE}x",
              "wascid": CASE, "pluginId": f"40012{NAME}"})
    return [a, b, c, d, e, f]


def _all_planted() -> dict:
    return {**PLANTED, **EXTRA, "bare2": BARE, "jane": "Jane+Doe", "jane2": "Jane Doe",
            "applicant": "applicant", "aspnet": "ASP.NET_SessionId"}


def test_r5bm1_sentinel_b3_and_every_field_leak_zero(tmp_path):
    zap = EvilZap()
    zap.alerts_data = _sentinel_alerts() + zap.alerts_data
    zap.report_body = "<html>" + json.dumps(zap.alerts_data) + "</html>"
    mcp = build_mcp(_settings(tmp_path), zap=zap)
    results = _every_tool_result(mcp, f"https://{HOST}/")
    assert [r["ok"] for r in results] == [True] * 12 + [False] * 3
    text = json.dumps(results)
    leaks = [k for k, v in _all_planted().items() if v.lower() in text.lower()]
    assert leaks == [], f"planted values reached a tool result: {leaks}"
    rows = results[7]["result"]["alerts"]
    assert len(rows) == 9 and all(set(r) == set(evidence.SUMMARY_FIELDS) for r in rows)
    by_url = {r["url"]: r for r in rows}
    assert f"https://{HOST}/[SEG]/[SEG]/[ID]/[SEG]/[ID]?[QUERY]" in by_url
    cookie = next(r for r in rows if r["param_location"] == "cookie")
    assert re.fullmatch(r"[0-9a-f]{12}", cookie["param_ref"])
    assert {r["param_location"] for r in rows} >= {"cookie", "header", "body", "other"}
    named = {r["name"] for r in rows}
    assert "[rule 40012]" in named and "Cross Site Scripting (Reflected)" in named
    tampered = rows[5]
    assert (tampered["risk"], tampered["confidence"], tampered["cweid"], tampered["wascid"],
            tampered["plugin_id"]) == ("", "", "", "", "")


def test_r5bm1_summary_values_are_allow_listed():
    row = evidence.summary_alert(_sentinel_alerts()[3])
    assert row["rule_doc"] == "https://www.zaproxy.org/docs/alerts/40012/"
    for k in ("description", "solution", "reference", "param", "attack", "evidence"):
        assert k not in row
    assert evidence.rule_doc("40012/../x") == ""


@pytest.mark.parametrize("title", [
    "Planted 123456 title", f"XSS at {BARE}", "Leak in Janeplanted-Testperson",
    "Leak of applicant.918273645"])
def test_r5bm1_rule_title_quoting_target_is_replaced(title):
    a = _sentinel_alerts()[0]
    a["alert"] = a["name"] = title
    assert evidence.summary_alert(a)["name"] == "[rule 40012]"


# ======================================================================= R5b-L4
class ApiErrZap(EvilZap):
    def alerts(self, baseurl="", start=0, count=5000):
        raise ZapApiError("internal_error",
                          f"ZAP error internal_error: bad value {NAME} {SESS} {BARE}")


class OddCodeZap(EvilZap):
    def alerts(self, baseurl="", start=0, count=5000):
        raise ZapApiError(NAME, f"ZAP error: {NAME}")


def test_r5bl4_zap_error_text_only_in_audit_log(tmp_path, records):
    mcp = build_mcp(_settings(tmp_path), zap=ApiErrZap())
    _call(mcp, "setup_context")
    out = _call(mcp, "get_alerts")
    assert out["ok"] is False
    assert out["error"] == "ZAP API error (internal_error); details are in the audit log."
    log = json.dumps(records)
    assert NAME in log and "internal_error" in log
    out = _call(build_mcp(_settings(tmp_path), zap=OddCodeZap()), "get_alerts")
    assert NAME not in json.dumps(out) and out["error"].startswith("ZAP API error;")


def test_r5bl4_own_messages_kept_and_code_checked():
    assert evidence.summary_error("Refused: x", None) == "Refused: x"
    assert evidence.summary_error("m", "Not An Identifier!") == \
        "ZAP API error; details are in the audit log."


# ======================================================================= R5b-L3
def test_r5bl3_audit_log_inside_report_dir_refused_for_real_target(tmp_path):
    rep = tmp_path / "reports"
    assert config_mod.report_store_problems(rep, rep / "a.log")
    assert config_mod.report_store_problems(rep, rep / "sub" / "a.log")
    assert config_mod.report_store_problems(rep / "x", rep / "a.log")
    assert config_mod.report_store_problems(rep, tmp_path / "reports-audit" / "a.log") == []
    assert config_mod.report_store_problems(Path(r"C:\ZAP-reports"),
                                            Path(r"c:\zap-reports\a.log"))
    assert config_mod.report_store_problems(Path(r"C:\ZAP-reports"),
                                            Path(r"C:\ZAP-reports-audit\a.log")) == []


def test_r5bl3_setup_puts_audit_log_beside_not_inside(tmp_path):
    from zap_mcp import setup as setup_mod
    src = Path(setup_mod.__file__).read_text()
    assert '+ "-audit"' in src
    for name in ("config.local.example.json",):
        cfg = json.loads((Path(__file__).parent.parent / name).read_text())
        assert config_mod.report_store_problems(Path(cfg["report_dir"]),
                                                Path(cfg["audit"]["file"])) == []


class _W32:
    """Minimal pywin32 stand-in: records the DACL the code builds."""

    def __init__(self):
        self.calls = []
        self.TOKEN_QUERY, self.TokenUser, self.ACL_REVISION = 8, 1, 2
        self.SE_FILE_OBJECT, self.DACL_SECURITY_INFORMATION = 1, 4
        self.PROTECTED_DACL_SECURITY_INFORMATION, self.OWNER_SECURITY_INFORMATION = 0x80000000, 1
        outer = self

        class ACL:
            def __init__(self):
                self.aces = []

            def AddAccessAllowedAceEx(self, rev, flags, mask, sid):
                self.aces.append((flags, mask, sid))
        self.ACL = ACL

        def set_named(path, typ, info, owner, group, dacl, sacl):
            outer.calls.append((path, info, owner, dacl.aces))
        self.SetNamedSecurityInfo = set_named
        self.OpenProcessToken = lambda proc, acc: "tok"
        self.GetTokenInformation = lambda tok, cls: ("SID-USER", 0)
        self.GetCurrentProcess = lambda: "proc"
        self.ConvertStringSidToSid = lambda s: f"SID:{s}"


def test_r5bl3_windows_owner_only_dacl(monkeypatch, tmp_path):
    import sys
    import types
    w = _W32()
    con = types.SimpleNamespace(OBJECT_INHERIT_ACE=1, CONTAINER_INHERIT_ACE=2,
                                FILE_ALL_ACCESS=0x1F01FF)
    monkeypatch.setitem(sys.modules, "win32security", w)
    monkeypatch.setitem(sys.modules, "win32api", w)
    monkeypatch.setitem(sys.modules, "ntsecuritycon", con)
    config_mod.windows_owner_only(tmp_path)
    path, info, owner, aces = w.calls[0]
    assert path == str(tmp_path) and owner == "SID-USER"
    assert info & w.PROTECTED_DACL_SECURITY_INFORMATION          # no inherited ACEs
    # Round 5d: current user + SYSTEM + Administrators, nobody else.
    assert aces == [(3, 0x1F01FF, "SID-USER"), (3, 0x1F01FF, "SID:S-1-5-18"),
                    (3, 0x1F01FF, "SID:S-1-5-32-544")]

    def boom(*a):
        raise RuntimeError("access denied")
    w.SetNamedSecurityInfo = boom
    with pytest.raises(OSError, match="could not restrict"):
        config_mod.windows_owner_only(tmp_path)
    monkeypatch.setitem(sys.modules, "win32security", None)      # pywin32 missing
    with pytest.raises(OSError, match="pywin32 is required"):
        config_mod.windows_owner_only(tmp_path)


def test_r5bl3_secure_dir_uses_owner_only_on_windows(monkeypatch, tmp_path):
    from zap_mcp import server
    seen = []
    monkeypatch.setattr(server.os, "name", "nt")
    monkeypatch.setattr(config_mod, "windows_owner_only", lambda p: seen.append(p))
    server.secure_dir(tmp_path / "rep")
    assert seen == [tmp_path / "rep"]

    def fail(p):
        raise OSError("pywin32 is required")
    monkeypatch.setattr(config_mod, "windows_owner_only", fail)
    with pytest.raises(OSError):
        server.secure_dir(tmp_path / "rep2")


# ======================================================================= R5b-L5
@pytest.mark.parametrize("anchor", [
    "/srv/zap/logs/h.json",            # same folder
    "/srv/zap/logs/sub/h.json",        # subfolder
    "/srv/zap/h.json",                 # parent
    "/srv/zap/anchor/h.json",          # sibling
    "/srv/zap/anchor/deep/h.json",     # under a sibling
])
def test_r5bl5_anchor_anywhere_under_log_parent_refused(anchor):
    probs = config_mod.audit_anchor_problems(Path("/srv/zap/logs/a.log"),
                                             {"head_file": anchor}, "http")
    assert probs and "zone" in probs[0]


@pytest.mark.parametrize("anchor", ["/var/lib/zap-mcp-anchor/h.json", "/srv/other/h.json",
                                    r"\\anchor.example\zap-mcp\h.json"])
def test_r5bl5_anchor_outside_zone_ok(anchor):
    assert config_mod.audit_anchor_problems(Path("/srv/zap/logs/a.log"),
                                            {"head_file": anchor}, "http") == []


def test_r5bl5_windows_and_root_zone():
    log = Path(r"C:\ZAP\logs\a.log")
    for bad in (r"c:\zap\logs\h.json", r"C:\ZAP\h.json", r"C:\ZAP\anchor\h.json"):
        assert config_mod.audit_anchor_problems(log, {"head_file": bad}, "http"), bad
    assert config_mod.audit_anchor_problems(log, {"head_file": r"D:\anchor\h.json"},
                                            "http") == []
    # Log folder directly under a root: the zone is the log folder only.
    root_log = Path(r"C:\ZAP-reports-audit\a.log")
    assert config_mod.audit_anchor_problems(root_log, {"head_file": r"C:\anchor\h.json"},
                                            "http") == []
    assert config_mod.audit_anchor_problems(root_log,
                                            {"head_file": r"C:\ZAP-reports-audit\x\h.json"},
                                            "http")
    key = {"head_file": "/var/lib/a/h.json",
           "hmac_key_source": {"type": "file", "path": "/srv/zap/keys/k"}}
    assert any("hmac_key_source" in p for p in
               config_mod.audit_anchor_problems(Path("/srv/zap/logs/a.log"), key, "http"))


# ======================================================================= R5b-L6
STILL_PASSING_5B = ["/api/apps/7/withdraw", "/tasks/9/assign?to=bob", "/status?set=closed",
                    "/items?op=del&id=4", "/cases/3/archive", "/cases/3/setStatus?v=closed",
                    "/x?action=archive", "/tickets/2/status/update", "/claims/5/unassign"]
BENIGN = ["/", "/rest/products/search?q=apple", "/api/Products/1", "/rest/basket/1",
          "/api/Challenges/?name=Score%20Board", "/rest/admin/application-version",
          "/rest/user/whoami", "/api/Quantitys/", "/#/search", "/assets/public/images/x.png",
          "/rest/languages", "/api/SecurityQuestions/", "/rest/memories", "/ftp",
          "/api/Feedbacks/", "/rest/track-order/1", "/rest/deluxe-membership",
          "/api/Deliverys", "/rest/products/1/reviews", "/archives-list-help",
          "/status", "/statusboard", "/api/assignments-overview"]


@pytest.mark.parametrize("path", STILL_PASSING_5B)
def test_r5bl6_new_default_exclusions_hit(path):
    assert any(re.search(rx, path) for rx in DEFAULT_EXCLUSIONS), path


@pytest.mark.parametrize("path", BENIGN)
def test_r5bl6_benign_juice_shop_paths_not_excluded(path):
    hit = [rx for rx in DEFAULT_EXCLUSIONS if re.search(rx, path)]
    assert hit == [], (path, hit)


def test_r5bl6_examples_and_checklist_list_the_new_shapes():
    root = Path(__file__).parent.parent
    for name in ("config.example.json", "config.server.example.json",
                 "config.local.example.json"):
        assert json.loads((root / name).read_text())["exclusion_regexes"] == DEFAULT_EXCLUSIONS
    if not (root / "SUBMISSION-CHECKLIST.md").exists():
        pytest.skip("public tree: internal submission checklist not published (code check ran)")
    text = (root / "SUBMISSION-CHECKLIST.md").read_text(encoding="utf-8")
    for token in ("%u006c", "%C0%AF", "%E0%80%AF", "%C1%AC", "／", "ｌｏｇｏｕｔ", "ﬁ"):
        assert token in text, token
