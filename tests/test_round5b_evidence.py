"""Round 5b: evidence mode. Summary-only tool results are the primary C-7 / F-9 control."""
import json
import logging
import re
from dataclasses import replace

import pytest
from _r5 import with_real_target
from test_server import HOST, FakeZap, _call, _settings

from zap_mcp import audit, evidence
from zap_mcp import config as config_mod
from zap_mcp.policy import Policy
from zap_mcp.server import build_mcp, effective_evidence_mode

# Synthetic PII / secrets planted in every evidence-bearing place ZAP has. None of these
# may appear in any summary-mode tool result. Several are NOT caught by pattern redaction
# (a person's name, a street address, a bare record number): only the summary design
# keeps them away from the model.
PLANTED = {
    "name": "Janeplanted Q. Testperson",
    "address": "4417 Plantedfield Lane, Springfield",
    "mrn": "PLANTEDMRN99887766",
    "ssn": "123-45-6789",
    "email": "jane.planted@example.org",
    "card": "4111 1111 1111 1111",
    "dob": "1961-02-03",
    "cookie": "planted-session-0001",
    "bare": "918273645",
}


def _evil_alert(i: int, host: str = HOST, scheme: str = "https", port: str = "") -> dict:
    base = f"{scheme}://{host}{port}"
    return {
        "id": str(i), "pluginId": "40012", "alert": "Cross Site Scripting (Reflected)",
        "name": "Cross Site Scripting (Reflected)", "risk": "High", "confidence": "Medium",
        "cweid": "79", "wascid": "8",
        "url": (f"{base}/member/{i}/profile?mrn={PLANTED['mrn']}&email={PLANTED['email']}"
                f"#frag-{PLANTED['bare']}"),
        "param": "mrn",
        "attack": f"{PLANTED['mrn']}<script>alert(1)</script>",
        "evidence": f"<td>{PLANTED['name']}</td><td>{PLANTED['ssn']}</td>",
        "other": f"Address on file: {PLANTED['address']}; DOB {PLANTED['dob']}",
        "otherinfo": f"card {PLANTED['card']}",
        "requestHeader": f"GET / HTTP/1.1\r\nCookie: SESSIONID={PLANTED['cookie']}",
        "responseBody": f"<html>{PLANTED['name']} {PLANTED['bare']}</html>",
        "messageId": "77", "inputVector": PLANTED["bare"],
        "description": "Cross-site Scripting (XSS) is an attack technique ...",
        "solution": "Validate all input and encode output.",
        "reference": "https://owasp.org/www-community/attacks/xss/",
    }


class EvilZap(FakeZap):
    def __init__(self, host=HOST, scheme="https", port=""):
        super().__init__()
        self.alerts_data = [_evil_alert(i, host, scheme, port) for i in range(3)]
        self.report_body = ("<html><body><h1>ZAP report</h1>"
                            + "".join(f"<p>{a['evidence']} {a['other']}</p>"
                                      for a in self.alerts_data) + "</body></html>")

    def active_scan(self, url, context_id, policy_name):
        sid = super().active_scan(url, context_id, policy_name)
        self.alert_ids_by_scan[str(sid)] = ["0", "1", "2"]
        return sid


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


def _every_tool_result(mcp, target):
    out = []
    for tool, kw in [
        ("zap_status", {}), ("setup_context", {}), ("zap_status", {}),
        ("start_spider", {"target_url": target}),
    ]:
        out.append(_call(mcp, tool, **kw))
    out.append(_call(mcp, "scan_status", kind="spider",
                     scan_id=str(out[-1]["result"]["scan_id"])))
    out.append(_call(mcp, "start_active_scan", target_url=target))
    sid = out[-1]["result"]["scan_id"]
    for tool, kw in [
        ("scan_status", {"kind": "active", "scan_id": sid}),
        ("get_alerts", {}), ("get_alerts", {"scan_id": sid}),
        ("get_alerts", {"risk": "High", "limit": 500}),
        ("export_report", {"name": "planted-html", "fmt": "html"}),
        ("export_report", {"name": "planted-risk", "fmt": "risk-html"}),
        ("stop_active_scan", {"scan_id": sid}),
        ("scan_status", {"kind": "nope"}),
        ("get_alerts", {"scan_id": "999"}),
    ]:
        out.append(_call(mcp, tool, **kw))
    return out


# --------------------------------------------------------------------- leak test
def test_summary_mode_leaks_no_planted_pii_through_any_tool_result(tmp_path):
    zap = EvilZap()
    mcp = build_mcp(_settings(tmp_path), zap=zap)
    results = _every_tool_result(mcp, f"https://{HOST}/")
    oks = [r["ok"] for r in results]
    # Error results are checked too: stop (scan already finished), bad kind, unknown id.
    assert oks == [True] * 12 + [False] * 3, oks
    assert "already ended" in results[12]["error"]
    text = json.dumps(results)
    for label, value in PLANTED.items():
        assert value not in text, f"planted {label} reached a tool result"
    for key in ("evidence", "otherinfo", "requestHeader", "responseBody", "messageId",
                "inputVector"):
        assert f'"{key}"' not in text, key
    alerts = results[7]["result"]["alerts"]
    assert alerts and results[7]["result"]["evidence_mode"] == "summary"
    row = alerts[0]
    assert set(row) == set(evidence.SUMMARY_FIELDS)
    # Round 5c (R5b-M1): path template, no parameter name, attack or rule text.
    assert row["url"] == f"https://{HOST}/[SEG]/[ID]/profile?[QUERY]"
    assert row["param_ref"] and row["attack_ref"] and "param" not in row
    assert row["plugin_id"] == "40012" and row["cweid"] == "79" and row["wascid"] == "8"
    assert row["rule_doc"] == "https://www.zaproxy.org/docs/alerts/40012/"
    assert results[7]["result"]["by_risk"] == {"High": 3}


def test_report_file_keeps_full_evidence_but_result_has_only_path_and_counts(tmp_path):
    zap = EvilZap()
    mcp = build_mcp(_settings(tmp_path), zap=zap)
    assert _call(mcp, "setup_context")["ok"]
    out = _call(mcp, "export_report", name="human-review", fmt="html")["result"]
    assert set(out) == {"path", "template", "bytes", "sha256", "alert_counts",
                        "file_evidence", "evidence_mode"}
    body = (tmp_path / "human-review.html").read_text()
    assert PLANTED["name"] in body and PLANTED["address"] in body  # evidence for the human
    assert PLANTED["ssn"] not in body  # ... still redacted as before
    assert (tmp_path / "human-review.html").stat().st_mode & 0o777 == 0o600
    assert out["alert_counts"] == {"High": 3} and out["bytes"] == len(body.encode())
    assert PLANTED["name"] not in json.dumps(out)


# --------------------------------------------------------------------- full mode
def _test_host_settings(tmp_path, mode):
    pol = Policy(frozenset({"localhost"}), (r"(?i)/logout",), frozenset({"localhost"}),
                 (("localhost", 3000),))
    return replace(_settings(tmp_path), policy=pol, evidence_mode=mode)


def test_full_mode_on_test_hosts_returns_redacted_evidence(tmp_path):
    zap = EvilZap(host="localhost", scheme="http", port=":3000")
    s = _test_host_settings(tmp_path, "full")
    assert effective_evidence_mode(s) == "full"
    mcp = build_mcp(s, zap=zap)
    row = _call(mcp, "get_alerts")["result"]["alerts"][0]
    assert PLANTED["name"] in row["evidence"]          # developers see the evidence
    assert PLANTED["ssn"] not in json.dumps(row)       # redaction still applies
    assert "otherinfo" in row


def test_summary_is_default_even_on_test_hosts(tmp_path):
    zap = EvilZap(host="localhost", scheme="http", port=":3000")
    s = _test_host_settings(tmp_path, "summary")
    row = _call(build_mcp(s, zap=zap), "get_alerts")["result"]["alerts"][0]
    assert "evidence" not in row and PLANTED["name"] not in json.dumps(row)
    assert config_mod.Settings.__dataclass_fields__["evidence_mode"].default == "summary"


def test_full_mode_with_any_non_test_host_is_summary(tmp_path):
    pol = Policy(frozenset({"localhost", HOST}), (), frozenset({"localhost"}),
                 (("localhost", 3000),))
    s = replace(_settings(tmp_path), policy=pol, evidence_mode="full")
    assert effective_evidence_mode(s) == "summary"
    zap = EvilZap()
    text = json.dumps(_call(build_mcp(s, zap=zap), "get_alerts"))
    assert PLANTED["name"] not in text and '"evidence"' not in text


# --------------------------------------------------------------------- config lock
@pytest.fixture
def zapkey(monkeypatch):
    monkeypatch.setenv("ZAP_API_KEY", "k")


def _write(tmp_path, cfg):
    p = tmp_path / "c.json"
    p.write_text(json.dumps(cfg), encoding="utf-8")
    return str(p)


def test_full_mode_refused_for_real_targets(tmp_path, zapkey, no_policy_gate):
    from _idp import OAUTH_RAW
    cfg = with_real_target({"allowed_hosts": [HOST], "oauth": OAUTH_RAW,
                            "report_dir": str(tmp_path), "evidence_mode": "full"})
    with pytest.raises(SystemExit, match=re.escape("evidence_mode must be 'summary'")):
        config_mod.load_settings(_write(tmp_path, cfg))
    cfg["evidence_mode"] = "summary"
    assert config_mod.load_settings(_write(tmp_path, cfg)).evidence_mode == "summary"


def test_full_mode_allowed_when_all_hosts_are_test_hosts(tmp_path, zapkey, no_policy_gate):
    from _idp import OAUTH_RAW
    cfg = {"allowed_hosts": ["localhost"], "test_hosts_allow_http": ["localhost:3000"],
           "report_dir": str(tmp_path), "oauth": OAUTH_RAW, "evidence_mode": "full"}
    s = config_mod.load_settings(_write(tmp_path, cfg))
    assert effective_evidence_mode(s) == "full"


def test_unknown_evidence_mode_is_refused(tmp_path, zapkey):
    from _idp import OAUTH_RAW
    cfg = {"allowed_hosts": ["localhost"], "test_hosts_allow_http": ["localhost:3000"],
           "report_dir": str(tmp_path), "oauth": OAUTH_RAW, "evidence_mode": "raw"}
    with pytest.raises(SystemExit, match="evidence_mode must be"):
        config_mod.load_settings(_write(tmp_path, cfg))


# --------------------------------------------------------------------- second check
def test_summary_result_with_an_evidence_key_is_refused_and_audited(tmp_path, records):
    class Leaky(FakeZap):
        def version(self):
            return {"v": "2.17.1", "responseBody": PLANTED["name"]}

    out = _call(build_mcp(_settings(tmp_path), zap=Leaky()), "zap_status")
    assert not out["ok"] and "summary mode" in out["error"]
    assert PLANTED["name"] not in json.dumps(out)
    assert any(r.get("event") == "evidence_leak_blocked" for r in records)


def test_assert_no_evidence_finds_nested_keys():
    evidence.assert_no_evidence({"a": [{"b": {"name": "x"}}]})
    for bad in ({"Evidence": 1}, {"a": [{"otherInfo": 1}]}, {"x": {"requestHeader": ""}}):
        with pytest.raises(evidence.EvidenceLeak):
            evidence.assert_no_evidence(bad)


# --------------------------------------------------------------------- audit
def test_every_audit_record_names_the_evidence_mode(tmp_path, records):
    mcp = build_mcp(_settings(tmp_path), zap=EvilZap())
    _call(mcp, "setup_context")
    _call(mcp, "get_alerts")
    _call(mcp, "scan_status", kind="nope")
    assert records and all(r.get("evidence_mode") == "summary" for r in records)


# --------------------------------------------------------------------- helpers
@pytest.mark.parametrize("url,want", [
    ("https://h/p?a=1&b=two", "https://h/[SEG]?[QUERY]"),
    ("https://u:pw@h:8443/p#frag", "https://h:8443/[SEG]"),
    ("https://h/p?918273645", "https://h/[SEG]?[QUERY]"),
    ("https://h/p?a=1;b=2&&c", "https://h/[SEG]?[QUERY]"),
    ("https://h/p?", "https://h/[SEG]"),
    ("http://h/x?q=", "http://h/[SEG]?[QUERY]"),
    ("https://h/", "https://h/"),
    ("https://h", "https://h/"),
    ("https://h/api/users/1/edit", "https://h/api/users/[ID]/[SEG]"),
    ("https://h/patients/Janeplanted-Testperson/918273645/case/MD-2024-000123?name=Jane+Doe",
     "https://h/[SEG]/[SEG]/[ID]/[SEG]/[ID]?[QUERY]"),
    ("https://h/Rest/x", "https://h/[SEG]/[SEG]"),
    ("https://h/rest/products/search/", "https://h/rest/products/search/"),
    ("https://h/a%2fb/c", "https://h/[ID]/[SEG]"),
    ("https://h/u/msmith", "https://h/[SEG]/[SEG]"),
    ("https://h/profile/jane-doe", "https://h/profile/[SEG]"),
    ("https://h/jdoeplanted/profile", "https://h/[SEG]/profile"),
])
def test_summary_url(url, want):
    assert evidence.summary_url(url) == want


def test_refs_group_but_do_not_reveal():
    assert evidence.ref("ASP.NET_SessionId") == evidence.ref("ASP.NET_SessionId")
    assert evidence.ref("a") != evidence.ref("b") and len(evidence.ref("a")) == 12
    assert evidence.ref(None) == "" and evidence.ref("") == ""
    assert "SessionId" not in evidence.ref("ASP.NET_SessionId")
