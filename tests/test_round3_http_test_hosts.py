"""Round 3: opt-in plain-http allowance for listed test hosts (test_hosts_allow_http)."""
import dataclasses
import json

import pytest
from _r5 import with_real_target
from test_server import API_KEY, HOST, FakeZap, _call, _settings

from zap_mcp import config as config_mod
from zap_mcp.auth import hash_token
from zap_mcp.policy import Policy, PolicyError
from zap_mcp.server import build_mcp

TEST = "testphp.example.test"
BOTH = Policy(frozenset({HOST, TEST}), (r"(?i)logout",), http_hosts=frozenset({TEST}))


def test_default_is_https_only_even_for_test_host():
    p = Policy(frozenset({TEST}))
    with pytest.raises(PolicyError, match="Only https"):
        p.check_target(f"http://{TEST}/")


def test_listed_test_host_allows_http_and_normalises():
    assert BOTH.check_target(f"http://{TEST}/") == f"http://{TEST}/"
    assert BOTH.check_target(f"http://{TEST.upper()}:80/a?b=1#f") == f"http://{TEST}/a?b=1"


@pytest.mark.parametrize("url", [
    f"http://{HOST}/",                     # allowed but not listed: still https-only
    "http://evil.example/",                # not allowed at all
    f"http://{TEST}:8080/",                # non-default http port
    f"http://{TEST}:443/",
    f"http://user@{TEST}/",                # credentials
    f"ftp://{TEST}/",
    f"http://{TEST}.evil.example/",
    f"http://{TEST}/logout.php",           # exclusion still applies
])
def test_http_refusals(url):
    with pytest.raises(PolicyError):
        BOTH.check_target(url)


def test_https_still_works_for_listed_host_but_is_normalised_to_http():
    # A listed test host is http-only in ZAP's context, so https input is rewritten to http.
    assert BOTH.check_target(f"https://{TEST}/") == f"http://{TEST}/"
    assert BOTH.check_target(f"https://{HOST}/x") == f"https://{HOST}/x"


def test_include_regexes_follow_scheme():
    inc = BOTH.context_include_regexes()
    assert f"^http://{TEST.replace('.', chr(92) + '.')}(:80)?/.*" in inc
    assert f"^https://{HOST.replace('.', chr(92) + '.')}(:443)?/.*" in inc
    assert not any(r.startswith(f"^http://{HOST.split('.')[0]}") for r in inc)


def test_in_scope_url_checks_scheme_per_host():
    assert BOTH.in_scope_url(f"http://{TEST}/x")
    assert not BOTH.in_scope_url(f"https://{TEST}/x")
    assert BOTH.in_scope_url(f"https://{HOST}/x")
    assert not BOTH.in_scope_url(f"http://{HOST}/x")
    assert BOTH.site_urls() == [f"https://{HOST}", f"http://{TEST}"]  # sorted by host


def test_http_host_must_be_in_allowed_hosts():
    with pytest.raises(ValueError, match="not in allowed_hosts"):
        Policy(frozenset({HOST}), http_hosts=frozenset({TEST}))


def _server(tmp_path):
    s = dataclasses.replace(_settings(tmp_path), policy=BOTH)
    fake = FakeZap()
    fake.alerts_data = [
        {"risk": "High", "alert": "SQLi", "pluginId": "40018", "url": f"http://{TEST}/a",
         "param": "q"},
        {"risk": "Low", "alert": "wrong scheme", "url": f"https://{TEST}/b"},
        {"risk": "Low", "alert": "other", "url": "http://other.example/x"},
    ]
    return build_mcp(s, zap=fake), fake


def test_server_spider_alerts_and_report_use_http_site(tmp_path):
    mcp, fake = _server(tmp_path)
    assert _call(mcp, "setup_context")["ok"]
    assert _call(mcp, "start_spider", target_url=f"http://{TEST}/")["ok"]
    assert ("spider", (f"http://{TEST}/",)) in fake.calls
    out = _call(mcp, "start_spider", target_url=f"http://{HOST}/")
    assert out["ok"] is False and "https" in out["error"]
    alerts = _call(mcp, "get_alerts")["result"]
    assert {a["name"] for a in alerts["alerts"]} == {"SQLi"}
    assert ("alerts", (f"http://{TEST}",)) in fake.calls
    assert _call(mcp, "export_report", name="r3", fmt="json")["ok"]
    gen = [c for c in fake.calls if c[0] == "generate"][0]
    assert gen[1][1] == f"https://{HOST}|http://{TEST}"
    assert API_KEY not in (tmp_path / "r3.json").read_text(encoding="utf-8")


def _cfg(tmp_path, **over):
    cfg = {"allowed_hosts": [HOST], "report_dir": str(tmp_path),
           "user_token_hashes": {"alice": hash_token("t")},
           "legacy_static_tokens": True, **over}
    cfg = with_real_target(cfg)
    p = tmp_path / "config.json"
    p.write_text(json.dumps(cfg), encoding="utf-8")
    return str(p)


def test_config_default_off(tmp_path, monkeypatch, no_policy_gate):
    monkeypatch.setenv("ZAP_API_KEY", "k")
    s = config_mod.load_settings(_cfg(tmp_path))
    assert s.policy.http_hosts == frozenset()


def test_config_listed_host(tmp_path, monkeypatch, no_policy_gate):
    # Round 5c (Sentinel R5b-H1): a public or internal name can no longer be self-declared
    # as a test host; loopback is allowed, other names only through the admin policy.
    monkeypatch.setenv("ZAP_API_KEY", "k")
    with pytest.raises(SystemExit, match="R5b-H1"):
        config_mod.load_settings(_cfg(tmp_path, allowed_hosts=[HOST, TEST],
                                      test_hosts_allow_http=[TEST]))
    s = config_mod.load_settings(_cfg(tmp_path, allowed_hosts=[HOST, "localhost"],
                                      test_hosts_allow_http=["localhost:3000"]))
    assert s.policy.http_hosts == frozenset({"localhost"})


def test_config_refuses_unlisted_http_host(tmp_path, monkeypatch):
    monkeypatch.setenv("ZAP_API_KEY", "k")
    with pytest.raises(SystemExit, match="not in allowed_hosts"):
        config_mod.load_settings(_cfg(tmp_path, test_hosts_allow_http=[TEST]))
