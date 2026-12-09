"""Round 6: policy-controlled capabilities (write scanning, authenticated scanning, API
import), the job queue, baselines and the ops endpoints. Every test here checks a control:
the MCP client / user config / environment cannot widen the admin policy, credentials never
appear in results, audit or logs, and the in-ZAP guard fails closed."""
import json
import logging
import os
import shutil
import subprocess
import time
from dataclasses import replace
from pathlib import Path

import pytest
from starlette.testclient import TestClient
from test_server import HOST, FakeZap, _call, _settings, _tools

from zap_mcp import audit, guard
from zap_mcp import capability as cap
from zap_mcp.capability import CapabilityError, load_capabilities
from zap_mcp.policy import Policy, PolicyError
from zap_mcp.server import OpsEdge, build_mcp
from zap_mcp.setup import DEFAULT_EXCLUSIONS

ROOT = Path(__file__).resolve().parent.parent
LAB = "localhost"
USER_VAL = "r6-unit-user-Zq81x"
PASS_VAL = "S3cr3t-Pa55-r6-unit-7Qw"


@pytest.fixture(autouse=True)
def _creds(monkeypatch):
    monkeypatch.setenv("ZAP_API_KEY", "k")
    monkeypatch.setenv("R6_TEST_USER", USER_VAL)
    monkeypatch.setenv("R6_TEST_PASS", PASS_VAL)


def _now_ms():
    return int(time.time() * 1000)


def _iso(ms):
    from datetime import datetime, timezone
    return datetime.fromtimestamp(ms / 1000, tz=timezone.utc).isoformat()


def _pol():
    return Policy(frozenset({HOST, LAB}), tuple(DEFAULT_EXCLUSIONS), frozenset({LAB}),
                  ((LAB, 3401),))


def _profile(host=HOST, **over):
    p = {"type": "json", "login_url": f"https://{host}/rest/user/login",
         "login_body": '{"email":"{%username%}","password":"{%password%}"}',
         "username_ref": {"type": "env", "name": "R6_TEST_USER"},
         "password_ref": {"type": "env", "name": "R6_TEST_PASS"},
         "logged_in_regex": "authentication", "dedicated_test_account": True}
    if host != LAB:
        # Round 6b (Sentinel R6-M2): a non-test auth profile needs a logged-out
        # indicator, a window and the approval block.
        now = _now_ms()
        p.update(logged_out_regex="(?i)unauthori[sz]ed",
                 window={"start": _iso(now - 3600_000), "end": _iso(now + 3600_000)},
                 approval={"ticket": "CHG-1", "approved_by": "approving-authority",
                           "owner_signoff": "STAGING owner", "test_account": "zapmcp-test1"})
    p.update(over)
    return p


def _real_write(**over):
    now = _now_ms()
    w = {"methods": ["POST"], "allow_paths": ["^/api/Feedbacks/?$"],
         "deny_paths": ["(?i)/admin"], "max_rps": 2, "max_requests": 50,
         "auth_profile": "staging-test",
         "window": {"start": _iso(now - 3600_000), "end": _iso(now + 3600_000)},
         "approval": {"ticket": "CHG-1", "approved_by": "approving-authority",
                      "owner_signoff": "STAGING owner",
                      "test_account": "zapmcp-test1", "backups_verified": True}}
    w.update(over)
    return w


def _sp(**over):
    sp = {"allowed_hosts": [HOST], "auth_profiles": {"staging-test": _profile()},
          "write_scanning": {HOST: _real_write()}}
    sp.update(over)
    return sp


# ============================================================ policy cannot be widened
@pytest.mark.parametrize("key", ["write_scanning", "auth_profiles", "api_import_dir"])
def test_user_config_cannot_set_policy_capabilities(key):
    with pytest.raises(CapabilityError, match="admin system policy"):
        load_capabilities({key: {}}, None, _pol())


def test_lab_write_scanning_refused_for_non_test_host():
    with pytest.raises(CapabilityError, match="not a test host"):
        load_capabilities({"lab_write_scanning": {HOST: {}}}, None, _pol())


def test_lab_auth_profile_refused_for_non_test_host():
    with pytest.raises(CapabilityError, match="not a test host"):
        load_capabilities({"lab_auth_profiles": {"x": _profile()}}, None, _pol())


def test_lab_capabilities_need_admin_opt_in_when_a_policy_exists():
    raw = {"lab_write_scanning": {LAB: {}}}
    with pytest.raises(CapabilityError, match="allow_lab_capabilities"):
        load_capabilities(raw, {"allowed_hosts": [LAB]}, _pol())
    caps = load_capabilities(raw, {"allowed_hosts": [LAB], "allow_lab_capabilities": True},
                             _pol())
    assert caps.write[LAB].source == "lab_config"


def test_lab_write_cannot_shadow_system_policy():
    sp = _sp(allow_lab_capabilities=True)
    sp["write_scanning"][LAB] = {"methods": ["POST"]}
    with pytest.raises(CapabilityError, match="already set by the system policy"):
        load_capabilities({"lab_write_scanning": {LAB: {"methods": ["PUT"]}}}, sp, _pol())


def test_real_write_policy_accepted_with_full_approval_and_defaults_to_dry_run():
    caps = load_capabilities({}, _sp(), _pol())
    w = caps.write[HOST]
    assert w.dry_run is True and w.methods == ("POST",) and w.auth_profile == "staging-test"
    assert w.window_ms and w.max_rps == 2


@pytest.mark.parametrize("over, match", [
    ({"allow_paths": ["^/"]}, "no catch-all"),
    ({"allow_paths": [".*"]}, "anchored"),
    ({"allow_paths": []}, "no catch-all"),
    ({"auth_profile": None}, "auth_profile is mandatory"),
    ({"window": None}, "maintenance window"),
    ({"max_rps": 6}, "max_rps"),
    ({"max_requests": 5001}, "max_requests"),
    ({"methods": ["GET"]}, "subset"),
    ({"methods": ["TRACE"]}, "subset"),
    ({"bogus": 1}, "unknown keys"),
])
def test_real_write_policy_refusals(over, match):
    sp = _sp()
    sp["write_scanning"][HOST] = {k: v for k, v in _real_write(**over).items() if v is not None}
    with pytest.raises(CapabilityError, match=match):
        load_capabilities({}, sp, _pol())


def test_real_write_window_longer_than_12h_refused():
    now = _now_ms()
    sp = _sp()
    sp["write_scanning"][HOST]["window"] = {"start": _iso(now), "end": _iso(now + 13 * 3600_000)}
    with pytest.raises(CapabilityError, match="12 hours"):
        load_capabilities({}, sp, _pol())


@pytest.mark.parametrize("missing", ["ticket", "approved_by", "owner_signoff", "test_account",
                                     "backups_verified"])
def test_real_write_needs_every_approval_item(missing):
    sp = _sp()
    sp["write_scanning"][HOST]["approval"].pop(missing)
    with pytest.raises(CapabilityError, match="approval"):
        load_capabilities({}, sp, _pol())


def test_backups_verified_must_be_true_not_a_string():
    sp = _sp()
    sp["write_scanning"][HOST]["approval"]["backups_verified"] = "yes"
    with pytest.raises(CapabilityError, match="backups_verified"):
        load_capabilities({}, sp, _pol())


def test_real_write_profile_must_be_dedicated_test_account():
    sp = _sp(auth_profiles={"staging-test": _profile(dedicated_test_account=False)})
    with pytest.raises(CapabilityError, match="dedicated_test_account"):
        load_capabilities({}, sp, _pol())


@pytest.mark.parametrize("bad", [
    {"password": "hunter2"}, {"username": "bob"}, {"token": "x"},
    {"password_ref": "hunter2"}, {"password_ref": {"type": "literal", "value": "x"}},
    {"username_ref": {"type": "env", "name": "lower"}},
    {"password_ref": {"type": "file", "path": "relative.txt"}},
    {"login_url": f"https://{HOST}/login?next=/"},
    {"login_url": "https://evil.example/login"},
    {"logged_in_regex": ""},
    {"login_body": "user=x"},
    {"session": "header", "session_headers": "Authorization: Bearer abcdefghijklmnopqrstu"},
])
def test_auth_profile_refusals(bad):
    with pytest.raises(CapabilityError):
        load_capabilities({}, {"allowed_hosts": [HOST],
                               "auth_profiles": {"p": _profile(**bad)}}, _pol())


def test_file_secret_ref_must_be_private(tmp_path):
    f = tmp_path / "pw"
    f.write_text("pw-value-1234")
    os.chmod(f, 0o644)
    ref = cap.SecretRef.parse({"type": "file", "path": str(f)}, "x")
    with pytest.raises(PolicyError, match="chmod 600"):
        ref.resolve()
    os.chmod(f, 0o600)
    assert ref.resolve() == "pw-value-1234"


def test_load_settings_refuses_write_scanning_in_user_config(tmp_path, no_policy_gate):
    from zap_mcp import config as config_mod
    p = tmp_path / "c.json"
    p.write_text(json.dumps({"allowed_hosts": [LAB], "test_hosts_allow_http": [LAB],
                             "test_host_ports": {LAB: 3401}, "mode": "stdio",
                             "report_dir": str(tmp_path / "r"),
                             "write_scanning": {LAB: {}}}))
    with pytest.raises(SystemExit, match="admin system policy"):
        config_mod.load_settings(str(p))


def test_no_tool_accepts_credentials_methods_or_paths(tmp_path):
    forbidden = {"username", "password", "token", "secret", "credentials", "methods",
                 "allow_paths", "deny_paths", "write_scanning", "dry_run", "max_rps",
                 "file_path", "path", "login_body", "approval", "headers", "cookie"}
    for t in _tools(build_mcp(_settings(tmp_path), zap=FakeZap())).values():
        props = set((t.inputSchema or {}).get("properties", {}))
        assert not props & forbidden, (t.name, props & forbidden)


# ============================================================ guard (Python mirror)
def _caps_lab(**w):
    raw = {"lab_write_scanning": {LAB: {"methods": ["POST", "PUT"], "allow_paths": ["^/api/"],
                                        "deny_paths": ["(?i)/api/Users"], "max_rps": 10,
                                        "max_requests": 12, **w}},
           "lab_auth_profiles": {"lab": _profile(host=LAB, login_url=f"http://{LAB}:3401/rest/user/login",
                                                 dedicated_test_account=False)}}
    return load_capabilities(raw, None, _pol())


def _cfg(**w):
    return guard.guard_config(_pol(), guard.SAFE_METHODS, _caps_lab(**w))


ORIGIN = f"http://{LAB}:3401"


def test_write_needs_open_gate():
    cfg, st = _cfg(), {}
    assert guard.decide(cfg, "POST", f"{ORIGIN}/api/Feedbacks", _now_ms(), st) == "write_closed"
    st["zmg.wo.0"] = "2"
    assert guard.decide(cfg, "POST", f"{ORIGIN}/api/Feedbacks", _now_ms(), st) is None
    assert guard.parse_write_log(st["zmg.wlog"], 0)[0]["kind"] == "sent"


@pytest.mark.parametrize("method, path, why", [
    ("DELETE", "/api/Feedbacks/1", "method"),          # method not in the write policy
    ("POST", "/rest/basket/1", "write_path"),          # not on the allow-list
    ("POST", "/api/Users", "write_deny"),
    ("POST", "/api/%55sers", "write_deny"),            # deny list checks decoded forms
    ("POST", "/api/../admin", "write_path"),
    ("POST", "/api/%2e%2e/x", "write_path"),
    ("POST", "/api//x", "write_path"),
    ("POST", "/api/x;jsessionid=1", "write_path"),
    ("POST", "/api/logout", "exclusion"),              # 5g exclusions still apply first
    ("GET", "/api/logout", "exclusion"),
    ("GET", "/api/Feedbacks", None),
])
def test_write_verdicts(method, path, why):
    st = {"zmg.wo.0": "2"}
    assert guard.decide(_cfg(), method, f"{ORIGIN}{path}", _now_ms(), st) == why


def test_unsafe_method_to_non_write_host_is_blocked():
    cfg = _cfg()
    assert guard.decide(cfg, "POST", f"https://{HOST}/api/x", _now_ms(),
                        {"zmg.wo.0": "2"}) == "method"


def test_cap_rate_window_and_backlog():
    cfg, now = _cfg(), _now_ms()
    st = {"zmg.wo.0": "2"}
    assert guard.decide(cfg, "POST", f"{ORIGIN}/api/a", now, st) is None
    # 10 rps with an auth profile on the host: wire factor 4 -> 400 ms, 12 / 4 = 3 writes
    assert cfg["write"][ORIGIN]["wire_factor"] == 4
    assert guard.decide(cfg, "POST", f"{ORIGIN}/api/a", now + 10, st) == "write_rate"
    assert guard.decide(cfg, "POST", f"{ORIGIN}/api/a", now + 300, st) == "write_rate"
    assert guard.decide(cfg, "POST", f"{ORIGIN}/api/a", now + 400, st) is None
    assert guard.decide(cfg, "POST", f"{ORIGIN}/api/a", now + 800, st) is None
    assert st["zmg.wn.0"] == "12"
    assert guard.decide(cfg, "POST", f"{ORIGIN}/api/a", now + 1200, st) == "write_cap"
    st2 = {"zmg.wo.0": "2", "zmg.wseq": str(guard.WRITE_BACKLOG)}
    assert guard.decide(cfg, "POST", f"{ORIGIN}/api/a", now, st2) == "write_backlog"
    pol = _pol()
    caps = _caps_lab()
    w = replace(caps.write[LAB], window_ms=(now + 1000, now + 2000))
    cfgw = guard.guard_config(pol, guard.SAFE_METHODS, replace(caps, write={LAB: w}))
    assert guard.decide(cfgw, "POST", f"{ORIGIN}/api/a", now, {"zmg.wo.0": "2"}) == "write_window"


def test_dry_run_blocks_but_records():
    cfg, st = _cfg(dry_run=True), {"zmg.wo.0": "2"}
    assert guard.decide(cfg, "POST", f"{ORIGIN}/api/a", _now_ms(), st) == "dry_run"
    assert guard.parse_write_log(st["zmg.wlog"], 0)[0]["kind"] == "dry"


def test_login_post_allowed_only_to_exact_login_path():
    cfg = _cfg()
    st = {}
    assert guard.decide(cfg, "POST", f"{ORIGIN}/rest/user/login", _now_ms(), st,
                        initiator=5) is None
    assert guard.parse_write_log(st["zmg.wlog"], 0)[0]["kind"] == "auth"
    assert guard.decide(cfg, "POST", f"{ORIGIN}/rest/user/login?x=1", _now_ms(),
                        {}, initiator=5) == "write_closed"
    assert guard.decide(cfg, "POST", f"{ORIGIN}/rest/user/login2", _now_ms(), {},
                        initiator=5) == "write_closed"
    # Found in the r6 head-to-head: the active scanner attacks the login URL too. Only ZAP's
    # own login (authentication initiators 5 and 14) is exempt; scanner, spider, proxy and
    # AJAX POSTs to the login path are ordinary writes.
    for init in (1, 2, 3, 10, 15):
        assert guard.decide(cfg, "POST", f"{ORIGIN}/rest/user/login", _now_ms(), {},
                            initiator=init) == "write_closed", init
    # host without a write policy: only the login path
    base = guard.guard_config(_pol(), guard.SAFE_METHODS, load_capabilities(
        {"lab_auth_profiles": {"lab": _profile(host=LAB, login_url=f"http://{LAB}:3401/login",
                                               dedicated_test_account=False)}}, None, _pol()))
    assert guard.decide(base, "POST", f"{ORIGIN}/login", _now_ms(), {}, initiator=14) is None
    assert guard.decide(base, "POST", f"{ORIGIN}/login", _now_ms(), {}) == "method"
    assert guard.decide(base, "POST", f"{ORIGIN}/other", _now_ms(), {}, initiator=5) == "method"


def test_wire_factor_and_minimum_cap():
    """ZAP re-sends approved requests below the listener layer (re-login + resend, 401
    challenge retry), so the cap and the rate are charged per wire request."""
    plain = load_capabilities({"lab_write_scanning": {LAB: {
        "methods": ["POST"], "allow_paths": ["^/api/"], "max_rps": 10,
        "max_requests": 4}}}, None, _pol())
    cfg = guard.guard_config(_pol(), guard.SAFE_METHODS, plain)
    w = cfg["write"][ORIGIN]
    assert (w["wire_factor"], w["min_interval_ms"]) == (2, 200)
    st = {"zmg.wo.0": "2"}
    now = _now_ms()
    assert guard.decide(cfg, "POST", f"{ORIGIN}/api/a", now, st) is None
    assert guard.decide(cfg, "POST", f"{ORIGIN}/api/a", now + 200, st) is None
    assert guard.decide(cfg, "POST", f"{ORIGIN}/api/a", now + 400, st) == "write_cap"
    with pytest.raises(CapabilityError, match="max_requests"):
        load_capabilities({"lab_write_scanning": {LAB: {
            "methods": ["POST"], "allow_paths": ["^/api/"], "max_requests": 3}}}, None, _pol())


def test_no_capabilities_is_exactly_5g():
    cfg = guard.guard_config(_pol(), guard.SAFE_METHODS, None)
    assert cfg["write"] == {} and cfg["auth"] == {}
    assert guard.decide(cfg, "POST", f"{ORIGIN}/api/a", _now_ms(), {"zmg.wo.0": "2"}) == "method"


# ============================================================ guard parity in GraalJS
def _graal_cp():
    return os.environ.get("ZAP_MCP_GRAAL_CP")


PARITY_CASES = [
    ("GET", "/", ""), ("GET", "/api/logout", ""), ("HEAD", "/x", ""),
    ("POST", "/api/Feedbacks", ""), ("POST", "/api/Feedbacks", "zmg.wo.0=2"),
    ("PUT", "/api/Feedbacks/1", "zmg.wo.0=2"), ("DELETE", "/api/Feedbacks/1", "zmg.wo.0=2"),
    ("PATCH", "/api/Feedbacks/1", "zmg.wo.0=2"), ("POST", "/rest/basket", "zmg.wo.0=2"),
    ("POST", "/api/Users", "zmg.wo.0=2"), ("POST", "/api/%55sers", "zmg.wo.0=2"),
    ("POST", "/api/%2555sers", "zmg.wo.0=2"), ("POST", "/api/../admin", "zmg.wo.0=2"),
    ("POST", "/api/%2e%2e/admin", "zmg.wo.0=2"), ("POST", "/api/%2E./x", "zmg.wo.0=2"),
    ("POST", "/api//x", "zmg.wo.0=2"), ("POST", "/api/x;a=b", "zmg.wo.0=2"),
    ("POST", "/api/x%5cy", "zmg.wo.0=2"), ("POST", "/api/x%2fy", "zmg.wo.0=2"),
    ("POST", "/api/x?q=1", "zmg.wo.0=2"), ("POST", "/api/x?q=/api/Users", "zmg.wo.0=2"),
    ("POST", "/api/logout", "zmg.wo.0=2"), ("POST", "/api/Log%4Fut", "zmg.wo.0=2"),
    ("POST", "/api/a", "zmg.wo.0=2;zmg.wn.0=3"), ("POST", "/api/a", "zmg.wo.0=2;zmg.wn.0=9"),
    ("POST", "/api/a", "zmg.wo.0=2;zmg.wt.0=NOW-1"),
    ("POST", "/api/a", "zmg.wo.0=2;zmg.wt.0=NOW-60000"),
    ("POST", "/api/a", f"zmg.wo.0=2;zmg.wseq={guard.WRITE_BACKLOG}"),
    ("POST", "/api/a", f"zmg.wo.0=2;zmg.wseq={guard.WRITE_BACKLOG};zmg.wack=10"),
    ("POST", "/api/a", "zmg.wo.0=0"), ("POST", "/api/a", "zmg.wo.0=true"),
    ("POST", "/rest/user/login", ""), ("POST", "/rest/user/login?x=1", ""),
    ("POST", "/rest/user/login", "", "5"), ("POST", "/rest/user/login", "", "14"),
    ("POST", "/rest/user/login", "", "1"), ("POST", "/rest/user/login", "zmg.wo.0=2", "2"),
    ("POST", "/rest/user/login?x=1", "", "5"), ("POST", "/rest/user/login/", "", "5"),
    ("POST", "/rest/user/login/", ""), ("POST", "/REST/user/login", ""),
    ("TRACE", "/api/a", "zmg.wo.0=2"), ("OPTIONS", "/api/a", ""),
    ("post", "/api/a", "zmg.wo.0=2"),
    # Round 6d (R6c-L3): path+query longer than guard.MAX_WRITE_PQ refused before regexes
    ("POST", "/api/" + "a" * 2043, "zmg.wo.0=2"), ("POST", "/api/" + "a" * 2044, "zmg.wo.0=2"),
    ("POST", "/api/a?" + "q" * 2041, "zmg.wo.0=2"), ("POST", "/api/a?" + "q" * 2042, "zmg.wo.0=2"),
    ("GET", "/api/" + "a" * 3000, ""),
    # Round 6b: the gate holds the scan's initiator (R6-L1); 3 = spider
    ("POST", "/api/a", "zmg.wo.0=1"), ("POST", "/api/a", "zmg.wo.0=3"),
    ("POST", "/api/a", "zmg.wo.0=3", "3"), ("POST", "/api/a", "zmg.wo.0=2", "3"),
    ("POST", "/api/a", "zmg.wo.0=2", "6"), ("POST", "/api/a", "zmg.wo.0=2", "1"),
    ("POST", "/api/a", "zmg.wo.0=2", "10"), ("POST", "/api/a", "zmg.wo.0=", "2"),
    # R6-L2: path-only allow match, %3b / %00 / overlong UTF-8 refused
    ("POST", "/api/x%3bjsessionid=1", "zmg.wo.0=2"), ("POST", "/api/x%3Bj", "zmg.wo.0=2"),
    ("POST", "/api/x%00", "zmg.wo.0=2"), ("POST", "/api/%c0%ae%c0%ae/x", "zmg.wo.0=2"),
    ("POST", "/api/%C0%AF", "zmg.wo.0=2"), ("POST", "/api/%e0%80%ae", "zmg.wo.0=2"),
    ("POST", "/api/%f0%80%80%ae", "zmg.wo.0=2"), ("POST", "/x?a=/api/b", "zmg.wo.0=2"),
    ("POST", "/api/%25", "zmg.wo.0=2"), ("POST", "/api/a%09b", "zmg.wo.0=2"),
    # R6-M2: login window / budget / rate; R6-I1: empty query and '?' in a fragment
    ("POST", "/rest/user/login", "zmg.ln.0=99999", "5"),
    ("POST", "/rest/user/login", "zmg.ln.0=100000", "5"),
    ("POST", "/rest/user/login", "zmg.lt.0=NOW-10", "5"),
    ("POST", "/rest/user/login", "zmg.lt.0=NOW-5000", "14"),
    ("POST", "/rest/user/login?", "", "5"), ("POST", "/rest/user/login?", "", "14"),
    ("POST", "/rest/user/login#a?b", "", "5"), ("POST", "/rest/user/login#frag", "", "5"),
    ("POST", "/rest/user/login",
     f"zmg.wseq={guard.WRITE_BACKLOG}", "5"),
    # round 6b lab finding: ZAP's login-page GET (auth initiators) is metered too
    ("GET", "/rest/user/login", "", "5"), ("GET", "/rest/user/login", "zmg.lg.0=NOW-10", "5"),
    ("GET", "/rest/user/login", "zmg.lg.0=NOW-10", "14"),
    ("GET", "/rest/user/login", "zmg.lg.0=NOW-5000", "5"),
    ("GET", "/rest/user/login", "zmg.lg.0=NOW-10", "2"), ("GET", "/x", "zmg.lg.0=NOW-10", "5"),
    ("GET", "/api/logout", "zmg.lg.0=NOW-10", "5"), ("HEAD", "/", "zmg.lg.0=NOW-10", "14"),
    # round 6c (I-6b-5): a latched write-log gap blocks writes and logins (write_gap)
    ("POST", "/api/a", "zmg.wo.0=2;zmg.gap=3-4"), ("POST", "/api/a", "zmg.wo.0=0;zmg.gap=3-4"),
    ("POST", "/api/logout", "zmg.wo.0=2;zmg.gap=3-4"), ("POST", "/api/a", "zmg.wo.0=2;zmg.gap="),
    ("POST", "/rest/user/login", "zmg.gap=1-1", "5"),
    ("GET", "/rest/user/login", "zmg.gap=1-1", "5"),
    ("GET", "/x", "zmg.gap=1-1", "2"),
    # Round 6e (R6d-L1/L2): the whole URL is capped at guard.MAX_URL_LEN (2048) for every
    # method before any regex runs. ORIGIN is 21 characters.
    ("GET", "/" + "a" * 2026, ""), ("GET", "/" + "a" * 2027, ""),
    ("HEAD", "/" + "a" * 2027, ""), ("OPTIONS", "/" + "a" * 2027, ""),
    ("GET", "/x?" + "q" * 2024, ""), ("GET", "/x?" + "q" * 2025, ""),
    ("GET", "/logout/" + "a" * 2019, ""), ("GET", "/logout/" + "a" * 2020, ""),
    ("POST", "/api/" + "a" * 2022, "zmg.wo.0=2"), ("POST", "/api/" + "a" * 2023, "zmg.wo.0=2"),
    ("POST", "/rest/user/login?" + "q" * 2011, "", "5"),
    ("GET", "/admin/" * 300, ""), ("GET", "/x?action=" * 210, ""),
]


@pytest.mark.skipif(not _graal_cp() or shutil.which("java") is None and
                    not os.environ.get("ZAP_MCP_JAVA"),
                    reason="needs ZAP_MCP_GRAAL_CP (zap jar + lib + graaljs libs)")
@pytest.mark.parametrize("dry", [False, True])
def test_guard_parity_real_js_in_graal(tmp_path, dry):
    """The generated guard script runs in GraalJS on ZAP's own HttpMessage / URI /
    ScriptVars classes; every verdict and state change must equal guard.decide()."""
    pol = _pol()
    caps = _caps_lab(dry_run=dry)
    js = tmp_path / "guard.js"
    js.write_text(guard.render(pol, guard.SAFE_METHODS, caps), encoding="utf-8")
    cases = [(c[0], f"{ORIGIN}{c[1]}", c[2], c[3] if len(c) > 3 else "2")
             for c in PARITY_CASES]
    cases += [("POST", f"https://{HOST}/api/a", "zmg.wo.0=2", "2"),
              ("POST", "http://evil.example/api/a", "zmg.wo.0=2", "2"),
              ("GET", f"http://{LAB}:3999/", "", "2")]
    (tmp_path / "cases.tsv").write_text("\n".join("\t".join(c) for c in cases) + "\n",
                                        encoding="utf-8")
    java = os.environ.get("ZAP_MCP_JAVA") or shutil.which("java") or "java"
    out = subprocess.run(  # noqa: S603  # nosec B603 - fixed argv
        [java, "-cp", _graal_cp(), "-Dpolyglot.engine.WarnInterpreterOnly=false",
         "GuardGraalParity", str(js), str(tmp_path / "cases.tsv")],
        capture_output=True, timeout=300, check=True)
    lines = [x[2:] for x in out.stdout.decode().splitlines() if x.startswith("R\t")]
    assert len(lines) == len(cases), out.stderr.decode()[-2000:]
    cfg = guard.guard_config(pol, guard.SAFE_METHODS, caps)
    bad = []
    for (m, url, s, init), line in zip(cases, lines, strict=True):
        reason, wseq, wn, final_host, ln, rec_init = line.split("\t")
        st, now = {}, _now_ms()
        for kv in filter(None, s.split(";")):
            k, v = kv.split("=", 1)
            st[k] = str(now - int(v[4:])) if v.startswith("NOW-") else v
        py = guard.decide(cfg, m, url, now, st, initiator=int(init)) or "SENT"
        recs = guard.parse_write_log(st.get("zmg.wlog", ""), 0)
        py_state = (str(st.get("zmg.wseq")) if "zmg.wseq" in st else "null",
                    str(st.get("zmg.wn.0")) if "zmg.wn.0" in st else "null",
                    str(st.get("zmg.ln.0")) if "zmg.ln.0" in st else "null",
                    str(recs[-1]["initiator"]) if recs else "null")
        if (reason, wseq, wn, ln, rec_init) != (py, *py_state):
            bad.append((m, url, s, line, py, py_state))
        # a blocked request (incl. dry-run) never leaves for the target
        if reason != "SENT":
            assert final_host == "blocked.zap-mcp.invalid", (m, url, line)
        else:
            assert final_host != "blocked.zap-mcp.invalid"
    assert bad == [], "\n".join(map(repr, bad))
    if dry:
        assert all(line.split("\t")[0] != "SENT" or c[0] in ("GET", "HEAD", "OPTIONS")
                   or "/rest/user/login" in c[1] for c, line in zip(cases, lines, strict=True))


# ============================================================ server integration
class R6Zap(FakeZap):
    """FakeZap plus the round-6 ZAP calls."""

    def __init__(self):
        super().__init__()
        self.active_done = True
        self.url_list = [f"https://{HOST}/"]

    def active_status(self, sid):
        return 100 if self.active_done else 50

    def set_auth_method(self, cid, method, params):
        self._rec("auth_method", method, params)

    def set_logged_in_indicator(self, cid, regex):
        self._rec("logged_in", regex)

    def set_logged_out_indicator(self, cid, regex):
        self._rec("logged_out", regex)

    def set_session_management(self, cid, method, params=""):
        self._rec("session", method, params)

    def users(self, cid):
        return []

    def new_user(self, cid, name):
        self._rec("new_user", name)
        return "7"

    def set_user_credentials(self, cid, uid, params):
        self._rec("credentials", "<set>")   # the real call carries them to ZAP only
        self.cred_params = params

    def set_user_enabled(self, cid, uid, enabled):
        self._rec("user_enabled", enabled)

    def authenticate_as_user(self, cid, uid, li, lo=""):
        self._rec("authenticate", uid)
        return {"status": 200, "logged_in": True, "logged_out": False}

    def active_scan_as_user(self, url, cid, uid, policy):
        self._rec("active_as_user", url, uid)
        return "21"

    def spider_as_user(self, url, cid, uid):
        self._rec("spider_as_user", url, uid)
        return "11"

    def set_scan_delay(self, ms):
        self._rec("delay", ms)
        return ms

    def urls(self, base):
        return list(self.url_list)

    def import_openapi_file(self, file, target, cid):
        self._rec("import_openapi", file, target)
        self.url_list.append(f"https://{HOST}/api/new")
        return []

    def active_scan_alert_ids(self, sid):
        return []


def _r6_settings(tmp_path, sp=None, raw=None):
    s = _settings(tmp_path)
    pol = Policy(frozenset({HOST}), tuple(DEFAULT_EXCLUSIONS))
    caps = load_capabilities(raw or {}, sp if sp is not None else _sp(), pol)
    return replace(s, policy=pol, capabilities=caps, jobs_db=tmp_path / "jobs.db")


def _ready(tmp_path, zap=None, **kw):
    zap = zap or R6Zap()
    mcp = build_mcp(_r6_settings(tmp_path, **kw), zap=zap)
    out = _call(mcp, "setup_context")
    assert out["ok"], out
    return mcp, zap


def test_setup_context_closes_write_gates_and_self_tests_unsafe_method(tmp_path):
    mcp, zap = _ready(tmp_path)
    assert zap.global_vars.get("zmg.wo.0") == "0"
    sent = [a[0] for c, a in zap.calls if c == "send_raw"]
    assert any("zap-mcp-selftest" in u for u in sent)
    assert int(zap.global_vars.get("zmg.r.method", 0)) >= 1


def test_scan_capabilities_shows_refs_never_values(tmp_path):
    mcp, _ = _ready(tmp_path)
    out = json.dumps(_call(mcp, "scan_capabilities"))
    assert "R6_TEST_PASS" in out or "[REDACTED]" in out
    assert PASS_VAL not in out and USER_VAL not in out


def test_setup_auth_never_leaks_credentials(tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    mcp, zap = _ready(tmp_path)
    out = _call(mcp, "setup_auth", profile="staging-test")
    assert out["ok"] and out["result"]["verified"] is True
    text = json.dumps(out) + caplog.text + json.dumps(zap.calls)
    assert PASS_VAL not in text and USER_VAL not in text
    assert PASS_VAL in zap.cred_params   # only ZAP receives them
    # unknown profile
    bad = _call(mcp, "setup_auth", profile="nope")
    assert not bad["ok"] and PASS_VAL not in json.dumps(bad)


def test_credential_echo_in_zap_error_is_redacted(tmp_path, caplog):
    class Leaky(R6Zap):
        def authenticate_as_user(self, *a):
            from zap_mcp.zap_client import ZapError
            raise ZapError(f"login failed for {USER_VAL} / {PASS_VAL}")
    caplog.set_level(logging.DEBUG)
    mcp, _ = _ready(tmp_path, zap=Leaky())
    out = _call(mcp, "setup_auth", profile="staging-test")
    assert not out["ok"]
    assert PASS_VAL not in json.dumps(out) + caplog.text
    assert USER_VAL not in json.dumps(out) + caplog.text


def test_write_scan_refused_without_verified_test_account(tmp_path):
    mcp, zap = _ready(tmp_path)
    out = _call(mcp, "start_active_scan", target_url=f"https://{HOST}/")
    assert not out["ok"] and "test account" in out["error"]
    assert zap.global_vars.get("zmg.wo.0") == "0"
    # safe_only narrows back to GET/HEAD/OPTIONS and runs
    ok = _call(mcp, "start_active_scan", target_url=f"https://{HOST}/", safe_only=True)
    assert ok["ok"] and ok["result"]["writes"] is None
    assert zap.global_vars.get("zmg.wo.0") == "0"


def test_write_scan_opens_gate_only_while_running(tmp_path, caplog):
    caplog.set_level(logging.INFO)
    zap = R6Zap()
    mcp, _ = _ready(tmp_path, zap=zap)
    assert _call(mcp, "setup_auth", profile="staging-test")["ok"]
    zap.active_done = False
    out = _call(mcp, "start_active_scan", target_url=f"https://{HOST}/", authenticated=True)
    assert out["ok"], out
    assert out["result"]["writes"]["dry_run"] is True
    assert zap.global_vars["zmg.wo.0"] == "2"     # R6-L1: gate = active-scanner initiator
    assert ("delay", (500,)) in zap.calls       # 2 rps -> 500 ms
    assert ("active_as_user", (f"https://{HOST}/", "7")) in zap.calls
    mcp.zap_mcp_watchdog_tick()
    assert zap.global_vars["zmg.wo.0"] == "2"   # still running
    zap.active_done = True
    mcp.zap_mcp_watchdog_tick()
    assert zap.global_vars["zmg.wo.0"] == "0"
    gates = [json.loads(r.getMessage()) for r in caplog.records
             if '"event":"write_gate"' in r.getMessage()]
    assert [g["open"] for g in gates] == [True, False]


def test_write_scan_refused_outside_window(tmp_path):
    now = _now_ms()
    sp = _sp()
    sp["write_scanning"][HOST]["window"] = {"start": _iso(now + 3600_000),
                                            "end": _iso(now + 7200_000)}
    mcp, zap = _ready(tmp_path, sp=sp)
    # Round 6b (R6-M2 / N2): a write host's logins share its window, so the login is
    # refused too (it was allowed in round 6).
    out = _call(mcp, "setup_auth", profile="staging-test")
    assert not out["ok"] and "window" in out["error"]
    out = _call(mcp, "start_active_scan", target_url=f"https://{HOST}/")
    assert not out["ok"] and "maintenance window" in out["error"]


def test_write_records_are_audited_and_acked_and_audit_failure_blocks(tmp_path, caplog,
                                                                      monkeypatch):
    caplog.set_level(logging.INFO)
    mcp, zap = _ready(tmp_path)
    zap.global_vars["zmg.wlog"] = (f"1\tdry\tPOST\t2\thttps://{HOST}/api/Feedbacks/?email=a@b.c\n"
                                   f"2\tsent\tPUT\t2\thttps://{HOST}/api/Feedbacks/9")
    zap.global_vars["zmg.wseq"] = "2"
    mcp.zap_mcp_write_pump()
    recs = [json.loads(r.getMessage()) for r in caplog.records
            if '"event":"write_request"' in r.getMessage()]
    assert [r["write_seq"] for r in recs] == [1, 2]
    assert "a@b.c" not in json.dumps(recs)            # non-test host: URL template only
    assert zap.global_vars["zmg.wack"] == "2"
    # audit log failing: nothing acknowledged
    zap.global_vars["zmg.wlog"] += f"\n3\tsent\tPOST\t2\thttps://{HOST}/api/Feedbacks"
    zap.global_vars["zmg.wseq"] = "3"
    real = audit.emit

    def failing(event, level=logging.INFO):
        if event.get("event") == "write_request":
            raise audit.AuditWriteError("disk full")
        return real(event, level)
    monkeypatch.setattr(audit, "emit", failing)
    mcp.zap_mcp_write_pump()
    assert zap.global_vars["zmg.wack"] == "2"


def test_import_api_definition_scope_rechecked(tmp_path):
    imp = tmp_path / "imports"
    imp.mkdir()
    sp = _sp(api_import_dir=str(imp))
    good = {"openapi": "3.0.0", "servers": [{"url": f"https://{HOST}/api"}],
            "paths": {"/Feedbacks": {"get": {}, "post": {}}, "/logout": {"get": {}}}}
    evil = {"openapi": "3.0.0", "servers": [{"url": "https://evil.example/"}],
            "paths": {"/x": {"get": {}}}}
    (imp / "good.json").write_text(json.dumps(good))
    (imp / "evil.json").write_text(json.dumps(evil))
    (imp / "spec.yaml").write_text("openapi: 3.0.0\n")
    os.symlink("/etc/passwd", imp / "link.json")
    mcp, zap = _ready(tmp_path, sp=sp)
    out = _call(mcp, "import_api_definition", kind="openapi", name="good.json")
    assert out["ok"], out
    assert out["result"]["endpoints_in_scope"] == 1 and out["result"]["endpoints_excluded"] == 1
    for name, msg in [("evil.json", "outside the approved scope"), ("spec.yaml", "JSON"),
                      ("link.json", "not found"), ("../x.json", ""), ("/etc/passwd", "")]:
        r = _call(mcp, "import_api_definition", kind="openapi", name=name)
        assert not r["ok"] and msg in r["error"], (name, r)
    r = _call(mcp, "import_api_definition", kind="openapi", url="https://evil.example/o.json",
              target_url=f"https://{HOST}/")
    assert not r["ok"]


def test_import_disabled_without_policy_dir(tmp_path):
    mcp, _ = _ready(tmp_path)
    r = _call(mcp, "import_api_definition", kind="openapi", name="a.json")
    assert not r["ok"] and "not enabled" in r["error"]


def test_job_queue_runs_full_scan_and_limits(tmp_path):
    zap = R6Zap()
    mcp, _ = _ready(tmp_path, zap=zap, sp={"allowed_hosts": [HOST]})
    out = _call(mcp, "queue_scan", target_url=f"https://{HOST}/")
    assert out["ok"], out
    jid = out["result"]["job_id"]
    for _ in range(5):
        mcp.zap_mcp_watchdog_tick()
    st = _call(mcp, "job_status", job_id=jid)["result"]
    assert st["state"] == "finished" and st["summary"]["by_risk"]
    names = [c for c, _ in zap.calls]
    assert names.index("spider") < names.index("ajax") < names.index("active")
    lst = _call(mcp, "list_jobs")["result"]
    assert lst["count"] == 1
    assert not _call(mcp, "job_status", job_id="../../x")["ok"]


def test_job_queue_per_user_queued_limit(tmp_path):
    mcp, _ = _ready(tmp_path, sp={"allowed_hosts": [HOST]})
    s = mcp.zap_mcp_jobs
    s.max_queued_user = 2
    assert _call(mcp, "queue_scan", target_url=f"https://{HOST}/")["ok"]
    assert _call(mcp, "queue_scan", target_url=f"https://{HOST}/")["ok"]
    r = _call(mcp, "queue_scan", target_url=f"https://{HOST}/")
    assert not r["ok"] and "limit" in r["error"]
    assert not _call(mcp, "queue_scan", target_url="https://evil.example/")["ok"]


def test_jobs_interrupted_on_restart(tmp_path):
    from zap_mcp.jobs import JobStore
    db = tmp_path / "jobs.db"
    s = JobStore(db)
    j = s.enqueue("os:tester", "tester", "active", f"https://{HOST}/", {}, resume=False)
    k = s.enqueue("os:tester", "tester", "active", f"https://{HOST}/", {}, resume=True)
    s.mark(j["id"], "running", zap_instance="old")
    s.mark(k["id"], "running", zap_instance="old")
    assert oct(db.stat().st_mode & 0o777) == "0o600"
    mcp = build_mcp(_r6_settings(tmp_path, sp={"allowed_hosts": [HOST]}), zap=R6Zap())
    assert mcp.zap_mcp_jobs.get(j["id"])["state"] == "interrupted"
    assert mcp.zap_mcp_jobs.get(k["id"])["state"] == "queued"


def test_baseline_and_diff(tmp_path):
    zap = R6Zap()
    mcp, _ = _ready(tmp_path, zap=zap, sp={"allowed_hosts": [HOST]})
    zap.alerts_data = [{"risk": "High", "alert": "SQLi", "pluginId": "40018",
                        "url": f"https://{HOST}/a", "param": "q"}]
    assert _call(mcp, "save_baseline", name="b1")["ok"]
    assert not _call(mcp, "save_baseline", name="b1")["ok"]   # no overwrite
    zap.alerts_data = zap.alerts_data + [{"risk": "Medium", "alert": "XSS",
                                          "pluginId": "40012", "url": f"https://{HOST}/b",
                                          "param": "secretparam"}]
    d = _call(mcp, "diff_baseline", name="b1")
    assert d["ok"], d
    r = d["result"]
    assert (r["new"], r["fixed"], r["unchanged"]) == (1, 0, 1)
    assert "secretparam" not in json.dumps(d)                 # summary rows only
    assert not _call(mcp, "save_baseline", name="../x")["ok"]


def test_healthz_and_metrics_token(tmp_path):
    import hashlib
    s = replace(_r6_settings(tmp_path, sp={"allowed_hosts": [HOST]}),
                metrics_token_sha256=hashlib.sha256(b"m" * 40).hexdigest())

    async def inner(scope, receive, send):
        await send({"type": "http.response.start", "status": 204, "headers": []})
        await send({"type": "http.response.body", "body": b""})
    edge = OpsEdge(inner, s, None)
    c = TestClient(edge)
    if True:
        assert c.get("/healthz").json() == {"status": "ok"}
        assert c.get("/metrics").status_code == 401
        assert c.get("/metrics", headers={"Authorization": "Bearer wrong"}).status_code == 401
        r = c.get("/metrics", headers={"Authorization": "Bearer " + "m" * 40})
        assert r.status_code == 200 and "zap_mcp" in r.text
        assert c.post("/healthz").status_code == 405
        assert c.get("/mcp").status_code == 204
    edge2 = OpsEdge(inner, replace(s, metrics_token_sha256=None), None)
    c = TestClient(edge2)
    if True:
        assert c.get("/metrics").status_code == 404


def test_metrics_token_needs_32_chars(tmp_path, monkeypatch, no_policy_gate):
    from zap_mcp import config as config_mod
    monkeypatch.setenv("R6_METRICS", "short")
    p = tmp_path / "c.json"
    p.write_text(json.dumps({"allowed_hosts": [LAB], "test_hosts_allow_http": [LAB],
                             "test_host_ports": {LAB: 3401}, "mode": "stdio",
                             "report_dir": str(tmp_path / "r"),
                             "metrics": {"token_source": {"type": "env",
                                                          "name": "R6_METRICS"}}}))
    with pytest.raises(SystemExit, match="32"):
        config_mod.load_settings(str(p))
