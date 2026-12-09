"""Round 5: regression tests for the Sentinel review of round 4 (H-1..H-4, M-1..M-8, L-*).

Each test targets one finding with a distinct scenario (L-9), not another matrix case.
"""
import json
import logging
import os
import re
import threading
from dataclasses import replace
from pathlib import Path
from urllib.parse import unquote

import pytest
from _idp import OAUTH_RAW, FakeJwks, Key, mint
from _r5 import AUDIT_KEY, install_system_policy, with_real_target
from starlette.testclient import TestClient
from test_round4_oauth import _init, _tool
from test_server import HOST, FakeZap, _call, _settings

from zap_mcp import audit, guard
from zap_mcp import config as config_mod
from zap_mcp.audit import HashChain, verify_lines
from zap_mcp.oauth import ACCESS_SCOPE, JwtTokenVerifier, OAuthSettings, denial_reason
from zap_mcp.policy import Policy, zap_exclude_regex
from zap_mcp.redaction import RedactionTimeout, redact_text, redact_text_bounded
from zap_mcp.server import AuditEdge, build_app, build_mcp
from zap_mcp.setup import DEFAULT_EXCLUSIONS
from zap_mcp.state import StateStore

KEY = Key("k1")
OAUTH = OAuthSettings.from_config({**OAUTH_RAW, "admin_roles": ["ZapMcp.Admin"]})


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


def _mcp(tmp_path, zap=None, **over):
    s = replace(_settings(tmp_path), **over)
    return build_mcp(s, zap=zap or FakeZap())


# =============================================================== H-1 spider forms + guard
def test_h1_spider_form_options_are_off_and_read_back_before_every_spider(tmp_path):
    zap = FakeZap()
    mcp = _mcp(tmp_path, zap)
    assert _call(mcp, "setup_context")["ok"]
    assert _call(mcp, "start_spider", target_url=f"https://{HOST}/")["ok"]
    forms = [a for c, a in zap.calls if c == "spider_forms"]
    assert forms == [(False, False), (False, False)]  # setup + before the spider run


def test_h1_spider_refused_when_zap_does_not_hold_form_settings(tmp_path):
    class Sticky(FakeZap):
        def set_spider_forms(self, process, post):
            return {"process": True, "post": True}  # ZAP ignored the change

    mcp = _mcp(tmp_path, Sticky())
    out = _call(mcp, "setup_context")
    assert out["ok"] is False and "spider form settings" in out["error"]
    assert _call(mcp, "start_spider", target_url=f"https://{HOST}/")["ok"] is False


def test_h1_guard_script_written_private_and_only_safe_methods(tmp_path):
    zap = FakeZap()
    out = _call(_mcp(tmp_path, zap), "setup_context")
    assert out["ok"] and out["result"]["guard"]["self_test"] == "blocked"
    script = tmp_path / ".zap-mcp-guard" / "current" / "zap-mcp-guard.js"
    body = script.read_text(encoding="utf-8")
    cfg = json.loads(re.search(r"var CFG = (\{.*\});", body).group(1))
    assert cfg["methods"] == ["GET", "HEAD", "OPTIONS"]
    assert cfg["origins"] == [f"https://{HOST}"]
    if os.name == "posix":
        assert (script.stat().st_mode & 0o777) == 0o600
    loads = [a for c, a in zap.calls if c == "load_script"]
    assert loads == [(guard.GUARD_SCRIPT_NAME, str(script))]


def test_h1_no_scan_when_guard_self_test_is_not_blocked(tmp_path):
    zap = FakeZap()
    zap.guard_works = False
    mcp = _mcp(tmp_path, zap)
    out = _call(mcp, "setup_context")
    assert out["ok"] is False and "did not block" in out["error"]
    assert not [c for c, _ in zap.calls if c == "new_context"]
    assert _call(mcp, "start_active_scan", target_url=f"https://{HOST}/")["ok"] is False


def test_h1_guard_with_script_error_is_refused(tmp_path):
    class Broken(FakeZap):
        def scripts(self):
            return [{"name": guard.GUARD_SCRIPT_NAME, "enabled": "true", "error": "true"}]

    out = _call(_mcp(tmp_path, Broken()), "setup_context")
    assert out["ok"] is False and "did not load cleanly" in out["error"]


def test_h1_guard_path_uses_zap_side_report_dir(tmp_path):
    zap = FakeZap()
    _call(_mcp(tmp_path, zap, zap_report_dir="/zap/wrk"), "setup_context")
    loads = [a for c, a in zap.calls if c == "load_script"]
    assert loads[0][1] == "/zap/wrk/.zap-mcp-guard/current/zap-mcp-guard.js"


def test_h1_guard_counters_in_zap_status(tmp_path):
    zap = FakeZap()
    mcp = _mcp(tmp_path, zap)
    _call(mcp, "setup_context")
    g = _call(mcp, "zap_status")["result"]["guard"]
    # round 6: a third self-test (unsafe method) is blocked as well
    assert g["enabled"] and g["origin"] == 1 and g["exclusion"] == 1 and g["blocked"] == 3


# =============================================================== H-3 exclusion parity
def _guard_verdict(policy: Policy, url: str) -> bool:
    """Python model of the guard script's exclusion check (full URL, Java matches())."""
    pats = [re.compile(zap_exclude_regex(p), re.IGNORECASE) for p in policy.exclusion_regexes]
    c = url
    for _ in range(4):
        if any(p.fullmatch(c) for p in pats):
            return True
        d = unquote(c)
        if d == c:
            break
        c = d
    return False


SENTINEL_BYPASSES = [
    "/logout?x=1", "/%6cogout", "/LOGOUT", "/Logout?next=/", "/%254cogout", "/log-out",
    "/logoff", "/signoff", "/sign_out", "/session/end", "/account/close", "/orders/7/cancel",
    "/api/cancel?id=1", "/form/submit", "/requests/9/approve", "/user-delete?id=4",
    "/users/4/delete", "/admin/users/4/remove", "/x?action=delete&id=1", "/x?op=Approve",
    "/api/do?cmd=submit", "/password/reset", "/forgot-password", "/checkout", "/pay",
    "/api/transfer", "/notify", "/send-email", "/rest/user/delete", "/a/b.delete",
]
BENIGN = ["/", "/search?q=shoes", "/profile", "/rest/products/search?q=apple",
          "/api/Products/1", "/assets/public/images/x.png", "/admin/report", "/#/about"]


def test_h3_guard_and_python_agree_on_sentinel_bypass_list():
    pol = Policy(frozenset({HOST}), tuple(DEFAULT_EXCLUSIONS))
    for path in SENTINEL_BYPASSES:
        url = f"https://{HOST}{path}"
        assert pol.is_excluded(url), path
        assert _guard_verdict(pol, url), path
    for path in BENIGN:
        url = f"https://{HOST}{path}"
        assert not pol.is_excluded(url) and not _guard_verdict(pol, url), path


def test_h3_context_exclusions_are_documented_path_only_but_guard_sees_query():
    # ZAP's Context.isExcluded drops the query string: the context alone cannot block
    # ?action=delete. The guard runs on the full URL, so it does.
    pol = Policy(frozenset({HOST}), tuple(DEFAULT_EXCLUSIONS))
    url = f"https://{HOST}/x?action=delete"
    ctx = [re.compile(p) for p in pol.context_exclude_regexes()]
    assert not any(p.fullmatch(url.split("?")[0]) for p in ctx)
    assert _guard_verdict(pol, url)


# =============================================================== H-2 scan ownership
def _app(tmp_path, zap):
    s = replace(_settings(tmp_path), mode="http", oauth=OAUTH)
    return build_app(s, zap=zap, token_verifier=JwtTokenVerifier(OAUTH, FakeJwks(KEY)))


def _session(c, token):
    r, h = _init(c, token)
    assert r.status_code == 200, r.text
    h["mcp-session-id"] = r.headers["mcp-session-id"]
    return h


def test_h2_other_scanner_cannot_read_or_stop_my_scan_admin_can(tmp_path):
    class Running(FakeZap):
        def active_status(self, sid):
            return 50

    zap = Running()
    with TestClient(_app(tmp_path, zap), base_url="http://127.0.0.1:8765") as c:
        alice = _session(c, mint(KEY, user="alice@agency.example"))
        bob = _session(c, mint(KEY, user="bob@agency.example"))
        admin = _session(c, mint(KEY, user="ops@agency.example", roles=["ZapMcp.Admin"]))
        assert _tool(c, alice, "setup_context", {})["ok"]
        sid = _tool(c, alice, "start_active_scan", {"target_url": f"https://{HOST}/"}, 3)
        sid = sid["result"]["scan_id"]
        for name, args in (("scan_status", {"kind": "active", "scan_id": sid}),
                           ("get_alerts", {"scan_id": sid}),
                           ("get_alerts", {}),
                           ("export_report", {"name": "bob-report"}),
                           ("stop_active_scan", {"scan_id": sid})):
            out = _tool(c, bob, name, args, 4)
            assert out["ok"] is False, (name, out)
        assert not [a for n, a in zap.calls if n == "stop"]
        assert _tool(c, alice, "scan_status", {"kind": "active", "scan_id": sid}, 5)["ok"]
        assert _tool(c, admin, "get_alerts", {}, 6)["ok"]
        assert _tool(c, admin, "stop_active_scan", {"scan_id": sid}, 7)["ok"]


def test_h2_same_display_name_different_oid_is_a_different_owner(tmp_path):
    zap = FakeZap()
    with TestClient(_app(tmp_path, zap), base_url="http://127.0.0.1:8765") as c:
        real = _session(c, mint(KEY, user="alice@agency.example"))
        fake = _session(c, mint(KEY, user="alice@agency.example",
                                extra={"oid": "attacker-oid"}))
        _tool(c, real, "setup_context", {})
        sid = _tool(c, real, "start_active_scan",
                    {"target_url": f"https://{HOST}/"}, 3)["result"]["scan_id"]
        out = _tool(c, fake, "scan_status", {"kind": "active", "scan_id": sid}, 4)
        assert out["ok"] is False and "another user" in out["error"]


def test_h2_alerts_by_scan_id_come_from_that_scan_only(tmp_path):
    zap = FakeZap()
    zap.alert_ids_by_scan = {"20": ["0"]}
    mcp = _mcp(tmp_path, zap)
    _call(mcp, "setup_context")
    _call(mcp, "start_active_scan", target_url=f"https://{HOST}/")
    out = _call(mcp, "get_alerts", scan_id="20")["result"]
    assert [a["name"] for a in out["alerts"]] == ["SQLi"] and out["scan_id"] == "20"
    assert not [c for c, _ in zap.calls if c == "alerts"]  # no session-wide read


def test_h2_owner_list_survives_pruning_of_finished_records(tmp_path):
    st = StateStore(tmp_path / "s.json")
    st.record("active", "1", "bob", "u", 1, owner="oid-b@t")
    st.end("active", "1", "finished")
    for i in range(2, 260):
        st.record("active", str(i), "alice", "u", 1, owner="oid-a@t")
        st.end("active", str(i), "finished")
    assert st.get("active", "1") is None  # pruned
    assert "oid-b@t" in StateStore(tmp_path / "s.json").owners()


# =============================================================== H-4 audit chain
_KEY = AUDIT_KEY.encode()


def _chain(n=6, key=_KEY):
    ch = HashChain(key=key)
    return [ch.seal({"event": "e", "i": i}) for i in range(n)]


def test_h4_deleting_first_last_or_middle_line_is_detected():
    lines = _chain()
    keys = {audit.key_id_for(AUDIT_KEY.encode()): AUDIT_KEY.encode()}
    head = json.loads(lines[-1])
    assert verify_lines(lines, keys, require_mac=True)[0]
    assert not verify_lines(lines[1:], keys)[0]                      # first
    assert not verify_lines(lines[:2] + lines[3:], keys)[0]          # middle
    ok, _, msg = verify_lines(lines[:-1], keys, expect_head=f"{head['seq']}:{head['hash']}")
    assert not ok                                                    # last (needs head)


def test_h4_inserted_line_and_unchained_line_fail():
    lines = _chain()
    forged = json.dumps({"event": "forged"})
    assert not verify_lines(lines[:3] + [forged] + lines[3:])[0]
    assert not verify_lines(lines + [forged])[0]


def test_h4_full_recompute_without_the_key_fails_mac_check():
    lines = _chain()
    edited = [json.loads(x) for x in lines]
    edited[2]["event"] = "nothing-to-see"
    ch = HashChain(key=b"attacker-does-not-have-the-real-key-000000")
    recomputed = []
    for r in edited:
        ev = {k: v for k, v in r.items() if k not in ("ts", "seq", "prev_hash", "hash",
                                                     "mac", "key_id")}
        recomputed.append(ch.seal(ev))
    assert verify_lines(recomputed)[0]  # unkeyed: internally consistent ...
    keys = {audit.key_id_for(AUDIT_KEY.encode()): AUDIT_KEY.encode()}
    assert not verify_lines(recomputed, keys, require_mac=True)[0]  # ... but not genuine


def test_h4_anchor_allows_archived_prefix():
    lines = _chain()
    third = json.loads(lines[2])
    assert not verify_lines(lines[3:])[0]
    assert verify_lines(lines[3:], anchor=f"{third['seq']}:{third['hash']}")[0]


def test_h4_startup_refuses_a_log_truncated_behind_the_head_file(tmp_path):
    log, head = tmp_path / "a.log", tmp_path / "a.head.json"
    lines = _chain(4)
    log.write_text("\n".join(lines[:3]) + "\n", encoding="utf-8")
    audit.write_head(head, json.loads(lines[3]))
    with pytest.raises(audit.AuditIntegrityError, match="does not match the head"):
        audit.check_head(log, head)


def test_h4_verifier_cli_requires_mac(tmp_path):
    import subprocess
    import sys
    log = tmp_path / "a.log"
    log.write_text("\n".join(_chain(3, key=None)) + "\n", encoding="utf-8")
    tool = Path(__file__).resolve().parents[1] / "tools" / "verify_audit_chain.py"
    env = {**os.environ, "K": AUDIT_KEY}
    argv = [sys.executable, str(tool), str(log), "--key-env", "K", "--require-mac"]
    r = subprocess.run(argv, capture_output=True, text=True, env=env)  # noqa: S603
    assert r.returncode != 0


# =============================================================== M-1 elicitation required
def test_m1_required_refuses_scan_when_client_cannot_elicit(tmp_path, records):
    zap = FakeZap()
    mcp = _mcp(tmp_path, zap, confirm_scans="required")
    _call(mcp, "setup_context")
    for tool, args in (("start_active_scan", {}), ("start_spider", {}),
                       ("start_spider", {"ajax": True})):
        out = _call(mcp, tool, target_url=f"https://{HOST}/", **args)
        assert out["ok"] is False and "elicitation" in out["error"], tool
    assert not [c for c, _ in zap.calls if c in ("active", "spider", "ajax")]
    refusals = [r for r in records if r.get("event") == "elicitation"]
    assert len(refusals) == 3 and all(len(r["message_sha256"]) == 64 for r in refusals)


def test_m1_test_host_still_runs_without_elicitation(tmp_path):
    pol = Policy(frozenset({"localhost"}), tuple(DEFAULT_EXCLUSIONS),
                 http_hosts=frozenset({"localhost"}),
                 http_ports=(("localhost", 3000),))
    mcp = _mcp(tmp_path, policy=pol, confirm_scans="required")
    _call(mcp, "setup_context")
    assert _call(mcp, "start_spider", target_url="http://localhost:3000/")["ok"]


# =============================================================== M-2 guardrails
def _write(tmp_path, cfg):
    p = tmp_path / "c.json"
    p.write_text(json.dumps(cfg), encoding="utf-8")
    return str(p)


@pytest.fixture
def zapkey(monkeypatch):
    monkeypatch.setenv("ZAP_API_KEY", "k")


BASE = {"allowed_hosts": [HOST], "oauth": OAUTH_RAW}


@pytest.mark.parametrize("over,needle", [
    ({"active_scan_rules": [40018, 40014]}, "deny-listed rules [40014]"),
    ({"exclusion_regexes": ["(?i)/logout"]}, "every default exclusion"),
    ({"zap_side_limits": False}, "zap_side_limits"),
    ({"confirm_scans": "off"}, "confirm_scans must be 'required'"),
    ({"request_guard": "off"}, "request_guard"),
    ({"spider_forms": True}, "spider_forms"),
    ({"allowed_methods": ["GET", "POST"]}, "allowed_methods"),
    ({"audit": {"syslog": {"host": "s", "port": 1}}}, "hmac_key_source"),
    ({"audit": {"hmac_key_source": {"type": "env", "name": "ZAP_MCP_TEST_AUDIT_KEY"}}},
     "audit forwarding"),
])
def test_m2_real_target_settings_cannot_be_relaxed(tmp_path, zapkey, over, needle, no_policy_gate):
    cfg = with_real_target({**BASE, "report_dir": str(tmp_path), **over})
    with pytest.raises(SystemExit, match=re.escape(needle)):
        config_mod.load_settings(_write(tmp_path, cfg))


def test_m2_all_test_hosts_may_relax(tmp_path, zapkey, no_policy_gate):
    cfg = {"allowed_hosts": ["localhost"], "test_hosts_allow_http": ["localhost:3000"],
           "report_dir": str(tmp_path), "oauth": OAUTH_RAW, "confirm_scans": "off",
           "request_guard": "off", "spider_forms": True, "zap_side_limits": False}
    s = config_mod.load_settings(_write(tmp_path, cfg))
    assert s.all_test_hosts and s.request_guard == "off"


def test_m2_stdio_needs_admin_owned_policy_pinning_hosts(tmp_path, zapkey, monkeypatch):
    cfg = with_real_target({"allowed_hosts": [HOST], "mode": "stdio",
                            "report_dir": str(tmp_path)})
    with pytest.raises(SystemExit, match="admin-owned system policy"):
        config_mod.load_settings(_write(tmp_path, cfg))
    install_system_policy(tmp_path, monkeypatch, ["other.example.com"])
    with pytest.raises(SystemExit, match="not permitted by the system policy"):
        config_mod.load_settings(_write(tmp_path, cfg))
    install_system_policy(tmp_path, monkeypatch, [HOST], allowed_rule_profiles=["minimal"])
    with pytest.raises(SystemExit, match="not allowed by the system policy"):
        config_mod.load_settings(_write(tmp_path, cfg))
    install_system_policy(tmp_path, monkeypatch, [HOST], max={"max_active_scan_minutes": 60})
    with pytest.raises(SystemExit, match="exceeds the system policy cap"):
        config_mod.load_settings(_write(tmp_path, {**cfg, "max_active_scan_minutes": 90}))
    install_system_policy(tmp_path, monkeypatch, [HOST])
    assert config_mod.load_settings(_write(tmp_path, cfg)).system_policy


@pytest.mark.skipif(os.name != "posix", reason="POSIX ownership check")
def test_m2_user_writable_policy_file_is_refused(tmp_path, zapkey, monkeypatch):
    p = tmp_path / "policy.json"
    p.write_text(json.dumps({"allowed_hosts": [HOST]}), encoding="utf-8")
    monkeypatch.setenv(config_mod.SYSTEM_POLICY_ENV, str(p))
    monkeypatch.setattr(config_mod, "running_as_admin", lambda: True)  # R5c-M1
    if os.getuid() == 0:
        pytest.skip("root owns everything")
    with pytest.raises(SystemExit, match="writable by the current user"):
        config_mod.load_system_policy()


# =============================================================== M-3 identity
def _verify(token, settings=OAUTH):
    holder = {}
    tok = denial_reason.set(holder)
    try:
        return JwtTokenVerifier(settings, FakeJwks(KEY)).verify_sync(token), holder.get("reason")
    finally:
        denial_reason.reset(tok)


@pytest.mark.parametrize("missing", ["tenant_id", "required_scopes"])
def test_m3_tenant_and_scope_are_mandatory(missing):
    with pytest.raises(ValueError, match=missing):
        OAuthSettings.from_config({k: v for k, v in OAUTH_RAW.items() if k != missing})


def test_m3_email_is_not_an_identity_claim():
    with pytest.raises(ValueError, match="email"):
        OAuthSettings.from_config({**OAUTH_RAW, "user_claims": ["email", "upn"]})
    at, _ = _verify(mint(KEY, user="x", extra={"email": "ceo@agency.example"},
                         drop=("preferred_username",)))
    assert at.claims["zap_mcp_user"] != "ceo@agency.example"


def test_m3_app_only_and_oidless_tokens_are_rejected():
    assert _verify(mint(KEY, extra={"idtyp": "app"})) == (None, "app_only_token")
    assert _verify(mint(KEY, drop=("oid",))) == (None, "missing_claim:oid")


def test_m3_owner_is_oid_at_tid_and_lifetime_defaults_to_60():
    at, _ = _verify(mint(KEY))
    assert at.claims["zap_mcp_owner"] == "oid-alice@agency.example@test-tenant"
    assert OAUTH.max_lifetime_minutes == 60  # round 6f (MAU-05)
    assert _verify(mint(KEY, exp_in=120 * 60))[1] == "lifetime_too_long"


# =============================================================== M-4 / L-1 redaction
def test_m4_phone_dob_and_undashed_ssn_redacted_by_default(tmp_path):
    _mcp(tmp_path)  # configure_pii from Settings defaults
    out = redact_text("call 410-555-0199, DOB: 03/14/1961, SSN 123456789, order 123456789")
    assert "410-555-0199" not in out and "03/14/1961" not in out
    assert "SSN 123456789" not in out and "order 123456789" in out


def test_m4_sentinel_probe_identifiers_after_keywords():
    # From the Sentinel p4 probe re-run against round 5.
    assert redact_text("ssn_value 123456789") == "ssn_value [REDACTED-ID]"
    assert redact_text("MA ID: 12345678901") == "MA ID: [REDACTED-ID]"
    assert redact_text("order 123456789") == "order 123456789"


def test_l1_secret_shapes_redacted():
    aws = "AKIA" + "ABCDEFGHIJKLMNOP"  # fake, built at run time so secret scanners skip the source
    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----"
    text = (f"{pem} {aws} https://svc:hunter2@db.example/x "
            '<input name="__VIEWSTATE" value="dDwtMTA4NzE=" />')
    out = redact_text(text)
    for leaked in ("MIIabc", aws, "hunter2", "dDwtMTA4NzE="):
        assert leaked not in out, leaked


# =============================================================== M-5 rate limits
def test_m5_auth_failures_get_429_and_one_aggregate_record(tmp_path, records):
    s = replace(_settings(tmp_path), mode="http", oauth=OAUTH, auth_failures_per_minute=8)
    app = build_app(s, zap=FakeZap(), token_verifier=JwtTokenVerifier(OAUTH, FakeJwks(KEY)))
    with TestClient(app, base_url="http://127.0.0.1:8765") as c:
        codes = [_init(c, "garbage")[0].status_code for _ in range(12)]
        app.flush_all()
    assert codes[:8] == [401] * 8 and set(codes[8:]) == {429}
    detail = [r for r in records if r.get("event") == "auth_denied"]
    agg = [r for r in records if r.get("event") == "auth_denied_aggregate"]
    assert len(detail) == AuditEdge.DETAIL_DENIALS_PER_MINUTE
    assert agg and agg[0]["failures"] == 8 and agg[0]["rate_limited"] == 4


def test_m5_window_resets_after_a_minute(tmp_path):
    now = [0.0]
    s = replace(_settings(tmp_path), mode="http", oauth=OAUTH, auth_failures_per_minute=1)
    edge = AuditEdge(build_app(s, zap=FakeZap(), token_verifier=JwtTokenVerifier(
        OAUTH, FakeJwks(KEY))).app.app, s, clock=lambda: now[0])  # round 6: OpsEdge > AuditEdge
    edge.zap_mcp = None
    with TestClient(edge, base_url="http://127.0.0.1:8765") as c:
        assert _init(c, "bad")[0].status_code == 401
        assert _init(c, "bad")[0].status_code == 429
        now[0] = 61.0
        assert _init(c, "bad")[0].status_code == 401


def test_m5_per_user_tool_call_limit(tmp_path):
    mcp = _mcp(tmp_path, tool_calls_per_minute=3)
    outs = [_call(mcp, "zap_status") for _ in range(5)]
    assert [o["ok"] for o in outs] == [True, True, True, False, False]
    assert "Rate limit" in outs[-1]["error"]


# =============================================================== M-6 bind aliases
@pytest.mark.parametrize("alias", ["0", "000.000.000.000", "0x0", "0.0", "::0"])
def test_m6_wildcard_aliases_resolve_and_are_refused(alias):
    with pytest.raises(SystemExit, match="all interfaces"):
        config_mod.check_bind({"bind_host": alias, "allow_non_loopback_bind": True,
                               "behind_tls_proxy": True})


# =============================================================== M-7 shared state
def test_m7_two_processes_share_the_state_file_without_lost_updates(tmp_path):
    path = tmp_path / "state.json"
    a, b = StateStore(path), StateStore(path)

    def work(store, prefix):
        for i in range(25):
            store.record("spider", f"{prefix}{i}", prefix, "u", 1, owner=prefix)

    t = [threading.Thread(target=work, args=(st, p)) for st, p in ((a, "a"), (b, "b"))]
    for x in t:
        x.start()
    for x in t:
        x.join()
    fresh = StateStore(path)
    assert len(fresh.running()) == 50
    a.end("spider", "b3", "stopped")
    assert b.get("spider", "b3")["end_reason"] == "stopped"  # b sees a's write


# =============================================================== M-8 audit fail-closed
def test_m8_success_record_names_what_was_done(tmp_path, records):
    mcp = _mcp(tmp_path, active_scan_rules=(40018,), rule_profile="custom")
    _call(mcp, "setup_context")
    _call(mcp, "start_active_scan", target_url=f"https://{HOST}/")
    done = [r for r in records if r.get("tool") == "start_active_scan" and r.get("ok")]
    res = done[0]["result"]
    assert res["scan_id"] == "20" and res["target"] == f"https://{HOST}/"
    assert res["enabled_rules"]["ids"] == [40018] and res["zap_limits"]


def test_m8_audit_write_failure_refuses_the_action(tmp_path, monkeypatch):
    zap = FakeZap()
    mcp = _mcp(tmp_path, zap)
    _call(mcp, "setup_context")

    def broken(event, level=logging.INFO):
        raise audit.AuditWriteError("disk full")

    monkeypatch.setattr(audit, "emit", broken)
    out = _call(mcp, "start_active_scan", target_url=f"https://{HOST}/")
    assert out["ok"] is False and "audit log cannot be written" in out["error"]
    assert not [c for c, _ in zap.calls if c == "active"]


def test_m8_scan_is_stopped_if_its_success_record_cannot_be_written(tmp_path, monkeypatch):
    zap = FakeZap()
    mcp = _mcp(tmp_path, zap)
    _call(mcp, "setup_context")
    real = audit.emit

    def fail_on_success(event, level=logging.INFO):
        if event.get("tool") == "start_active_scan" and event.get("ok") is True:
            raise audit.AuditWriteError("disk full")
        return real(event, level)

    monkeypatch.setattr(audit, "emit", fail_on_success)
    out = _call(mcp, "start_active_scan", target_url=f"https://{HOST}/")
    assert out["ok"] is False and "was stopped" in out["error"]
    assert ("stop", ("20",)) in zap.calls


def test_m8_file_handler_errors_raise(tmp_path):
    h = audit.file_handler(tmp_path / "x.log", 1 << 20, 2)
    h.stream.close()
    rec = logging.LogRecord("a", logging.INFO, "", 0, "msg", None, None)
    with pytest.raises(audit.AuditWriteError):  # write to a closed file
        h.emit(rec)


# =============================================================== L-2 bounded redaction
def test_l2_bounded_redaction_matches_and_times_out():
    text = "\n".join(f"<tr><td>password</td><td>pw{i}</td></tr>" for i in range(5000))
    assert redact_text_bounded(text, chunk=4096) == redact_text(text)
    ticks = iter(range(0, 10**6, 10))
    with pytest.raises(RedactionTimeout):
        redact_text_bounded(text, timeout_s=5, chunk=4096, clock=lambda: next(ticks))


def test_l2_text_report_size_cap(tmp_path):
    zap = FakeZap()
    zap.report_body = "x" * (2 * 1024 * 1024)
    mcp = _mcp(tmp_path, zap, max_text_report_mb=1)
    _call(mcp, "setup_context")
    out = _call(mcp, "export_report", name="big", fmt="html")
    assert out["ok"] is False and "1 MB limit" in out["error"]


# =============================================================== L-3 403
def test_l3_valid_token_without_role_gets_403(tmp_path, records):
    with TestClient(_app(tmp_path, FakeZap()), base_url="http://127.0.0.1:8765") as c:
        assert _init(c, mint(KEY, roles=[]))[0].status_code == 403
        assert _init(c, mint(KEY, scp="User.Read"))[0].status_code == 403
        assert _init(c, "not-a-jwt")[0].status_code == 401
    reasons = [r["reason"] for r in records if r.get("event") == "auth_denied"]
    assert reasons[:2] == ["insufficient_scope:no_zap_mcp_role",
                           "insufficient_scope:missing_scope"]
    assert ACCESS_SCOPE == "zap-mcp:access"


# =============================================================== L-5 ZAP version
def test_l5_old_zap_is_refused(tmp_path):
    class Old(FakeZap):
        def version(self):
            return "2.14.0"

    out = _call(_mcp(tmp_path, Old()), "setup_context")
    assert out["ok"] is False and "older than the required" in out["error"]


# =============================================================== guard robustness (live find)
def test_guard_global_var_keys_fit_zaps_30_character_limit():
    # Round-5 live run: a 33-character key made the script throw and ZAP disabled it.
    body = guard.render(Policy(frozenset({HOST}), tuple(DEFAULT_EXCLUSIONS)))
    keys = re.findall(r'"(zmg\.[^"]*)"', body)
    keys += [guard.var_reason(r) for r in guard.REASONS] + [guard.VAR_BLOCKED, guard.VAR_LAST]
    assert keys and all(len(k) < 30 for k in keys), keys
    assert "catch (e) { why = \"error\"; }" in body  # verdict errors block, not throw


def test_scan_refused_when_zap_disabled_the_guard_after_setup(tmp_path):
    zap = FakeZap()
    mcp = _mcp(tmp_path, zap)
    assert _call(mcp, "setup_context")["ok"]
    zap.loaded_scripts[guard.GUARD_SCRIPT_NAME].update(enabled="false", error="true")
    out = _call(mcp, "start_active_scan", target_url=f"https://{HOST}/")
    assert out["ok"] is False and "not loaded/enabled" in out["error"]
    assert not [c for c, _ in zap.calls if c == "active"]
    assert _call(mcp, "zap_status")["result"]["context_ready"] is False


def test_watchdog_stops_running_scans_when_guard_breaks(tmp_path):
    class Running(FakeZap):
        def active_status(self, sid):
            return 10

    zap = Running()
    mcp = _mcp(tmp_path, zap)
    _call(mcp, "setup_context")
    assert _call(mcp, "start_active_scan", target_url=f"https://{HOST}/")["ok"]
    zap.loaded_scripts[guard.GUARD_SCRIPT_NAME]["enabled"] = "false"
    acts = mcp.zap_mcp_watchdog_tick()
    assert acts and acts[0]["reason"] == "guard_unhealthy" and ("stop", ("20",)) in zap.calls


def test_zap_client_spider_form_readback_shape():
    # Live run 2 found the client returned ZAP's option names while the server expected
    # process/post, so setup_context refused (fail-closed). Pin the shape.
    from zap_mcp.zap_client import ZapClient

    z = ZapClient("http://127.0.0.1:8080", "k")
    held = {}
    z._json = lambda path, **p: held.__setitem__(path.split("setOption")[1].strip("/"),
                                                 p["Boolean"])
    z._value = lambda path, key: held[key]
    assert z.set_spider_forms(False, False) == {"process": False, "post": False}
    assert held == {"ProcessForm": "false", "PostForm": "false"}


def test_zap_client_missing_global_var_is_none_not_an_error():
    # Live run 3: ZAP answers a never-set global var with HTTP 400 {"code":"does_not_exist"};
    # zap_status failed after the scan. The client must map that code to None.
    from zap_mcp.zap_client import ZapClient

    class Resp:
        def __init__(self, status, body):
            self.status_code, self._body = status, body

        def iter_content(self, chunk_size=65536):
            yield self._body

        def close(self):
            pass

    class Sess:
        trust_env = False
        headers: dict = {}

        def __init__(self, resp):
            self.resp = resp

        def get(self, *a, **k):
            return self.resp

    z = ZapClient("http://127.0.0.1:8080", "k",
                  session=Sess(Resp(400, b'{"code":"does_not_exist","message":"Does Not Exist"}')))
    assert z.global_var("zmg.r.method") is None
    z = ZapClient("http://127.0.0.1:8080", "k",
                  session=Sess(Resp(400, b'{"code":"bad <script>","message":"x"}')))
    with pytest.raises(Exception, match=r"HTTP 400 for /JSON/script/view/globalVar/\.$"):
        z.global_var("zmg.r.method")


# =============================================================== L-4 / L-6 / L-8
_ROOT = Path(__file__).resolve().parent.parent


def test_l4_ci_actions_are_pinned_to_shas_and_downloads_are_checked():
    # Round 6f: the GitHub workflows live in .github/workflows/ (round 6f).
    for path in (".github/workflows/security.yml", ".github/workflows/release.yml",
                 "ci/gitlab-ci-security.yml"):
        text = (_ROOT / path).read_text()
        for ref in re.findall(r"uses:\s*(\S+)", text):
            assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", ref), ref
        installs = re.findall(r"pip install[^\n]*", text)
        assert installs and all("--require-hashes" in i for i in installs), installs
        assert not re.search(r"curl[^\n]*\|\s*tar", text)
        if "curl" in text:
            assert "sha256sum -c" in text
    lock = (_ROOT / "requirements-dev.lock").read_text()
    assert "--hash=sha256:" in lock


def test_l6_rotation_period_is_30_days():
    readme = (_ROOT / "README.md").read_text()
    assert "every 30 days" in readme
    assert not re.search(r"rotat\w*[^.\n]{0,80}\b90 days", readme)


def test_l8_tree_hash_is_stable_and_ignores_evidence_and_caches(tmp_path):
    import importlib.util
    spec = importlib.util.spec_from_file_location("tree_hash", _ROOT / "tools" / "tree_hash.py")
    th = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(th)
    (tmp_path / "a.py").write_text("x = 1\n")
    first = th.tree_hash(tmp_path)
    for junk in (".hypothesis/x", "evidence/run.log", "__pycache__/a.pyc", "REVIEW.md"):
        (tmp_path / junk).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / junk).write_text("noise")
    assert th.tree_hash(tmp_path) == first
    (tmp_path / "a.py").write_text("x = 2\n")
    assert th.tree_hash(tmp_path) != first
