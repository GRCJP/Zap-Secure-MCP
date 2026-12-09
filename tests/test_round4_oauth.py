"""C-1 / C-4: OAuth resource server, roles from claims, audit of denials (http mode)."""
import json
import logging

import jwt
import pytest
from _idp import AUDIENCE, OAUTH_RAW, RESOURCE, FakeJwks, Key, mint
from starlette.testclient import TestClient
from test_http_attribution import _sse_json
from test_server import HOST, FakeZap, _settings

from zap_mcp.audit import audit_log
from zap_mcp.oauth import JwtTokenVerifier, OAuthSettings, denial_reason
from zap_mcp.server import build_app

KEY = Key("k1")
OTHER = Key("k2")  # an attacker's key, not in the JWKS
SETTINGS = OAuthSettings.from_config(OAUTH_RAW)


def _verify(token):
    holder = {}
    tok = denial_reason.set(holder)
    try:
        return JwtTokenVerifier(SETTINGS, FakeJwks(KEY)).verify_sync(token), holder.get("reason")
    finally:
        denial_reason.reset(tok)


def test_valid_scanner_token():
    at, reason = _verify(mint(KEY))
    assert reason is None
    assert at.claims["zap_mcp_role"] == "scanner"
    assert at.claims["zap_mcp_user"] == "alice@agency.example"
    assert at.token == "[not-retained]"


def test_viewer_role():
    at, _ = _verify(mint(KEY, roles=["ZapMcp.Viewer"]))
    assert at.claims["zap_mcp_role"] == "viewer"


@pytest.mark.parametrize("kwargs,reason", [
    ({"exp_in": -600}, "token_expired"),
    ({"aud": "api://someone-else"}, "wrong_audience"),
    ({"iss": "https://evil.example/v2.0"}, "wrong_issuer"),
    ({"nbf_in": 3600, "exp_in": 7200}, "token_not_yet_valid"),
    ({"tid": "other-tenant"}, "wrong_tenant"),
    ({"exp_in": 3 * 86400}, "lifetime_too_long"),
    ({"drop": ("nbf",)}, "missing_claim:nbf"),
    ({"drop": ("exp",)}, "missing_claim:exp"),
])
def test_rejections(kwargs, reason):
    at, got = _verify(mint(KEY, **kwargs))
    assert at is None and got == reason


# Round 5 (Sentinel L-3): a valid token that lacks the scope or the role is not rejected
# outright (that would be a 401); it is returned without the access marker scope, so the
# SDK answers 403 insufficient_scope.
@pytest.mark.parametrize("kwargs,reason", [
    ({"roles": []}, "insufficient_scope:no_zap_mcp_role"),
    ({"roles": ["SomeOther.Role"]}, "insufficient_scope:no_zap_mcp_role"),
    ({"scp": "User.Read"}, "insufficient_scope:missing_scope"),
])
def test_scope_or_role_failures_lack_access_scope(kwargs, reason):
    from zap_mcp.oauth import ACCESS_SCOPE
    at, got = _verify(mint(KEY, **kwargs))
    assert at is not None and ACCESS_SCOPE not in at.scopes and got == reason
    assert at.claims["zap_mcp_role"] is None


def test_wrong_signing_key_is_rejected():
    forged = mint(OTHER)
    at, reason = _verify(forged)
    assert at is None and reason == "unknown_signing_key"
    # Same kid as the real key but signed by another key: signature check fails.
    OTHER_SAME_KID = Key("k1")
    at, reason = _verify(mint(OTHER_SAME_KID))
    assert at is None and reason == "bad_signature"


def test_symmetric_and_none_algorithms_refused():
    hs = jwt.encode({"iss": "x"}, "secret-secret-secret-secret-secret", algorithm="HS256",
                    headers={"kid": "k1"})
    assert _verify(hs) == (None, "algorithm_not_allowed")
    none = jwt.encode({"iss": "x"}, None, algorithm="none", headers={"kid": "k1"})
    assert _verify(none) == (None, "algorithm_not_allowed")
    assert _verify("not-a-jwt") == (None, "malformed_token")


def test_config_refuses_hs_algorithms_and_plain_http_idp():
    with pytest.raises(ValueError):
        OAuthSettings.from_config({**OAUTH_RAW, "algorithms": ["HS256"]})
    with pytest.raises(ValueError):
        OAuthSettings.from_config({**OAUTH_RAW, "jwks_url": "http://idp.example/keys"})


# ---- end to end over streamable HTTP ---------------------------------------------------

def _oauth_settings(tmp_path):
    s = _settings(tmp_path)
    return type(s)(**{**s.__dict__, "mode": "http", "oauth": SETTINGS})


def _init(c, token):
    h = {"accept": "application/json, text/event-stream", "content-type": "application/json"}
    if token:
        h["authorization"] = f"Bearer {token}"
    r = c.post("/mcp", headers=h, json={
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                   "clientInfo": {"name": "t", "version": "1"}}})
    return r, h


def _tool(c, h, name, args, rid=2):
    r = c.post("/mcp", headers=h, json={"jsonrpc": "2.0", "id": rid, "method": "tools/call",
                                        "params": {"name": name, "arguments": args}})
    assert r.status_code == 200, r.text
    return json.loads(_sse_json(r)["result"]["content"][0]["text"])


@pytest.fixture
def audit_records():
    lines = []

    class H(logging.Handler):
        def emit(self, record):
            lines.append(json.loads(record.getMessage()))

    h = H()
    audit_log.addHandler(h)
    audit_log.setLevel(logging.INFO)
    yield lines
    audit_log.removeHandler(h)


def test_http_oauth_end_to_end(tmp_path, audit_records):
    app = build_app(_oauth_settings(tmp_path), zap=FakeZap(),
                    token_verifier=JwtTokenVerifier(SETTINGS, FakeJwks(KEY)))
    with TestClient(app, base_url="http://127.0.0.1:8765") as c:
        # RFC 9728 metadata, at the root path and the /mcp-suffixed path.
        for path in ("/.well-known/oauth-protected-resource",
                     "/.well-known/oauth-protected-resource/mcp"):
            meta = c.get(path).json()
            assert meta["resource"] == RESOURCE
            assert meta["authorization_servers"] == [OAUTH_RAW["issuer"]]
            assert meta["scopes_supported"] == ["api://zap-mcp-test/Scan.Access"]
        # No token / expired / wrong audience: 401 with a resource_metadata pointer.
        r, _ = _init(c, None)
        assert r.status_code == 401
        assert "resource_metadata=" in r.headers["www-authenticate"]
        assert _init(c, mint(KEY, exp_in=-600))[0].status_code == 401
        assert _init(c, mint(KEY, aud="api://other"))[0].status_code == 401
        # Viewer: read-only tools work, scans are refused.
        r, hv = _init(c, mint(KEY, roles=["ZapMcp.Viewer"], user="vic@agency.example"))
        assert r.status_code == 200
        hv["mcp-session-id"] = r.headers["mcp-session-id"]
        assert _tool(c, hv, "zap_status", {})["ok"] is True
        denied = _tool(c, hv, "start_active_scan", {"target_url": f"https://{HOST}/"}, 3)
        assert denied["ok"] is False and "scanner role" in denied["error"]
        assert _tool(c, hv, "setup_context", {}, 4)["ok"] is False
        # Scanner: can set up and scan.
        r, hs = _init(c, mint(KEY))
        hs["mcp-session-id"] = r.headers["mcp-session-id"]
        assert _tool(c, hs, "setup_context", {}, 5)["ok"] is True
        started = _tool(c, hs, "start_active_scan", {"target_url": f"https://{HOST}/"}, 6)
        assert started["ok"] is True, started
        # Round 5 (H-2): the viewer cannot read another user's scan; the owner can.
        other = _tool(c, hv, "scan_status", {"kind": "active", "scan_id": "20"}, 7)
        assert other["ok"] is False and "another user" in other["error"]
        assert _tool(c, hs, "scan_status", {"kind": "active", "scan_id": "20"}, 8)["ok"]
        assert c.get("/mcp", headers={"upgrade": "websocket"}).status_code in (401, 405, 406)

    denials = [e for e in audit_records if e.get("event") == "auth_denied"]
    assert [d["reason"] for d in denials[:3]] == ["no_token", "token_expired", "wrong_audience"]
    assert all(d["client"] for d in denials)
    tools = [(e["tool"], e["user"], e["role"], e["ok"]) for e in audit_records if "tool" in e]
    assert ("start_active_scan", "vic@agency.example", "viewer", False) in tools
    assert ("start_active_scan", "alice@agency.example", "scanner", True) in tools
    assert all(e["client"] for e in audit_records if "tool" in e)
    assert all("hash" in e and "prev_hash" in e for e in audit_records)


def test_audience_is_checked_even_with_audience_list():
    s = OAuthSettings.from_config({**OAUTH_RAW, "audience": [AUDIENCE, "11111111-guid"]})
    v = JwtTokenVerifier(s, FakeJwks(KEY))
    assert v.verify_sync(mint(KEY, aud="11111111-guid")) is not None
    assert v.verify_sync(mint(KEY, aud="22222222-guid")) is None
