"""End-to-end over streamable HTTP: token check, Host check, per-tool-call user attribution."""
import json
import logging

from starlette.testclient import TestClient
from test_server import FakeZap, _settings

from zap_mcp.auth import audit_log, hash_token
from zap_mcp.server import build_app

TOKENS = {"alice": "alice-token-123", "bob": "bob-token-456"}


def _sse_json(resp):
    if resp.headers.get("content-type", "").startswith("application/json"):
        return resp.json()
    for line in resp.text.splitlines():
        if line.startswith("data:"):
            return json.loads(line[5:])
    raise AssertionError(resp.text)


def _session(client, token):
    h = {"authorization": f"Bearer {token}", "accept": "application/json, text/event-stream",
         "content-type": "application/json"}
    r = client.post("/mcp", headers=h, json={
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                   "clientInfo": {"name": "t", "version": "1"}}})
    assert r.status_code == 200, r.text
    h["mcp-session-id"] = r.headers["mcp-session-id"]
    client.post("/mcp", headers=h, json={"jsonrpc": "2.0", "method": "notifications/initialized"})
    return h


def _call_tool(client, h, name, args, rid):
    r = client.post("/mcp", headers=h, json={"jsonrpc": "2.0", "id": rid, "method": "tools/call",
                                             "params": {"name": name, "arguments": args}})
    assert r.status_code == 200, r.text
    return json.loads(_sse_json(r)["result"]["content"][0]["text"])


def test_each_tool_call_is_attributed_to_the_token_owner(tmp_path):
    settings = _settings(tmp_path)
    settings = type(settings)(**{**settings.__dict__, "user_token_hashes":
                                 {u: hash_token(t) for u, t in TOKENS.items()},
                                 "mode": "http", "legacy_static_tokens": True})
    lines = []

    class H(logging.Handler):
        def emit(self, record):
            lines.append(json.loads(record.getMessage()))

    handler = H()
    audit_log.addHandler(handler)
    audit_log.setLevel(logging.INFO)
    try:
        with TestClient(build_app(settings, zap=FakeZap()), base_url="http://127.0.0.1:8765") as c:
            ha = _session(c, TOKENS["alice"])
            hb = _session(c, TOKENS["bob"])
            assert _call_tool(c, ha, "zap_status", {}, 2)["ok"] is True
            assert _call_tool(c, hb, "get_alerts", {}, 3)["ok"] is True
            # Unauthenticated and rebinding-style requests are refused.
            assert c.post("/mcp", json={}).status_code == 401
            bad_host = dict(ha, host="evil.example")
            assert c.post("/mcp", headers=bad_host, json={}).status_code == 421
    finally:
        audit_log.removeHandler(handler)

    tool_events = [e for e in lines if "tool" in e]
    assert [(e["tool"], e["user"]) for e in tool_events] == [("zap_status", "alice"),
                                                              ("get_alerts", "bob")]
