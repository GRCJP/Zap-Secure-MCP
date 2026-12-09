"""Elicitation: start_active_scan and AJAX spider ask the human first when the client can."""
import json

import anyio
from mcp import types
from mcp.shared.memory import create_connected_server_and_client_session
from test_review_fixes import FakeTimer
from test_server import HOST, FakeZap, _settings

from zap_mcp.server import build_mcp

URL = f"https://{HOST}/"


def _run(mcp, steps, answer=None):
    asked = []

    async def on_elicit(ctx, params):
        asked.append(params.message)
        if answer == "accept":
            return types.ElicitResult(action="accept", content={"confirm": True})
        if answer == "accept-no":
            return types.ElicitResult(action="accept", content={"confirm": False})
        return types.ElicitResult(action=answer or "decline")

    async def main():
        kw = {"elicitation_callback": on_elicit} if answer else {}
        async with create_connected_server_and_client_session(mcp, **kw) as client:
            out = []
            for name, args in steps:
                r = await client.call_tool(name, args)
                out.append(json.loads(r.content[0].text))
            return out
    return anyio.run(main), asked


def test_declined_scan_is_not_started(tmp_path):
    fake = FakeZap()
    mcp = build_mcp(_settings(tmp_path), zap=fake, timer_factory=FakeTimer)
    (ctx, out), asked = _run(mcp, [("setup_context", {}),
                                   ("start_active_scan", {"target_url": URL})], "decline")
    assert ctx["ok"] and out["ok"] is False and "did not confirm" in out["error"]
    assert not any(c == "active" for c, _ in fake.calls)
    msg = asked[0]
    assert "ACTIVE" in msg and URL in msg and "Mode: stdio" in msg and "conservative" in msg
    assert "120 min total" in msg


def test_unticked_confirm_is_a_no(tmp_path):
    fake = FakeZap()
    mcp = build_mcp(_settings(tmp_path), zap=fake, timer_factory=FakeTimer)
    (_, out), _ = _run(mcp, [("setup_context", {}),
                             ("start_active_scan", {"target_url": URL})], "accept-no")
    assert out["ok"] is False


def test_confirmed_scan_starts(tmp_path):
    fake = FakeZap()
    mcp = build_mcp(_settings(tmp_path), zap=fake, timer_factory=FakeTimer)
    (_, out), asked = _run(mcp, [("setup_context", {}),
                                 ("start_active_scan", {"target_url": URL})], "accept")
    assert out["ok"] is True and len(asked) == 1


def test_client_without_elicitation_falls_back(tmp_path):
    fake = FakeZap()
    mcp = build_mcp(_settings(tmp_path), zap=fake, timer_factory=FakeTimer)
    (_, out), asked = _run(mcp, [("setup_context", {}),
                                 ("start_active_scan", {"target_url": URL})], None)
    assert out["ok"] is True and asked == []


def test_ajax_spider_asks_but_plain_spider_does_not(tmp_path):
    fake = FakeZap()
    mcp = build_mcp(_settings(tmp_path), zap=fake, timer_factory=FakeTimer)
    (_, plain, ajax), asked = _run(mcp, [("setup_context", {}),
                                         ("start_spider", {"target_url": URL}),
                                         ("start_spider", {"target_url": URL, "ajax": True})],
                                   "decline")
    assert plain["ok"] is True and ajax["ok"] is False
    assert len(asked) == 1 and "AJAX spider" in asked[0]


def test_out_of_policy_target_is_refused_without_asking(tmp_path):
    mcp = build_mcp(_settings(tmp_path), zap=FakeZap(), timer_factory=FakeTimer)
    (_, out), asked = _run(mcp, [("setup_context", {}),
                                 ("start_active_scan", {"target_url": "https://evil.example/"})],
                           "accept")
    assert out["ok"] is False and asked == []


def test_confirmation_can_be_turned_off(tmp_path):
    s = _settings(tmp_path)
    s = type(s)(**{**s.__dict__, "confirm_scans": "off"})
    mcp = build_mcp(s, zap=FakeZap(), timer_factory=FakeTimer)
    (_, out), asked = _run(mcp, [("setup_context", {}),
                                 ("start_active_scan", {"target_url": URL})], "decline")
    assert out["ok"] is True and asked == []
