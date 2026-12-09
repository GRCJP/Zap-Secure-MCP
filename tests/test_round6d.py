"""Round 6d: fixes for Sentinel's round-6c findings (R6c-L1, R6c-L2, R6c-L3 and Infos
I-6c-1, I-6c-3, I-6c-4, I-6c-5, I-6c-7). Each test names the finding it closes."""
import json
import threading
import time

import pytest
from test_round6 import HOST, _sp
from test_round6b import ImpZap, _imp
from test_round6c import IN, OUT, _oas, _ok, _p, _refused
from test_server import _call

from zap_mcp import apidef, guard
from zap_mcp import capability as cap
from zap_mcp.capability import CapabilityError
from zap_mcp.policy import Policy
from zap_mcp.regexlint import regex_problem
from zap_mcp.setup import DEFAULT_EXCLUSIONS


def _desc(text: str) -> bytes:
    return json.dumps({"openapi": "3.0.1", "info": {"title": "t", "version": "1",
                                                     "description": text},
                       "servers": [{"url": f"{IN}/api"}],
                       "paths": {"/i": {"get": {"responses": {"200": {"description": "ok"}}}}}
                       }).encode()


# ============================================================ R6c-L1: bounded, linear check
def test_r6c_l1_sentinel_dos_shape_is_fast():
    """Sentinel: one string of in-scope URLs (~5 MB) took 270 s under the server lock."""
    raw = _desc(f"{IN}/a" * 170_000)
    assert len(raw) > 4_000_000
    t = time.monotonic()
    _refused(raw)                                   # one URI-like run > MAX_URI_TOKEN
    assert time.monotonic() - t < 2.0


@pytest.mark.parametrize("n", [10_000, 40_000])
def test_r6c_l1_many_in_scope_urls_linear(n):
    t = time.monotonic()
    _ok(_desc(" ".join([f"{IN}/a"] * n)))
    assert time.monotonic() - t < 3.0


def test_r6c_l1_uri_and_ref_caps_refuse():
    with pytest.raises(apidef.DefinitionError, match="URI-like values"):
        apidef.check_definition("openapi", _desc(" ".join([f"{IN}/a"] * 60_000)), _p(), None)
    schemas = {f"S{i}": {"$ref": "#/components/schemas/T"} for i in range(apidef.MAX_REFS + 1)}
    schemas["T"] = {"type": "string"}
    with pytest.raises(apidef.DefinitionError, match="references"):
        apidef.check_definition("openapi", _oas(components={"schemas": schemas}), _p(), None)


def test_r6c_l1_time_budget_fails_closed(monkeypatch):
    monkeypatch.setattr(apidef, "CHECK_TIME_BUDGET_S", -1.0)
    big = {f"/p{i}": {"get": {"responses": {"200": {"description": "ok"}}}} for i in range(400)}
    with pytest.raises(apidef.DefinitionError, match="time budget"):
        apidef.check_definition("openapi", _oas(big), _p(), None)


def test_r6c_l1_long_uri_token_refused_but_long_text_ok():
    _refused(_desc(f"see {IN}/" + "a" * (apidef.MAX_URI_TOKEN + 10)))
    _ok(_desc("word " * 200_000))


def _blocking_check(monkeypatch):
    entered, release = threading.Event(), threading.Event()
    real = apidef.check_definition

    def slow(*a, **kw):
        entered.set()
        release.wait(10)
        return real(*a, **kw)
    monkeypatch.setattr(apidef, "check_definition", slow)
    return entered, release


def test_r6c_l1_stop_active_scan_works_during_a_large_import(tmp_path, monkeypatch):
    """The definition check runs outside the server lock: stop_active_scan completes
    while an import is still being checked."""
    mcp, zap, imp = _imp(tmp_path)
    sid = _call(mcp, "start_active_scan", target_url=f"https://{HOST}/", safe_only=True)
    assert sid["ok"], sid
    sid = sid["result"]["scan_id"]
    (imp / "big.json").write_bytes(_desc(" ".join([f"{IN}/a"] * 40_000)))
    entered, release = _blocking_check(monkeypatch)
    res: dict = {}
    t_imp = threading.Thread(target=lambda: res.update(
        imp=_call(mcp, "import_api_definition", kind="openapi", name="big.json")))
    t_imp.start()
    try:
        assert entered.wait(5)
        t0 = time.monotonic()
        t_stop = threading.Thread(target=lambda: res.update(
            stop=_call(mcp, "stop_active_scan", scan_id=sid)))
        t_stop.start()
        t_stop.join(5)
        assert not t_stop.is_alive(), "stop_active_scan blocked by the import"
        assert res["stop"]["ok"], res["stop"]
        assert time.monotonic() - t0 < 5
        assert t_imp.is_alive()               # the import is still in its check
        # a second import is refused rather than queued behind the first
        r2 = _call(mcp, "import_api_definition", kind="openapi", name="big.json")
        assert not r2["ok"] and "Another API import" in r2["error"]
    finally:
        release.set()
        t_imp.join(30)
    assert res["imp"]["ok"], res["imp"]


def test_r6c_l1_real_large_import_does_not_block_stop(tmp_path):
    """Same with the real checker on a ~1 MB definition (no monkeypatch)."""
    mcp, zap, imp = _imp(tmp_path)
    sid = _call(mcp, "start_active_scan", target_url=f"https://{HOST}/", safe_only=True)
    sid = sid["result"]["scan_id"]
    (imp / "big.json").write_bytes(_desc(" ".join([f"{IN}/a"] * 40_000)))
    res: dict = {}
    t_imp = threading.Thread(target=lambda: res.update(
        imp=_call(mcp, "import_api_definition", kind="openapi", name="big.json")))
    t_imp.start()
    stop = _call(mcp, "stop_active_scan", scan_id=sid)
    t_imp.join(30)
    assert stop["ok"] and res["imp"]["ok"], (stop, res)


# ============================================================ R6c-L2 / I-6c-1: servers anywhere
@pytest.mark.parametrize("container", [
    # Sentinel: a callback expression key named "properties"
    lambda s: {"/items": {"post": {"callbacks": {"cb": {"properties": {"servers": s,
        "post": {"responses": {"200": {"description": "ok"}}}}}},
        "responses": {"200": {"description": "ok"}}}}},
    # a path literally called "properties"
    lambda s: {"properties": {"servers": s, "get": {"responses": {"200": {"description":
                                                                            "ok"}}}}},
])
def test_r6c_l2_servers_under_properties_key_checked(container):
    _refused(_oas(container([{"url": f"{OUT}/cb"}])))
    _ok(_oas(container([{"url": f"{IN}/cb"}])))


def test_r6c_l2_webhook_named_properties_checked():
    hooks = {"properties": {"post": {"servers": [{"url": f"{OUT}/wh"}],
                                     "responses": {"200": {"description": "ok"}}}}}
    _refused(_oas(ver="3.1.0", webhooks=hooks))


def test_r6c_l2_server_variables_under_any_key_checked():
    s = [{"url": "{scheme}://h/x", "variables": {"scheme": {"default": "https",
                                                            "enum": ["https", "ftp"]}}}]
    _refused(_oas({"/items": {"get": {"callbacks": {"c": {"properties": {"servers": s}}},
                                      "responses": {"200": {"description": "ok"}}}}}))


def test_r6c_l2_schema_property_named_servers_still_walked():
    """A schema property called "servers" (an object, not a list) is ordinary content."""
    comp = {"schemas": {"Cfg": {"type": "object", "properties": {
        "servers": {"type": "array", "items": {"type": "string"},
                    "example": [f"{OUT}/x"]}}}}}
    _refused(_oas(components=comp))
    comp["schemas"]["Cfg"]["properties"]["servers"]["example"] = ["local-name"]
    _ok(_oas(components=comp))


# ============================================================ I-6c-3: deep nesting
@pytest.mark.parametrize("raw", [
    b'{"openapi":"3.0.1","x":' + b"[" * 100_000 + b"]" * 100_000 + b"}",
    b'{"openapi":"3.0.1","x":' + b'{"a":' * 50_000 + b"1" + b"}" * 50_000 + b"}",
])
def test_i6c3_deep_nesting_is_a_clear_refusal(raw):
    with pytest.raises(apidef.DefinitionError, match="nested too deeply|too deeply nested"):
        apidef.check_definition("openapi", raw, _p(), None)


# ============================================================ R6c-L3: ReDoS lint
@pytest.mark.parametrize("pattern", [
    r"^/ab(.*a){12}$",              # Sentinel: 6 s per path in Java at n=32
    r"^/ab(a+)+$", r"^/ab(?:\w+/)*$", r"^/ab(?:x*)*$", r"^/ab(?:a|ab)*$",
    r"^/ab(?:x{2,50}){30}$", r"^/ab.{1000}$", r"^/ab.*.*.*.*$", r"^/ab(x)\1$",
    r"^/ab(?#comment)$",            # I-6c-4: Java compile error
    r"^/ab(?P<n>x)$", r"^/ab$\Z", "^/ab" + "x" * 2000 + "$",
])
def test_r6c_l3_redos_and_dialect_patterns_refused(pattern):
    assert regex_problem(pattern)
    with pytest.raises(CapabilityError, match="refused"):
        cap._regexes([pattern], "allow_paths")


@pytest.mark.parametrize("pattern", [
    r"^/api/Feedbacks$|^/api/BasketItems$", r"^/api/(?:Feedbacks|BasketItems)/\d+$",
    r"^/ab.*$", r"^/ab(?:/\d{1,3}){1,4}$", r"^/api/(?:a|b)$", r"^/ab(?:x|y){0,100}$",  # 6f
])
def test_r6c_l3_ordinary_patterns_accepted(pattern):
    assert regex_problem(pattern) is None


def test_r6c_l3_default_exclusions_pass_the_lint():
    assert [p for p in DEFAULT_EXCLUSIONS if regex_problem(p)] == []


def test_r6c_l3_exclusions_and_indicators_are_linted():
    with pytest.raises(ValueError, match="refused"):
        Policy(frozenset({HOST}), (r"(?i)/(a+)+x",))
    with pytest.raises(ValueError, match="comments"):
        Policy(frozenset({HOST}), (r"(?i)/logout(?#x)",))


def test_r6c_l3_write_path_length_capped_in_guard():
    assert guard.MAX_WRITE_PQ == 2048
    js = guard.render(_pol_write(), guard.SAFE_METHODS, None)
    assert "pq.length > CFG.max_write_pq" in js


def _pol_write():
    from test_round6 import _pol
    return _pol()


# ============================================================ I-6c-5: N10 read per import
def test_i6c5_n10_is_rechecked_at_every_import(tmp_path):
    imp = tmp_path / "imports"
    imp.mkdir()
    zap = ImpZap()
    from test_round6 import _ready
    mcp, _ = _ready(tmp_path, zap=zap, sp=_sp(api_import_dir=str(imp)))
    (imp / "ok.json").write_bytes(_oas())
    assert _call(mcp, "import_api_definition", kind="openapi", name="ok.json")["ok"]
    # someone with the ZAP API key changes the reported properties after setup
    zap.global_vars["zmg.jvp"] = "127.0.0.1\t8080\t127.0.0.1\t8080\tlocalhost"
    r = _call(mcp, "import_api_definition", kind="openapi", name="ok.json")
    assert not r["ok"] and "N10" in r["error"]


def test_version_is_0_6_3():
    from pathlib import Path

    import tomllib
    data = tomllib.loads((Path(__file__).parents[1] / "pyproject.toml").read_text())
    # Round 6e: 0.6.4 is checked in test_round6e.py; this one only says "at least 0.6.3".
    assert tuple(map(int, data["project"]["version"].split("."))) >= (0, 6, 3)
