"""Round 6b: fixes for Sentinel's round-6 findings (R6-M1..M3, L1..L3, I1, I4, I5, N6).
Each test names the finding it closes; the M3 regression test fails on round 6."""
import json
import logging
import os
import time
from dataclasses import replace

import pytest
from test_round6 import (  # noqa: F401
    HOST,
    ORIGIN,
    R6Zap,
    _caps_lab,
    _cfg,
    _creds,
    _iso,
    _now_ms,
    _pol,
    _profile,
    _r6_settings,
    _ready,
    _sp,
)
from test_server import _call

from zap_mcp import apidef, audit, guard, zap_client
from zap_mcp import capability as cap
from zap_mcp.capability import CapabilityError, SecretRef, load_capabilities
from zap_mcp.policy import Policy, PolicyError
from zap_mcp.server import JOB_MAX_ATTEMPTS, build_mcp
from zap_mcp.setup import DEFAULT_EXCLUSIONS
from zap_mcp.zap_client import ZapError

OUT = "http://127.0.0.2:18800"   # Sentinel's out-of-scope lab host


def _p():
    return Policy(frozenset({HOST}), tuple(DEFAULT_EXCLUSIONS))


def _oas(**extra):
    d = {"openapi": "3.0.0", "servers": [{"url": f"https://{HOST}/api"}],
         "paths": {"/Feedbacks": {"post": {"requestBody": {"content": {"application/json": {
             "schema": {"$ref": "#/components/schemas/F"}}}}}}},
         "components": {"schemas": {"F": {"type": "object"}}}}
    d.update(extra)
    return d


def _b(d):
    return json.dumps(d).encode()


# ============================================================ R6-M1 definition checks
@pytest.mark.parametrize("ref", [f"{OUT}/ref.json", f"{OUT}/ref.json#/F", "other.json",
                                 "./x.json#/a", "//127.0.0.2/x", "file:///etc/passwd",
                                 "jar:file:/x!/y", "  #/x", "#x"])
def test_m1_openapi_external_ref_refused(ref):
    d = _oas()
    d["components"]["schemas"]["G"] = {"$ref": ref}
    with pytest.raises(apidef.DefinitionError, match="external reference"):
        apidef.check_openapi(_b(d), _p(), None)


@pytest.mark.parametrize("key", ["$ref", "$dynamicRef", "$recursiveRef"])
def test_m1_every_ref_keyword_checked_at_any_depth(key):
    d = _oas()
    d["paths"]["/Feedbacks"]["post"]["responses"] = {"200": {"content": {"a/b": {
        "schema": {"allOf": [{"items": {key: f"{OUT}/deep.json"}}]}}}}}
    with pytest.raises(apidef.DefinitionError):
        apidef.check_openapi(_b(d), _p(), None)


def test_m1_local_refs_pass_and_external_docs_are_removed():
    d = _oas(externalDocs={"url": f"{OUT}/docs"})
    d["paths"]["/Feedbacks"]["externalDocs"] = {"url": f"{OUT}/d2"}
    body, facts = apidef.check_openapi(_b(d), _p(), None)
    assert b"externalDocs" not in body and OUT.encode() not in body
    assert facts["external_docs_removed"] == 2 and facts["local_refs"] == 1


def test_m1_openapi_must_be_json_scope_checked_and_bounded():
    with pytest.raises(apidef.DefinitionError, match="JSON"):
        apidef.check_openapi(b"openapi: 3.0.0\n", _p(), None)
    with pytest.raises(apidef.DefinitionError, match="outside the approved scope"):
        apidef.check_openapi(_b(_oas(servers=[{"url": f"{OUT}/"}])), _p(), None)
    with pytest.raises(apidef.DefinitionError, match="variables"):
        apidef.check_openapi(_b(_oas(servers=[{"url": "https://{h}/"}])), _p(), None)
    deep: dict = {}
    node = deep
    for _ in range(100):
        node["a"] = {}
        node = node["a"]
    with pytest.raises(apidef.DefinitionError, match="nested"):
        apidef.check_openapi(_b(_oas(x=deep)), _p(), None)
    with pytest.raises(apidef.DefinitionError, match="larger"):
        apidef.check_openapi(b" " * (cap.MAX_IMPORT_BYTES + 1), _p(), None)


_WSDL = """<?xml version="1.0"?>
<definitions xmlns="http://schemas.xmlsoap.org/wsdl/"
  xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/"
  xmlns:xsd="http://www.w3.org/2001/XMLSchema"
  xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
 <types><xsd:schema targetNamespace="urn:t">{schema}</xsd:schema></types>
 <service name="S"><port name="P" binding="b">
  <soap:address location="{addr}"/></port></service>
</definitions>"""


def _wsdl(schema="", addr=f"https://{HOST}/soap", head=""):
    return (head + _WSDL.format(schema=schema, addr=addr)).encode()


@pytest.mark.parametrize("schema", [
    f'<xsd:import namespace="urn:x" schemaLocation="{OUT}/x.xsd"/>',
    '<xsd:import namespace="urn:x" schemaLocation="local.xsd"/>',
    f'<xsd:include schemaLocation="{OUT}/i.xsd"/>',
    f'<xsd:redefine schemaLocation="{OUT}/r.xsd"/>',
    f'<xsd:override schemaLocation="{OUT}/o.xsd"/>',
    f'<xsd:element name="e" xsi:schemaLocation="urn:y {OUT}/y.xsd"/>',
    f'<xsd:element name="e" xsi:noNamespaceSchemaLocation="{OUT}/n.xsd"/>',
])
def test_m1_wsdl_imports_refused(schema):
    with pytest.raises(apidef.DefinitionError, match="imports or includes"):
        apidef.check_wsdl(_wsdl(schema), _p())


def test_m1_wsdl_import_element_and_doctype_and_scope():
    w = _wsdl().replace(b"<types>", f'<import namespace="urn:z" location="{OUT}/z.wsdl"/><types>'
                        .encode())
    with pytest.raises(apidef.DefinitionError, match="imports or includes"):
        apidef.check_wsdl(w, _p())
    with pytest.raises(apidef.DefinitionError, match="DOCTYPE"):
        apidef.check_wsdl(_wsdl().replace(b"<definitions", b'<!DOCTYPE d [<!ENTITY e SYSTEM '
                                          b'"http://127.0.0.2:18800/e">]><definitions'), _p())
    with pytest.raises(apidef.DefinitionError, match="outside the approved scope"):
        apidef.check_wsdl(_wsdl(addr=f"{OUT}/soap"), _p())
    # a namespace-only import (no location) fetches nothing: allowed
    body, facts = apidef.check_wsdl(_wsdl('<xsd:import namespace="urn:x"/>'), _p())
    assert facts["endpoints_declared"] == 1


def test_m1_zap_url_importers_are_gone():
    for name in ("import_openapi_url", "import_graphql", "import_soap"):
        assert not hasattr(zap_client.ZapClient, name), name


class ImpZap(R6Zap):
    def __init__(self):
        super().__init__()
        self.staged = []
        self.fetch_body = b""

    def _stage(self, kind, file):
        with open(file, "rb") as fh:   # ZAP reads the staged, checked copy
            self.staged.append((kind, file, fh.read()))

    def import_openapi_file(self, file, target, cid):
        self._stage("openapi", file)
        return super().import_openapi_file(file, target, cid)

    def import_soap_file(self, file):
        self._stage("soap", file)

    def import_graphql_file(self, endpoint, file):
        self._stage("graphql", file)

    def fetch_definition(self, url, host_header, max_bytes):
        self._rec("fetch", url)
        return self.fetch_body


def _imp(tmp_path):
    imp = tmp_path / "imports"
    imp.mkdir()
    zap = ImpZap()
    mcp, _ = _ready(tmp_path, zap=zap, sp=_sp(api_import_dir=str(imp)))
    return mcp, zap, imp


def test_m1_file_import_with_remote_ref_refused_before_zap(tmp_path, caplog):
    """Sentinel E1: an in-scope definition with a $ref to 127.0.0.2:18800."""
    caplog.set_level(logging.INFO)
    mcp, zap, imp = _imp(tmp_path)
    d = _oas()
    d["components"]["schemas"]["F"] = {"$ref": f"{OUT}/ref.json"}
    (imp / "e1.json").write_text(json.dumps(d))
    r = _call(mcp, "import_api_definition", kind="openapi", name="e1.json")
    assert not r["ok"] and "external reference" in r["error"]
    assert zap.staged == []
    assert any('"event":"api_import"' in x.getMessage() and '"ok":false' in x.getMessage()
               for x in caplog.records)


def test_m1_file_import_stages_checked_copy_and_removes_it(tmp_path):
    mcp, zap, imp = _imp(tmp_path)
    (imp / "ok.json").write_text(json.dumps(_oas(externalDocs={"url": f"{OUT}/d"})))
    r = _call(mcp, "import_api_definition", kind="openapi", name="ok.json")
    assert r["ok"], r
    kind, file, data = zap.staged[0]
    assert b"externalDocs" not in data and not os.path.exists(file)
    assert file.startswith(str(tmp_path / ".zap-mcp-guard" / "imports"))
    assert r["result"]["external_docs_removed"] == 1


def test_m1_url_import_fetched_through_zap_and_checked(tmp_path):
    """Sentinel E8: importUrl from the in-scope host whose definition $refs out of scope."""
    mcp, zap, _ = _imp(tmp_path)
    d = _oas()
    d["components"]["schemas"]["F"] = {"$ref": f"{OUT}/ref.json"}
    zap.fetch_body = _b(d)
    r = _call(mcp, "import_api_definition", kind="openapi", url=f"https://{HOST}/openapi.json",
              target_url=f"https://{HOST}/")
    assert not r["ok"] and "external reference" in r["error"]
    assert ("fetch", (f"https://{HOST}/openapi.json",)) in zap.calls and zap.staged == []
    zap.fetch_body = _b(_oas())
    r = _call(mcp, "import_api_definition", kind="openapi", url=f"https://{HOST}/openapi.json",
              target_url=f"https://{HOST}/")
    assert r["ok"], r
    assert zap.staged and zap.staged[0][0] == "openapi"
    r = _call(mcp, "import_api_definition", kind="openapi", url=f"{OUT}/o.json",
              target_url=f"https://{HOST}/")
    assert not r["ok"]


def test_m1_soap_file_with_xsd_import_refused(tmp_path):
    """Sentinel E7: WSDL xsd:import schemaLocation out of scope."""
    mcp, zap, imp = _imp(tmp_path)
    (imp / "e7.wsdl").write_bytes(_wsdl(f'<xsd:import namespace="urn:x" '
                                        f'schemaLocation="{OUT}/x.xsd"/>'))
    r = _call(mcp, "import_api_definition", kind="soap", name="e7.wsdl")
    assert not r["ok"] and "imports or includes" in r["error"] and zap.staged == []
    (imp / "ok.wsdl").write_bytes(_wsdl())
    r = _call(mcp, "import_api_definition", kind="soap", name="ok.wsdl")
    assert r["ok"], r
    assert zap.staged[0][0] == "soap"


def test_m1_graphql_sdl_is_staged(tmp_path):
    mcp, zap, imp = _imp(tmp_path)
    (imp / "s.graphql").write_text("type Query { a: String }\n")
    r = _call(mcp, "import_api_definition", kind="graphql", name="s.graphql",
              target_url=f"https://{HOST}/graphql")
    assert r["ok"], r
    assert zap.staged[0][2].startswith(b"type Query")


def test_m1_fetch_definition_refuses_non_200_and_oversize():
    class C(zap_client.ZapClient):
        def __init__(self, resp):
            self.resp = resp

        def _json(self, path, timeout=None, **params):
            assert path == "/JSON/core/action/sendRequest/"
            assert params["followRedirects"] == "false"
            return self.resp
    ok = {"sendRequest": [{"responseHeader": "HTTP/1.1 200 OK\r\n", "responseBody": "{}"}]}
    assert C(ok).fetch_definition(f"https://{HOST}/o.json", HOST, 10) == b"{}"
    redirect = {"sendRequest": [{"responseHeader": "HTTP/1.1 302 Found\r\nLocation: "
                                 f"{OUT}/\r\n", "responseBody": ""}]}
    with pytest.raises(ZapError, match="200"):
        C(redirect).fetch_definition(f"https://{HOST}/o.json", HOST, 10)
    with pytest.raises(ZapError, match="larger"):
        C(ok).fetch_definition(f"https://{HOST}/o.json", HOST, 1)
    with pytest.raises(ZapError, match="Invalid"):
        C(ok).fetch_definition(f"https://{HOST}/o.json\r\nX: y", HOST, 10)


# ============================================================ R6-M2 login metering
def test_m2_non_test_profile_needs_logged_out_window_and_approval():
    for drop, msg in [("logged_out_regex", "logged_out_regex is mandatory"),
                      ("window", "maintenance window"), ("approval", "approval needs")]:
        prof = _profile()
        prof.pop(drop)
        with pytest.raises(CapabilityError, match=msg):
            load_capabilities({}, {"allowed_hosts": [HOST], "auth_profiles": {"p": prof}},
                              _pol())
    now = _now_ms()
    with pytest.raises(CapabilityError, match="at most"):
        load_capabilities({}, {"allowed_hosts": [HOST], "auth_profiles": {"p": _profile(
            window={"start": _iso(now), "end": _iso(now + 13 * 3600_000)})}}, _pol())
    with pytest.raises(CapabilityError, match="max_login_rps"):
        load_capabilities({}, {"allowed_hosts": [HOST], "auth_profiles": {"p": _profile(
            max_login_rps=2)}}, _pol())
    with pytest.raises(CapabilityError, match="max_logins"):
        load_capabilities({}, {"allowed_hosts": [HOST], "auth_profiles": {"p": _profile(
            max_logins=501)}}, _pol())
    with pytest.raises(CapabilityError, match="unknown keys"):
        load_capabilities({}, {"allowed_hosts": [HOST], "auth_profiles": {"p": _profile(
            bogus=1)}}, _pol())
    c = load_capabilities({}, {"allowed_hosts": [HOST], "auth_profiles": {"p": _profile()}},
                          _pol())
    a = c.auth["p"]
    assert a.max_logins == cap.DEFAULT_LOGINS_REAL and a.login_min_interval_ms == 5000
    assert a.window_ms and a.approval["ticket"] == "CHG-1"


def test_m2_sentinel_e3_117_logins_in_10s_are_metered():
    """Lab profile WITHOUT a logged-out pattern (ZAP re-logs in before every request):
    Sentinel saw 117 logins in 10 s. Now the guard allows one per second."""
    cfg = _cfg()
    assert cfg["auth"][ORIGIN]["min_interval_ms"] == 1000
    st, now, sent = {}, _now_ms(), 0
    for i in range(117):
        if guard.decide(cfg, "POST", f"{ORIGIN}/rest/user/login", now + i * 85, st,
                        initiator=5) is None:
            sent += 1
    assert 1 <= sent <= 11
    assert len(guard.parse_write_log(st["zmg.wlog"], 0)) == sent   # every login audited


def test_m2_real_host_login_default_rate_cap_and_window():
    sp = {"allowed_hosts": [HOST], "auth_profiles": {"p": _profile(max_logins=3)}}
    pol = Policy(frozenset({HOST}), tuple(DEFAULT_EXCLUSIONS))
    caps = load_capabilities({}, sp, pol)
    cfg = guard.guard_config(pol, guard.SAFE_METHODS, caps)
    o = f"https://{HOST}"
    st, now = {}, _now_ms()
    url = f"{o}/rest/user/login"
    verdicts = [guard.decide(cfg, "POST", url, now + i * 1000, st, initiator=5)
                for i in range(10)]
    assert verdicts.count(None) == 2 and "login_rate" in verdicts   # one per 5 s
    for i in range(3):
        guard.decide(cfg, "POST", url, now + 60_000 * (i + 1), st, initiator=14)
    assert guard.decide(cfg, "POST", url, now + 600_000, st, initiator=5) == "login_cap"
    late = cfg["auth"][o]["window"][1] + 1
    assert guard.decide(cfg, "POST", url, late, {}, initiator=5) == "login_window"


def test_m2_login_window_includes_write_window():
    caps = load_capabilities({}, _sp(), Policy(frozenset({HOST}), tuple(DEFAULT_EXCLUSIONS)))
    cfg = guard.guard_config(Policy(frozenset({HOST}), tuple(DEFAULT_EXCLUSIONS)),
                             guard.SAFE_METHODS, caps)
    w = caps.write[HOST].window_ms
    a = caps.auth["staging-test"].window_ms
    assert cfg["auth"][f"https://{HOST}"]["window"] == [max(w[0], a[0]), min(w[1], a[1])]


def test_m2_setup_auth_and_authenticated_scans_refused_outside_window(tmp_path):
    now = _now_ms()
    sp = _sp(write_scanning={})
    sp["auth_profiles"]["staging-test"]["window"] = {"start": _iso(now - 7200_000),
                                                  "end": _iso(now - 3600_000)}
    mcp, zap = _ready(tmp_path, sp=sp)
    r = _call(mcp, "setup_auth", profile="staging-test")
    assert not r["ok"] and "window" in r["error"]
    assert ("authenticate", ("7",)) not in zap.calls


# ============================================================ R6-M3 install / pump
def test_m3_reinstall_does_not_ack_unaudited_records(tmp_path, caplog):
    """Sentinel probe p4: records written before a guard reload (real ZAP keeps the
    globals) must be audited, never skipped by an ack jump. Fails on round 6."""
    caplog.set_level(logging.INFO)
    zap = R6Zap()
    mcp, _ = _ready(tmp_path, zap=zap)
    zap.global_vars["zmg.wlog"] = "\n".join(
        f"{i}\tsent\tPOST\t2\thttps://{HOST}/api/Feedbacks/{i}" for i in range(1, 6))
    zap.global_vars["zmg.wseq"] = "5"
    assert zap.global_vars.get("zmg.wack", "0") == "0"
    r = _call(build_mcp(_r6_settings(tmp_path), zap=zap,
                        state_store=mcp.zap_mcp_store), "setup_context")  # restart + reload
    assert r["ok"], r
    seqs = [json.loads(x.getMessage())["write_seq"] for x in caplog.records
            if '"event":"write_request"' in x.getMessage()]
    assert seqs == [1, 2, 3, 4, 5]
    assert zap.global_vars["zmg.wack"] == "5"


def test_m3_reinstall_refused_when_records_cannot_be_audited(tmp_path, monkeypatch):
    zap = R6Zap()
    mcp, _ = _ready(tmp_path, zap=zap)
    zap.global_vars["zmg.wlog"] = f"1\tsent\tPOST\t2\thttps://{HOST}/api/Feedbacks"
    zap.global_vars["zmg.wseq"] = "1"
    real = audit.emit

    def failing(event, level=logging.INFO):
        if event.get("event") == "write_request":
            raise audit.AuditWriteError("disk full")
        return real(event, level)
    monkeypatch.setattr(audit, "emit", failing)
    r = _call(build_mcp(_r6_settings(tmp_path), zap=zap,
                        state_store=mcp.zap_mcp_store), "setup_context")
    assert not r["ok"] and "write_backlog" in r["error"]
    assert zap.global_vars.get("zmg.wack", "0") == "0"
    assert zap.global_vars["zmg.wo.0"] == "0"


def test_m3_reinstall_refused_on_read_error(tmp_path):
    class Flaky(R6Zap):
        fail = False

        def global_var(self, key):
            if self.fail and key == guard.VAR_WLOG:
                raise ZapError("transient")
            return super().global_var(key)
    zap = Flaky()
    mcp, _ = _ready(tmp_path, zap=zap)
    zap.global_vars["zmg.wseq"] = "1"
    zap.fail = True
    r = _call(build_mcp(_r6_settings(tmp_path), zap=zap,
                        state_store=mcp.zap_mcp_store), "setup_context")
    assert not r["ok"] and "write_backlog" in r["error"]
    assert zap.global_vars.get("zmg.wack", "0") == "0"


def test_m3_fake_zap_keeps_globals_across_reload():
    z = R6Zap()
    z.global_vars.update({"zmg.wn.0": "40", "zmg.wseq": "9", "zmg.ln.0": "3"})
    z.load_httpsender_script("g", "/x.js")
    assert z.global_vars["zmg.wn.0"] == "40" and z.global_vars["zmg.ln.0"] == "3"


def _write_scan(tmp_path, zap=None, **kw):
    zap = zap or R6Zap()
    mcp, _ = _ready(tmp_path, zap=zap, **kw)
    assert _call(mcp, "setup_auth", profile="staging-test")["ok"]
    zap.active_done = False
    out = _call(mcp, "start_active_scan", target_url=f"https://{HOST}/", authenticated=True)
    assert out["ok"], out
    assert zap.global_vars["zmg.wo.0"] == "2"
    return mcp, zap


def test_m3_pump_read_error_closes_gates(tmp_path, caplog):
    caplog.set_level(logging.INFO)

    class Flaky(R6Zap):
        fail = False

        def global_var(self, key):
            if self.fail and key == guard.VAR_WACK:
                raise ZapError("transient")
            return super().global_var(key)
    mcp, zap = _write_scan(tmp_path, Flaky())
    zap.fail = True
    mcp.zap_mcp_write_pump()
    assert zap.global_vars["zmg.wo.0"] == "0"
    assert any('"event":"write_pump"' in x.getMessage() for x in caplog.records)


def test_m3_pump_audit_failure_closes_gates(tmp_path, monkeypatch):
    mcp, zap = _write_scan(tmp_path)
    zap.global_vars["zmg.wlog"] = f"1\tsent\tPOST\t2\thttps://{HOST}/api/Feedbacks"
    zap.global_vars["zmg.wseq"] = "1"
    real = audit.emit

    def failing(event, level=logging.INFO):
        if event.get("event") == "write_request":
            raise audit.AuditWriteError("disk full")
        return real(event, level)
    monkeypatch.setattr(audit, "emit", failing)
    mcp.zap_mcp_write_pump()
    assert zap.global_vars["zmg.wo.0"] == "0" and zap.global_vars.get("zmg.wack", "0") == "0"


def test_m3_lost_record_is_audited_as_missing_not_skipped(tmp_path, caplog):
    caplog.set_level(logging.INFO)
    mcp, zap = _ready(tmp_path)
    zap.global_vars["zmg.wlog"] = f"3\tsent\tPOST\t2\thttps://{HOST}/api/Feedbacks"
    zap.global_vars["zmg.wseq"] = "3"
    mcp.zap_mcp_write_pump()
    recs = [json.loads(x.getMessage()) for x in caplog.records
            if '"event":"write_request"' in x.getMessage()]
    assert recs[0]["kind"] == "missing" and recs[0]["count"] == 2
    assert recs[1]["write_seq"] == 3 and zap.global_vars["zmg.wack"] == "3"


# ============================================================ R6-L1 initiator-bound gate
def test_l1_gate_holds_initiator_and_audit_names_the_scan(tmp_path, caplog):
    caplog.set_level(logging.INFO)
    mcp, zap = _write_scan(tmp_path)
    zap.global_vars["zmg.wlog"] = (f"1\tdry\tPOST\t2\thttps://{HOST}/api/Feedbacks\n"
                                   f"2\tauth\tPOST\t5\thttps://{HOST}/rest/user/login")
    zap.global_vars["zmg.wseq"] = "2"
    mcp.zap_mcp_write_pump()
    recs = [json.loads(x.getMessage()) for x in caplog.records
            if '"event":"write_request"' in x.getMessage()]
    assert recs[0]["initiator"] == 2 and recs[0]["scan_id"] == "21"
    assert recs[0]["scan_kind"] == "active" and recs[0]["scan_owner"] == "os:tester"
    assert recs[1]["initiator"] == 5 and recs[1]["scan_id"] is None
    gate = [json.loads(x.getMessage()) for x in caplog.records
            if '"event":"write_gate"' in x.getMessage()][0]
    assert gate["initiator"] == 2 and gate["owner"] == "os:tester"


def test_l1_other_initiators_blocked_while_gate_open():
    cfg, now = _cfg(), _now_ms()
    for init, want in [(2, None), (3, "write_initiator"), (6, "write_initiator"),
                       (1, "write_initiator"), (10, "write_initiator")]:
        st = {"zmg.wo.0": "2"}
        assert guard.decide(cfg, "POST", f"{ORIGIN}/api/a", now, st, initiator=init) == want
    st = {"zmg.wo.0": "3"}
    assert guard.decide(cfg, "POST", f"{ORIGIN}/api/a", now, st, initiator=3) is None
    assert guard.parse_write_log(st["zmg.wlog"], 0)[0]["initiator"] == 3


def test_l1_one_write_scan_per_host(tmp_path):
    sp = _sp()
    sp["write_scanning"][HOST]["spider_post_forms"] = True
    mcp, zap = _write_scan(tmp_path, sp=sp)
    r = _call(mcp, "start_spider", target_url=f"https://{HOST}/", authenticated=True)
    assert not r["ok"] and "already running" in r["error"]
    assert zap.global_vars["zmg.wo.0"] == "2"   # still the active scan's gate


# ============================================================ R6-L2 allow-path semantics
@pytest.mark.parametrize("pat", ["^/.*?$", r"^/\S*$", "^/[^\\n]*$", "^/.{0,}$", "^(/|$)",
                                 "Feedbacks", "^/api/", "^/a.*$", "^/api/.*$",
                                 "^/ap(i|x)?.*$", "^/api\\$", "^/[a-z]+$", "^/(?i:.*)$"])
def test_l2_real_host_catch_alls_refused(pat):
    sp = _sp()
    sp["write_scanning"][HOST]["allow_paths"] = [pat]
    # Round 6e: the tighter regex lint may refuse a catch-all first (^/ap(i|x)?.*$).
    with pytest.raises(CapabilityError, match="anchored|specific paths|refused"):
        load_capabilities({}, sp, _pol())


def test_l2_specific_paths_accepted_and_lab_must_anchor():
    sp = _sp()
    sp["write_scanning"][HOST]["allow_paths"] = ["^/api/Feedbacks/?$", "^/rest/basket/[0-9]+$"]
    assert load_capabilities({}, sp, _pol()).write[HOST]
    with pytest.raises(CapabilityError, match="anchored"):
        _caps_lab(allow_paths=["Feedbacks"])


@pytest.mark.parametrize("path", ["/x?Feedbacks", "/x%3bFeedbacks", "/api/x%3b", "/api/a%00",
                                  "/api/%C0%AE%C0%AE/x", "/api/%e0%80%ae", "/api/%25"])
def test_l2_path_only_and_bad_encodings(path):
    want = "write_path"
    assert guard.decide(_cfg(allow_paths=["^/api/"] if path.startswith("/api") else
                             ["^/Feedbacks"]), "POST", f"{ORIGIN}{path}", _now_ms(),
                        {"zmg.wo.0": "2"}) == want


# ============================================================ R6-L3 jobs
def test_l3_job_refused_when_principal_changed(tmp_path, caplog):
    caplog.set_level(logging.INFO)
    mcp, zap = _ready(tmp_path)
    r = _call(mcp, "queue_scan", target_url=f"https://{HOST}/", kind="spider")
    assert r["ok"], r
    jid = r["result"]["job_id"]
    mcp.zap_mcp_jobs.mark(jid, "queued")
    # restart under another OS account: the queued job's owner no longer matches
    s2 = replace(_r6_settings(tmp_path), stdio_user="someone-else")
    mcp2 = build_mcp(s2, zap=zap, state_store=mcp.zap_mcp_store)
    assert _call(mcp2, "setup_context")["ok"]
    mcp2.zap_mcp_watchdog_tick()
    j = mcp2.zap_mcp_jobs.get(jid)
    assert j["state"] == "failed" and "stdio user changed" in j["error"]
    assert any('"event":"job_principal_refused"' in x.getMessage() for x in caplog.records)


def test_l3_job_refused_when_role_removed(tmp_path):
    mcp, zap = _ready(tmp_path)
    jobs = mcp.zap_mcp_jobs
    # a legacy-token job whose token mapping is gone (legacy tokens now off)
    j = jobs.enqueue("legacy:bob", "bob", "spider", f"https://{HOST}/",
                     {"role": "scanner", "client": "x", "auth": "legacy_static_token"})
    mcp.zap_mcp_watchdog_tick()
    got = jobs.get(j["id"])
    assert got["state"] == "failed" and "role" in got["error"]
    # a job without a recorded principal type (queued by 0.6.0) is refused too
    j = jobs.enqueue("os:tester", "tester", "spider", f"https://{HOST}/", {"role": "admin"})
    mcp.zap_mcp_watchdog_tick()
    assert jobs.get(j["id"])["state"] == "failed"


def test_l3_oauth_job_stops_after_token_expiry(tmp_path):
    mcp, zap = _ready(tmp_path)
    jobs = mcp.zap_mcp_jobs
    j = jobs.enqueue("oid@tid", "alice", "spider", f"https://{HOST}/",
                     {"role": "scanner", "client": "x", "auth": "oauth",
                      "exp": time.time() - 1})
    mcp.zap_mcp_watchdog_tick()
    got = jobs.get(j["id"])
    assert got["state"] == "failed" and "expired" in got["error"]


def test_l3_resume_cap_and_audit(tmp_path, caplog):
    caplog.set_level(logging.INFO)
    assert JOB_MAX_ATTEMPTS == 2
    mcp, zap = _ready(tmp_path)
    jobs = mcp.zap_mcp_jobs
    a = jobs.enqueue("os:tester", "tester", "spider", f"https://{HOST}/",
                     {"role": "scanner", "auth": "os-user"}, resume=True)
    b = jobs.enqueue("os:tester", "tester", "spider", f"https://{HOST}/",
                     {"role": "scanner", "auth": "os-user"}, resume=True)
    jobs._db.execute("UPDATE jobs SET state='running', zap_instance='old', attempts=1 "
                     "WHERE id=?", (a["id"],))
    jobs._db.execute("UPDATE jobs SET state='running', zap_instance='old', attempts=2 "
                     "WHERE id=?", (b["id"],))
    build_mcp(_r6_settings(tmp_path), zap=zap, state_store=mcp.zap_mcp_store)
    assert jobs.get(a["id"])["state"] == "queued"        # one resume allowed
    assert jobs.get(b["id"])["state"] == "interrupted"   # cap reached
    recs = [json.loads(x.getMessage()) for x in caplog.records
            if '"event":"job_interrupted"' in x.getMessage()]
    by = {r["job_id"]: r for r in recs}
    assert by[a["id"]]["requeued"] is True and by[a["id"]]["attempts"] == 1
    assert by[b["id"]]["requeued"] is False and by[b["id"]]["max_attempts"] == 2


# ============================================================ R6-I4 / I5
def test_i4_session_values_extracted_for_redaction():
    # fake values assembled at run time so secret scanners don't flag the fixture
    jwt, opaque = "eyJ" + "hbGciOi.abc.def123", "opaque" + "Tok3n-XYZ-1234567"
    head = (f"HTTP/1.1 200 OK\r\nSet-Cookie: token={jwt}; Path=/\r\n"
            "Set-Cookie: lang=en\r\n")
    body = json.dumps({"authentication": {"token": opaque,
                                          "umail": "a@b.c", "bid": 1}})
    vals = zap_client.session_values(head, body)
    assert jwt in vals and opaque in vals
    assert "en" not in vals and "a@b.c" not in vals


def test_i4_session_token_redacted_in_later_errors(tmp_path):
    tok = "opaque" + "Tok3n-XYZ-1234567"

    class Z(R6Zap):
        def authenticate_as_user(self, cid, uid, li, lo=""):
            return {"status": 200, "logged_in": True, "logged_out": False,
                    "session_values": [tok]}

        def active_scan_as_user(self, url, cid, uid, policy):
            raise ZapError(f"bad session {tok}")
    zap = Z()
    mcp, _ = _ready(tmp_path, zap=zap)
    r = _call(mcp, "setup_auth", profile="staging-test")
    assert r["ok"] and tok not in json.dumps(r)
    r = _call(mcp, "start_active_scan", target_url=f"https://{HOST}/", authenticated=True)
    assert not r["ok"] and tok not in json.dumps(r)


@pytest.mark.parametrize("hdr", ["X-Api-Key:" + "abcdef1234567890", "Authorization:Basic dXNlcjpw",
                                 "Authorization:Token abc", "Authorization:Bearer abc.def",
                                 "Authorization:Bearer {%json:a%} extra",
                                 "Cookie:sid=123", "bad header {%json:a%}"])
def test_i5_session_header_literals_refused(hdr):
    with pytest.raises(CapabilityError, match="session_headers"):
        cap._check_session_headers("p", hdr)


def test_i5_session_header_templates_accepted():
    cap._check_session_headers("p", "Authorization:Bearer {%json:authentication.token%}")
    cap._check_session_headers("p", "X-Token:{%header:X-Auth%}\nAuthorization:{%json:t%}")


def test_i5_file_secret_symlink_and_owner(tmp_path, monkeypatch):
    f = tmp_path / "pw"
    f.write_text("hunter2-long")
    f.chmod(0o600)
    assert SecretRef("file", str(f)).resolve() == "hunter2-long"
    link = tmp_path / "link"
    link.symlink_to(f)
    with pytest.raises(PolicyError, match="symlink"):
        SecretRef("file", str(link)).resolve()
    f.chmod(0o640)
    with pytest.raises(PolicyError, match="readable"):
        SecretRef("file", str(f)).resolve()
    f.chmod(0o600)
    me = os.geteuid()
    monkeypatch.setattr(os, "geteuid", lambda: me + 4242 if me else 4242)
    if me != 0:
        with pytest.raises(PolicyError, match="owned"):
            SecretRef("file", str(f)).resolve()


# ============================================================ N6
def test_n6_forwarding_blocking_closes_write_gates(tmp_path, monkeypatch):
    zap = R6Zap()
    s = replace(_r6_settings(tmp_path), audit_require_forwarding=True)
    mcp = build_mcp(s, zap=zap)
    assert _call(mcp, "setup_context")["ok"]
    assert _call(mcp, "setup_auth", profile="staging-test")["ok"]
    zap.active_done = False
    out = _call(mcp, "start_active_scan", target_url=f"https://{HOST}/", authenticated=True)
    assert out["ok"], out
    assert zap.global_vars["zmg.wo.0"] == "2"
    mcp.zap_mcp_watchdog_tick()
    assert zap.global_vars["zmg.wo.0"] == "2"            # healthy: stays open
    monkeypatch.setattr(audit, "forwarding_health", lambda: [
        {"forwarder": "siem", "ok": False, "blocking": True, "failing_for_s": 120}])
    mcp.zap_mcp_watchdog_tick()
    assert zap.global_vars["zmg.wo.0"] == "0"            # SIEM down: no more writes


# ============================================================ R6-I6 reconciliation tool
def test_i6_reconcile_writes_tool(tmp_path):
    import importlib.util
    from pathlib import Path
    spec = importlib.util.spec_from_file_location(
        "reconcile_writes", Path(__file__).resolve().parent.parent / "tools" /
        "reconcile_writes.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    t, a = tmp_path / "t.jsonl", tmp_path / "a.log"
    t.write_text("\n".join(json.dumps(x) for x in [
        {"method": "GET", "path": "/"}, {"method": "POST", "path": "/api/F?x=1"},
        {"method": "POST", "path": "/api/F"}]))
    a.write_text("\n".join(json.dumps(x) for x in [
        {"event": "write_request", "kind": "sent", "write_seq": 1, "method": "POST",
         "url": f"http://{HOST}/api/F"}]))
    assert mod.main([str(t), str(a), "--wire-factor", "2"]) == 0
    assert mod.main([str(t), str(a), "--wire-factor", "1"]) == 1          # bound broken
    t.write_text(t.read_text() + "\n" + json.dumps({"method": "PUT", "path": "/x"}))
    assert mod.main([str(t), str(a)]) == 1                                # never audited
