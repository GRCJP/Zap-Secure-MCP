"""Round 6c: fixes for Sentinel's round-6b findings (R6b-M1, R6b-L1, I-6b-1..6, N10).
Each test names the finding it closes. The R6b-M1 corpus is the class, not the instance:
every URI that is not local or in scope, anywhere in a definition, refuses it."""
import json
import logging

import pytest
from test_round6 import (  # noqa: F401
    HOST,
    LAB,
    ORIGIN,
    R6Zap,
    _caps_lab,
    _creds,
    _iso,
    _now_ms,
    _pol,
    _profile,
    _r6_settings,
    _ready,
    _real_write,
    _sp,
)
from test_round6b import ImpZap, _imp, _write_scan
from test_server import _call

from zap_mcp import apidef, guard
from zap_mcp import capability as cap
from zap_mcp.capability import CapabilityError, load_capabilities
from zap_mcp.policy import Policy
from zap_mcp.server import build_mcp
from zap_mcp.setup import DEFAULT_EXCLUSIONS

OUT = "http://127.0.0.2:18800"          # Sentinel's out-of-scope lab host
IN = f"https://{HOST}"


def _p():
    return Policy(frozenset({HOST}), tuple(DEFAULT_EXCLUSIONS))


def _oas(paths=None, ver="3.0.1", **extra):
    d = {"openapi": ver, "info": {"title": "t", "version": "1"}, "servers": [{"url": f"{IN}/api"}],
         "paths": paths or {"/items": {"get": {"responses": {"200": {"description": "ok"}}}}}}
    d.update(extra)
    return json.dumps(d).encode()


def _q(schema, **op):
    o = {"parameters": [{"name": "q", "in": "query", "schema": schema}],
         "responses": {"200": {"description": "ok"}}}
    o.update(op)
    return {"/items": {"get": o}}


def _disc(val, ver="3.0.1"):
    return _oas(_q({"$ref": "#/components/schemas/P"}), ver=ver, components={"schemas": {"P": {
        "type": "object", "properties": {"t": {"type": "string"}},
        "discriminator": {"propertyName": "t", "mapping": {"d": val}}}}})


def _ok(raw, kind="openapi", target=None):
    return apidef.check_definition(kind, raw, _p(), target)


def _refused(raw, kind="openapi", target=None):
    with pytest.raises(apidef.DefinitionError):
        apidef.check_definition(kind, raw, _p(), target)


# ============================================================ R6b-M1: discriminator mapping
@pytest.mark.parametrize("val", [
    f"{OUT}/disc.json",                                   # Sentinel: top-level mapping
    f"{OUT}/discfrag.json#/components/schemas/D",        # Sentinel: with fragment
    "//127.0.0.2:18800/discsr.json", "HTTP://127.0.0.2:18800/discuc.json",
    "other.json#/X", "./d.json", "Pet.json", "file:///etc/passwd", "jar:file:/x.jar!/a.json",
    "http%3A%2F%2F127.0.0.2%3A18800%2Fpe", "http%253A%252F%252F127.0.0.2%253A18800%252Fx",
    f"   {OUT}/sp.json", "\u200b" + f"{OUT}/zw.json", "ｈｔｔｐ://127.0.0.2:18800/fw",
    "http:\\\\127.0.0.2:18800\\bs", "http:/127.0.0.2:18800/one",
    f"https://{HOST}@127.0.0.2:18800/ui", f"{IN}/in-scope-but-fetched.json",
])
def test_r6b_m1_discriminator_mapping_must_be_local(val):
    _refused(_disc(val))
    _refused(_disc(val, "3.1.0"))


def test_r6b_m1_discriminator_in_nested_oneof_refused():
    """Sentinel's third repro: the mapping inside a nested oneOf."""
    _refused(_oas(_q({"oneOf": [{"type": "object", "discriminator": {
        "propertyName": "t", "mapping": {"d": f"{OUT}/discnest.json"}}}]})))
    _refused(_oas(_q({"additionalProperties": {"allOf": [{"discriminator": {
        "propertyName": "t", "mapping": {"a": f"{OUT}/ap.json"}}}]}})))


@pytest.mark.parametrize("val", ["#/components/schemas/P", "Pet_2", "cat-v2"])
def test_r6b_m1_local_discriminator_mapping_accepted(val):
    _ok(_disc(val))


# ============================================================ R6b-M1: structural deny (class)
REFUSE = [
    ("callback key", _oas({"/items": {"post": {"callbacks": {"cb": {f"{OUT}/cb": {"post": {
        "responses": {"200": {"description": "ok"}}}}}},
        "responses": {"200": {"description": "ok"}}}}})),
    ("callback $ref", _oas({"/items": {"post": {"callbacks": {"cb": {"$ref": f"{OUT}/c.json"}},
                                                "responses": {"200": {"description": "ok"}}}}})),
    ("operationRef remote", _oas({"/items": {"get": {"responses": {"200": {"description": "ok",
        "links": {"l": {"operationRef": f"{OUT}/op.json#/paths/~1x/get"}}}}}}})),
    ("operationRef relative", _oas({"/items": {"get": {"responses": {"200": {"description": "ok",
        "links": {"l": {"operationRef": "o.json#/paths/x"}}}}}}})),
    ("link server", _oas({"/items": {"get": {"responses": {"200": {"description": "ok",
        "links": {"l": {"operationId": "x", "server": {"url": OUT}}}}}}}})),
    ("x- extension URL", _oas(**{"x-logo": {"url": f"{OUT}/logo.png"}})),
    ("x- extension $ref", _oas(_q({"type": "string", "x-r": {"$ref": f"{OUT}/x.json"}}))),
    ("$id absolute", _oas(_q({"$id": f"{OUT}/id.json", "type": "string"}), "3.1.0")),
    ("$id relative", _oas(_q({"$id": "p.json", "type": "string"}), "3.1.0")),
    ("$anchor URL", _oas(_q({"$anchor": f"{OUT}/a", "type": "string"}), "3.1.0")),
    ("$dynamicRef remote", _oas(_q({"$dynamicRef": f"{OUT}/d#m"}), "3.1.0")),
    ("$comment URL", _oas(_q({"$comment": f"see {OUT}/c", "type": "string"}), "3.1.0")),
    ("externalValue", _oas(_q({"type": "string"}, examples={"e": {"externalValue": f"{IN}/e"}}))),
    ("description URL", _oas(_q({"type": "string", "description": f"docs at {OUT}/d"}))),
    ("example URL", _oas(_q({"type": "string", "example": f"{OUT}/e"}))),
    ("enum file:", _oas(_q({"type": "string", "enum": ["a", "file:/etc/hosts"]}))),
    ("default data:", _oas(_q({"type": "string", "default": "data:text/plain,hi"}))),
    ("default urn:", _oas(_q({"type": "string", "default": "urn:x:y"}))),
    ("ldap", _oas(_q({"type": "string", "default": "ldap://127.0.0.2/x"}))),
    ("unknown scheme://", _oas(_q({"type": "string", "default": "foo+bar://127.0.0.2/x"}))),
    ("scheme-relative pattern", _oas(_q({"type": "string", "pattern": "//127.0.0.2/x"}))),
    ("info description", _oas(info={"title": "t", "version": "1", "description": f"{OUT}/i"})),
    ("path key //host", _oas({"//127.0.0.2:18800/x": {"get": {"responses": {"200": {
        "description": "ok"}}}}})),
    ("duplicate key", _oas().replace(b'"paths"', b'"x-a": 1, "x-a": 2, "paths"')),
    ("unicode-escaped $ref", _oas().replace(b'"responses"', b'"parameters":[{"name":"q","in":'
        b'"query","schema":{"\\u0024ref":"http://127.0.0.2:18800/u.json"}}],"responses"')),
]


@pytest.mark.parametrize("name, raw", REFUSE, ids=[n for n, _ in REFUSE])
def test_r6b_m1_any_foreign_uri_anywhere_refused(name, raw):
    _refused(raw)


ACCEPT = [
    ("control", _oas()),
    ("callback runtime expression", _oas({"/items": {"post": {"callbacks": {"cb": {
        "{$request.body#/url}": {"post": {"responses": {"200": {"description": "ok"}}}}}},
        "responses": {"200": {"description": "ok"}}}}})),
    ("local operationRef", _oas({"/items": {"get": {"responses": {"200": {"description": "ok",
        "links": {"l": {"operationRef": "#/paths/~1items/get"}}}}}}})),
    ("in-scope URL in text", _oas(_q({"type": "string", "description": f"see {IN}/x."}))),
    ("x- in-scope", _oas(**{"x-home": f"{IN}/home"})),
    ("$id anchor", _oas(_q({"$id": "#p", "type": "string"}), "3.1.0")),
    ("plain colons", _oas(_q({"type": "string", "description": "Note: ratio 1:2; a//b"}))),
]


@pytest.mark.parametrize("name, raw", ACCEPT, ids=[n for n, _ in ACCEPT])
def test_r6b_m1_local_and_in_scope_values_accepted(name, raw):
    _ok(raw)


def test_r6b_m1_documentation_fields_are_removed_not_imported():
    raw = _oas(_q({"$schema": f"{OUT}/s", "type": "string"}), "3.1.0",
               jsonSchemaDialect=f"{OUT}/dialect", externalDocs={"url": f"{OUT}/d"},
               info={"title": "t", "version": "1", "termsOfService": f"{OUT}/tos",
                     "contact": {"url": f"{OUT}/c"}, "license": {"name": "x", "url": f"{OUT}/l"}},
               components={"securitySchemes": {
                   "o": {"type": "openIdConnect", "openIdConnectUrl": f"{OUT}/oidc"},
                   "f": {"type": "oauth2", "flows": {"clientCredentials": {
                       "tokenUrl": f"{OUT}/t", "refreshUrl": f"{OUT}/r", "scopes": {}}}}}})
    body, facts, _ = _ok(raw)
    assert OUT.encode() not in body and b"127.0.0.2" not in body
    assert facts["doc_fields_removed"] == 9


def test_r6b_m1_swagger2_security_urls_removed_and_host_scope_checked():
    d = {"swagger": "2.0", "info": {"title": "t", "version": "1"}, "host": HOST,
         "schemes": ["https"],
         "paths": {"/x": {"get": {"responses": {"200": {"description": "ok"}}}}},
         "securityDefinitions": {"o": {"type": "oauth2", "flow": "application",
                                       "tokenUrl": f"{OUT}/t"}}}
    body, _, _ = _ok(json.dumps(d).encode())
    assert OUT.encode() not in body
    d["host"] = "127.0.0.2:18800"
    _refused(json.dumps(d).encode())


# ============================================================ I-6b-2: path/operation servers
def test_i6b2_path_and_operation_servers_scope_checked():
    get = {"responses": {"200": {"description": "ok"}}}
    _refused(_oas({"/items": {"servers": [{"url": OUT}], "get": get}}))
    _refused(_oas({"/items": {"get": {"servers": [{"url": OUT}], **get}}}))
    _refused(_oas({"/items": {"servers": [{"url": "file:///x"}], "get": get}}))
    _refused(_oas({"/items": {"servers": [{"url": "//127.0.0.2:18800/"}], "get": get}}))
    _refused(_oas({"/items": {"servers": [{"url": "https://{h}/", "variables": {"h": {
        "default": HOST, "enum": [HOST, "127.0.0.2:18800"]}}}], "get": get}}))
    _refused(_oas({"/items": {"servers": [{"url": "https://{h}/"}], "get": get}}))
    _refused(_oas(servers=[{"url": "https://{h}/", "variables": {"h": {"default": "127.0.0.2"}}}]))
    _, facts, _ = _ok(_oas({"/items": {"servers": [{"url": f"{IN}/v2"}], "get": get}}))
    assert facts["endpoints_declared"] == 2
    _ok(_oas({"/items": {"get": {"servers": [{"url": "/v3"}], **get}}}))


# ============================================================ R6b-M1: WSDL and GraphQL
_W = """<?xml version="1.0"?>
<definitions xmlns="http://schemas.xmlsoap.org/wsdl/" xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/"
 xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xi="http://www.w3.org/2001/XInclude"
 xmlns:wsp="http://www.w3.org/ns/ws-policy" xmlns:tns="urn:t" targetNamespace="urn:t">{pre}
<types><xsd:schema targetNamespace="urn:t">{schema}<xsd:element name="R" type="xsd:string"/>
</xsd:schema></types>
<binding name="B" type="tns:PT"><soap:binding style="document" transport="http://schemas.xmlsoap.org/soap/http"/>
<operation name="Op"><soap:operation soapAction="http://tempuri.org/Op"/></operation></binding>
<service name="S"><port name="P" binding="tns:B"><soap:address location="{addr}"/></port></service>
</definitions>"""


def _wsdl(schema="", pre="", addr=f"{IN}/soap"):
    return _W.format(schema=schema, pre=pre, addr=addr).encode()


@pytest.mark.parametrize("pre, schema, addr", [
    ('<import namespace="urn:w"/>', "", None),                        # any wsdl:import
    ('<w2:import xmlns:w2="http://www.w3.org/ns/wsdl" namespace="urn:x"/>', "", None),
    ("", '<xsd:import namespace="urn:r" schemaLocation="r.xsd"/>', None),
    ("", '<xi:include href="x.xsd"/>', None),
    ("", f'<xi:include href="{OUT}/x.xsd"/>', None),
    (f'<wsp:PolicyReference URI="{OUT}/p"/>', "", None),
    (f"<documentation>see {OUT}/doc</documentation>", "", None),
    (f'<documentation source="{OUT}/s">x</documentation>', "", None),
    ("", "", f"https://{HOST}@127.0.0.2:18800/s"),
    ("", "", f"{OUT}/s"),
])
def test_r6b_m1_wsdl_structural_deny(pre, schema, addr):
    _refused(_wsdl(schema, pre, addr or f"{IN}/soap"), "soap")


def test_r6b_m1_wsdl_nested_import_pi_and_identifiers():
    nested = _wsdl().replace(b"<types>", b'<types><import xmlns="http://schemas.xmlsoap.org/wsdl/"'
                             b' namespace="urn:n" location="' + OUT.encode() + b'/n.wsdl"/>')
    _refused(nested, "soap")
    pi = _wsdl().replace(b'<?xml version="1.0"?>\n', b'<?xml version="1.0"?>\n<?xml-stylesheet '
                         b'href="' + OUT.encode() + b'/s.xsl"?>\n')
    _refused(pi, "soap")
    # namespace names and SOAP identifier attributes are never dereferenced: allowed
    ns = _wsdl('<xsd:import namespace="http://127.0.0.2:18800/nsonly"/>',
               '<wsp:PolicyReference URI="#p1"/>').replace(
        b'xmlns:tns="urn:t"', b'xmlns:tns="urn:t" xmlns:o="' + OUT.encode() + b'/ns"')
    _, facts, _ = _ok(ns, "soap")
    assert facts["endpoints_declared"] == 1


@pytest.mark.parametrize("sdl", [
    f'extend schema @link(url: "{OUT}/spec/v2.0", import: ["@key"])\ntype Query {{ a: String }}\n',
    'extend schema @link(url: "//127.0.0.2:18800/s")\ntype Query { a: String }\n',
    f'scalar U @specifiedBy(url: "{OUT}/u")\ntype Query {{ a: U }}\n',
    json.dumps({"data": {"__schema": {"queryType": {"name": "Query"}, "description": f"{OUT}/i"}}}),
])
def test_r6b_m1_graphql_foreign_uris_refused(sdl):
    _refused(sdl.encode(), "graphql", f"{IN}/graphql")


def test_r6b_m1_graphql_plain_and_in_scope_ok():
    _ok(b"type Query { a: String }\n", "graphql", f"{IN}/graphql")
    _ok(f'"""see {IN}/doc"""\ntype Query {{ a: String }}\n'.encode(), "graphql", f"{IN}/graphql")


def test_r6b_m1_file_and_url_import_refuse_discriminator_before_zap(tmp_path, caplog):
    caplog.set_level(logging.INFO)
    mcp, zap, imp = _imp(tmp_path)
    (imp / "d.json").write_bytes(_disc(f"{OUT}/disc.json"))
    r = _call(mcp, "import_api_definition", kind="openapi", name="d.json")
    assert not r["ok"] and "external reference" in r["error"] and zap.staged == []
    zap.fetch_body = _disc(f"{OUT}/disc.json")
    r = _call(mcp, "import_api_definition", kind="openapi", url=f"{IN}/openapi.json",
              target_url=f"{IN}/")
    assert not r["ok"] and zap.staged == []
    zap.fetch_body = _disc("#/components/schemas/P")
    r = _call(mcp, "import_api_definition", kind="openapi", url=f"{IN}/openapi.json",
              target_url=f"{IN}/")
    assert r["ok"], r


# ============================================================ N10: JVM proxy mandatory
@pytest.mark.parametrize("value, ok", [
    ("127.0.0.1\t8080\t127.0.0.1\t8080\t", True),
    ("localhost\t8080\tlocalhost\t8080\t", True),
    # unset or any non-empty value: the JDK adds localhost|127.*|[::1]|0.0.0.0|[::0], and
    # "127.*" matches host names like 127.x.example that can resolve anywhere
    ("localhost\t8080\tlocalhost\t8080\t<unset>", False),
    ("127.0.0.1\t8080\t127.0.0.1\t8080\tlocalhost|127.*|[::1]", False),
    ("127.0.0.1\t8080\t127.0.0.1\t8080\tlocalhost|127.0.0.1|[::1]", False),
    ("127.0.0.1\t8080\t127.0.0.1\t8080\tlocalhost", False),
    ("<unset>\t<unset>\t<unset>\t<unset>\t<unset>", False),
    ("127.0.0.1\t8080\t<unset>\t<unset>\t", False),          # https not proxied
    ("127.0.0.1\t9999\t127.0.0.1\t9999\t", False),           # not ZAP's port
    ("proxy.corp\t8080\tproxy.corp\t8080\t", False),         # not ZAP itself
    ("127.0.0.1\t8080\t127.0.0.1\t8080\t*.gov", False),      # bypasses
    (None, False), ("garbage", False),
])
def test_n10_jvm_proxy_status(value, ok):
    assert guard.jvm_proxy_status(value, 8080)["ok"] is ok


def test_n10_guard_reports_jvm_proxy_properties():
    js = guard.render(_pol(), guard.SAFE_METHODS, None)
    assert 'ScriptVars.setGlobalVar("zmg.jvp"' in js and "http.nonProxyHosts" in js


def test_n10_import_for_non_test_host_needs_jvm_proxy(tmp_path, caplog):
    caplog.set_level(logging.INFO)
    imp = tmp_path / "imports"
    imp.mkdir()
    zap = ImpZap()
    zap.jvm_props = None          # ZAP started without the N10 properties
    mcp, _ = _ready(tmp_path, zap=zap, sp=_sp(api_import_dir=str(imp)))
    (imp / "ok.json").write_bytes(_oas())
    r = _call(mcp, "import_api_definition", kind="openapi", name="ok.json")
    assert not r["ok"] and "N10" in r["error"] and zap.staged == []
    assert any('"refused":"jvm_proxy' in x.getMessage() for x in caplog.records)
    caps_out = _call(mcp, "scan_capabilities")["result"]
    assert caps_out["jvm_proxy"]["ok"] is False
    zap2 = ImpZap()               # with the properties: imported
    mcp2, _ = _ready(tmp_path / "b", zap=zap2, sp=_sp(api_import_dir=str(imp)))
    r = _call(mcp2, "import_api_definition", kind="openapi", name="ok.json")
    assert r["ok"], r


# ============================================================ R6b-L1: allow-path alternation
@pytest.mark.parametrize("entry", [
    r"^/ab$|^/[b-hjkm-wy]\S*$",          # Sentinel's example
    r"^/ab(?:x)?$|^//.*$",               # Sentinel's second example
    r"^(?:/ab$|/[b-z]\S*$)", r"^/ab$|.*", r"^/ab$|^/cd$|^/[a-z]+$", r"^/ab|^/cd$",
    r"^/ab(?:$|/.*)", r"^/a(?:b|\S*)$", r"^/(?:ab|c)/x$", r"^/a$", r"^/ab?$", r"^/\w\w$",
])
def test_r6b_l1_alternation_cannot_widen_allow_paths(entry):
    sp = _sp()
    sp["write_scanning"][HOST] = _real_write(allow_paths=[entry])
    with pytest.raises(CapabilityError, match="allow_paths"):
        load_capabilities({}, sp, _pol())


@pytest.mark.parametrize("entry", [
    r"^/api/Feedbacks/?$", r"^/api/Feedbacks$|^/api/BasketItems$",
    r"^/api/(?:Feedbacks|BasketItems)/\d+$", r"^/rest/basket/\d+/checkout$",
])
def test_r6b_l1_specific_alternatives_accepted(entry):
    sp = _sp()
    sp["write_scanning"][HOST] = _real_write(allow_paths=[entry])
    assert load_capabilities({}, sp, _pol()).write[HOST].allow_paths == (entry,)


def test_r6b_l1_sentinel_example_cannot_reach_users_end_to_end():
    """Sentinel: '^/ab$|^/[b-hjkm-wy]\\S*$' let POST /users/1 through in 0.6.1."""
    sp = _sp()
    sp["write_scanning"][HOST] = _real_write(allow_paths=[r"^/ab$|^/[b-hjkm-wy]\S*$"])
    with pytest.raises(CapabilityError):
        load_capabilities({}, sp, _pol())


# ============================================================ I-6b-3: session header templates
@pytest.mark.parametrize("hdr", [
    "Authorization:Bearer {%PLACEHOLDERTOKENVALUE123%}",     # Sentinel's example
    "Authorization:Bearer {%script:x%}", "Authorization:Bearer {%env:HOME%}",
    "Authorization:Bearer {{token}}", "Authorization:Bearer ${TOKEN}",
    "Authorization:Bearer #{t}", "Authorization:Bearer <%= t %>",
    "Authorization:Bearer {%json:a%}{%json:b%}", "Authorization:Bearer {%json:a b%}",
    "Authorization:Bearer {%json:a%} {{x}}", "X-T:{%json:a%}$(id)",
])
def test_i6b3_template_shaped_header_values_refused(hdr):
    with pytest.raises(CapabilityError, match="session_headers"):
        load_capabilities({}, {"allowed_hosts": [HOST], "auth_profiles": {
            "p": _profile(session="header", session_headers=hdr)}}, _pol())


@pytest.mark.parametrize("hdr", ["Authorization:Bearer {%json:authentication.token%}",
                                 "X-Session:{%header:X-Session%}",
                                 "Authorization: {%json:data[0].tok%}"])
def test_i6b3_zap_templates_accepted(hdr):
    caps = load_capabilities({}, {"allowed_hosts": [HOST], "auth_profiles": {
        "p": _profile(session="header", session_headers=hdr)}}, _pol())
    assert caps.auth["p"].session_headers == hdr


# ============================================================ I-6b-4: lab windows honoured
def test_i6b4_lab_auth_window_is_honoured():
    now = _now_ms()
    past = {"start": _iso(now - 7200_000), "end": _iso(now - 3600_000)}
    raw = {"lab_auth_profiles": {"lab": _profile(host=LAB, login_url=f"{ORIGIN}/rest/user/login",
                                                 dedicated_test_account=False, window=past)}}
    caps = load_capabilities(raw, None, _pol())
    assert caps.auth["lab"].window_ms and not caps.auth["lab"].in_window(now)
    cfg = guard.guard_config(_pol(), guard.SAFE_METHODS, caps)
    assert guard.decide(cfg, "POST", f"{ORIGIN}/rest/user/login", now, {}, 5) == "login_window"
    with pytest.raises(CapabilityError, match="12 hours"):
        load_capabilities({"lab_auth_profiles": {"lab": _profile(
            host=LAB, login_url=f"{ORIGIN}/rest/user/login", dedicated_test_account=False,
            window={"start": _iso(now), "end": _iso(now + 13 * 3600_000)})}}, None, _pol())


def test_i6b4_lab_write_window_is_honoured():
    now = _now_ms()
    caps = _caps_lab(window={"start": _iso(now - 7200_000), "end": _iso(now - 3600_000)})
    assert caps.write[LAB].window_ms
    cfg = guard.guard_config(_pol(), guard.SAFE_METHODS, caps)
    assert guard.decide(cfg, "POST", f"{ORIGIN}/api/a", now, {"zmg.wo.0": "2"}) == "write_window"


# ============================================================ I-6b-5: write-log gap fails closed
def test_i6b5_gap_latches_alerts_and_closes_gates(tmp_path, caplog):
    caplog.set_level(logging.INFO)
    mcp, zap = _write_scan(tmp_path)
    zap.global_vars["zmg.wlog"] = f"3\tsent\tPOST\t2\thttps://{HOST}/api/Feedbacks"
    zap.global_vars["zmg.wseq"] = "3"
    mcp.zap_mcp_write_pump()
    msgs = [json.loads(x.getMessage()) for x in caplog.records if x.getMessage().startswith("{")]
    alert = [m for m in msgs if m.get("event") == "write_gap"]
    assert alert and alert[0]["alert"] is True and alert[0]["siem_rule"] == "ZAPMCP-WRITE-GAP"
    assert any(x.levelno == logging.CRITICAL and '"event":"write_gap"' in x.getMessage()
               for x in caplog.records)
    assert zap.global_vars["zmg.gap"] == "1-2" and zap.global_vars["zmg.wo.0"] == "0"
    # the records after the gap are still audited
    assert any(m.get("event") == "write_request" and m.get("write_seq") == 3 for m in msgs)
    assert zap.global_vars["zmg.wack"] == "3"
    # write scans and logins are refused until ZAP restarts
    r = _call(mcp, "start_active_scan", target_url=f"https://{HOST}/", authenticated=True)
    assert not r["ok"]
    r = _call(mcp, "setup_auth", profile="staging-test")
    assert not r["ok"] and "gap" in r["error"]
    assert _call(mcp, "scan_capabilities")["result"]["write_gap"] == "1-2"


def test_i6b5_guard_blocks_writes_and_logins_while_gap_latched():
    cfg, now = guard.guard_config(_pol(), guard.SAFE_METHODS, _caps_lab()), _now_ms()
    st = {"zmg.wo.0": "2", "zmg.gap": "4-4"}
    assert guard.decide(cfg, "POST", f"{ORIGIN}/api/a", now, st) == "write_gap"
    assert guard.decide(cfg, "POST", f"{ORIGIN}/rest/user/login", now, {"zmg.gap": "4-4"}, 5) \
        == "write_gap"
    assert guard.decide(cfg, "GET", f"{ORIGIN}/x", now, {"zmg.gap": "4-4"}) is None
    assert "write_gap" in guard.REASONS


def test_i6b5_server_never_clears_the_gap_latch():
    import inspect

    from zap_mcp import server
    src = inspect.getsource(server)
    assert "set_global_var(guard.VAR_GAP, f\"{first}-{last}\")" in src
    assert src.count("guard.VAR_GAP,") == 1     # only ever set to the gap range


# ============================================================ I-6b-6: per-path reconcile
def _rec_files(tmp_path, target, audit_recs):
    t = tmp_path / "t.jsonl"
    a = tmp_path / "a.log"
    t.write_text("\n".join(json.dumps(x) for x in target) + "\n")
    a.write_text("\n".join(json.dumps(x) for x in audit_recs) + "\n")
    return str(t), str(a)


def test_i6b6_reconcile_bound_is_per_path(tmp_path, capsys):
    import importlib.util
    from pathlib import Path
    spec = importlib.util.spec_from_file_location(
        "rw", Path(__file__).resolve().parent.parent / "tools" / "reconcile_writes.py")
    rw = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(rw)
    # 10 audited writes to /a, 1 to /b; target saw /a x10 and /b x8 (b over 4x its own)
    audit_recs = [{"event": "write_request", "kind": "sent", "write_seq": i, "method": "POST",
                   "url": f"http://{LAB}:3401/a"} for i in range(1, 11)]
    audit_recs.append({"event": "write_request", "kind": "sent", "write_seq": 11,
                       "method": "POST", "url": f"http://{LAB}:3401/b"})
    target = [{"method": "POST", "path": "/a"}] * 10 + [{"method": "POST", "path": "/b"}] * 8
    t, a = _rec_files(tmp_path, target, audit_recs)
    assert rw.main([t, a]) == 1          # aggregate 18 <= 44 holds, per-path fails
    out = capsys.readouterr().out
    assert "per-path bound" in out and "NOT RECONCILED" in out
    target = [{"method": "POST", "path": "/a"}] * 10 + [{"method": "POST", "path": "/b?x=1"}] * 4
    t, a = _rec_files(tmp_path, target, audit_recs)
    assert rw.main([t, a]) == 0
    assert rw._path("/x?y#z") == "/x" and rw._path("http://h/p?q") == "/p"


def test_version_is_0_6_2():
    from pathlib import Path

    import tomllib
    root = Path(__file__).resolve().parent.parent
    assert tomllib.loads((root / "pyproject.toml").read_text())["project"]["version"] >= "0.6.2"
    assert cap.MAX_LOGIN_RPS_REAL == 1.0
    assert build_mcp is not None and R6Zap is not None and _r6_settings is not None
