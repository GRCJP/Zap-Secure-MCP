"""Regression tests for the issues found in the December 2026 security review."""
import asyncio
import json
import logging
import re

import pytest
from _r5 import with_real_target
from test_server import API_KEY, HOST, FakeZap, _call, _settings

from zap_mcp import config as config_mod
from zap_mcp.auth import USER_SCOPE_KEY, TokenAuth, audit_log, hash_token
from zap_mcp.policy import (
    Policy,
    PolicyError,
    check_report_name,
    check_scan_id,
    redact_json_report,
    redact_text,
    zap_exclude_regex,
)
from zap_mcp.server import build_mcp
from zap_mcp.zap_client import ZapClient, ZapError

POLICY = Policy(frozenset({HOST}), (r"(?i)/logout", r"/payment", r"(?i)/(send-email|notify)"))


@pytest.fixture
def audit_lines():
    lines = []

    class H(logging.Handler):
        def emit(self, record):
            lines.append(json.loads(record.getMessage()))

    h = H()
    audit_log.addHandler(h)
    audit_log.setLevel(logging.INFO)
    yield lines
    audit_log.removeHandler(h)


# ---- F1: exclusions were ineffective inside ZAP (ZAP uses full-match) --------------

def _zap_matches(regex, url):
    """Emulate ZAP Context.isExcluded: query stripped, CASE_INSENSITIVE, matches()."""
    url = url.split("?", 1)[0]
    m = re.match(r"^\(\?([imsux]+)\)", regex)
    flags = re.I
    if m:
        regex = regex[m.end():]
        flags |= re.S if "s" in m.group(1) else 0
    return re.fullmatch(regex, url, flags) is not None


def test_original_exclusion_regex_never_matches_in_zap():
    assert not _zap_matches(r"(?i)/logout", f"https://{HOST}/app/logout")


@pytest.mark.parametrize("url", [f"https://{HOST}/app/logout", f"https://{HOST}/LOGOUT?x=1",
                                 f"https://{HOST}/a/payment/confirm",
                                 f"https://{HOST}/api/send-email"])
def test_rewritten_exclusions_match_in_zap(url):
    assert any(_zap_matches(r, url) for r in POLICY.context_exclude_regexes())


def test_rewritten_exclusions_do_not_overmatch():
    assert not any(_zap_matches(r, f"https://{HOST}/app/home")
                   for r in POLICY.context_exclude_regexes())


def test_zap_exclude_regex_keeps_leading_flags_first():
    # Round 5b (R5-L1): DOTALL ("s") is added to the leading flags.
    assert zap_exclude_regex("(?i)/logout") == "(?si)(?:.{2049}.*+|.*(?:/logout).*)"  # 6f cap
    assert zap_exclude_regex("/x") == "(?s)(?:.{2049}.*+|.*(?:/x).*)"


def test_setup_context_sends_zap_form_exclusions(tmp_path):
    fake = FakeZap()
    _call(build_mcp(_settings(tmp_path), zap=fake), "setup_context")
    assert ("exclude", ("(?si)(?:.{2049}.*+|.*(?:/logout).*)",)) in fake.calls


def test_partial_context_setup_does_not_unlock_scans(tmp_path):
    class Broken(FakeZap):
        def exclude_from_context(self, name, regex):
            raise ZapError("boom")

    mcp = build_mcp(_settings(tmp_path), zap=Broken())
    assert _call(mcp, "setup_context")["ok"] is False
    out = _call(mcp, "start_spider", target_url=f"https://{HOST}/")
    assert out["ok"] is False and "setup_context" in out["error"]


def test_setup_context_is_idempotent(tmp_path):
    fake = FakeZap()
    mcp = build_mcp(_settings(tmp_path), zap=fake)
    _call(mcp, "setup_context")
    _call(mcp, "setup_context")
    assert sum(1 for c in fake.calls if c[0] == "new_context") == 1
    assert sum(1 for c in fake.calls if c[0] == "include") == 1


# ---- F2: URL parsing / normalisation ------------------------------------------------

@pytest.mark.parametrize("url", [
    f"https://{HOST}./",                    # trailing dot
    f" https://{HOST}/",                    # leading space (urlsplit strips it)
    f"https://{HOST}/a\nb",                 # newline (urlsplit strips it)
    f"https://{HOST[:5]}\t{HOST[5:]}/",     # tab inside host (urlsplit strips it)
    f"https://evil.example\\@{HOST}/",      # backslash userinfo trick
    f"https://{HOST}\\@evil.example/",
    f"https://{HOST}@evil.example/",
    f"https://{HOST}:443@evil.example/",
    f"https://evil.example#@{HOST}/",
    f"https://{HOST}:443:80/",
    f"https://{HOST}:99999/",
    "https://ѕtg1.example.com/",  # Cyrillic s
    f"https://{HOST}/%6cogout",              # encoded exclusion
    f"https://{HOST}/%256cogout",            # double-encoded exclusion
    f"https://{HOST}/PAYMENT",               # case (ZAP is case-insensitive)
    "https:///" + HOST,
    "",
])
def test_bypass_attempts_are_refused(url):
    with pytest.raises(PolicyError):
        POLICY.check_target(url)


def test_target_is_normalised_before_reaching_zap():
    assert POLICY.check_target(f"https://{HOST.upper()}:443/App?q=1#frag") == \
        f"https://{HOST}/App?q=1"
    assert POLICY.check_target(f"https://{HOST}") == f"https://{HOST}/"


def test_invalid_exclusion_regex_fails_at_load():
    with pytest.raises(ValueError):
        Policy(frozenset({HOST}), ("(unclosed",))


# ---- F3: redaction gaps and report corruption ---------------------------------------

def test_json_report_stays_valid_and_redacted():
    report = json.dumps({"site": [
        {"@host": HOST, "alerts": [{"instances": [{
            "evidence": "Set-Cookie: JSESSIONID=abc123SECRET; Path=/",
            "uri": f"https://{HOST}/x?access_token=tok999SECRET&a=1",
            "otherinfo": "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig12345"}]}]},
        {"@host": "cdn.other.example", "alerts": [{"name": "third-party"}]},
    ]}, indent=2)
    out = redact_json_report(report, POLICY)
    data = json.loads(out)  # must still parse
    assert [s["@host"] for s in data["site"]] == [HOST]
    for secret in ("abc123SECRET", "tok999SECRET", "eyJzdWIiOiIxIn0"):
        assert secret not in out
    assert "a=1" in out


def test_original_line_regex_would_have_broken_json():
    line = '{"evidence": "Set-Cookie: a=b", "next": 1}'
    assert json.loads(redact_text(line)) == {"evidence": "Set-Cookie: [REDACTED]", "next": 1}


@pytest.mark.parametrize("text,secret", [
    ("Bearer abcdefghijklmnop", "abcdefghijklmnop"),
    ("token eyJhbGciOiJub25lIn0.eyJ1c2VyIjoiYSJ9.", "eyJ1c2VyIjoiYSJ9"),
    ("GET /a?session=S3SS10N&x=1", "S3SS10N"),
    ("/app;jsessionid=JS3SS", "JS3SS"),
    ('{"password":"hunter22"}', "hunter22"),
    ("X-CSRF-Token: csrfVALUE", "csrfVALUE"),
    ("x-zap-api-key: zk123", "zk123"),
    ("Proxy-Authorization: Basic Zm9vOmJhcg==", "Zm9vOmJhcg=="),
])
def test_additional_secret_shapes_are_redacted(text, secret):
    assert secret not in redact_text(text)


def test_html_report_structure_survives_redaction():
    html = "<td>Set-Cookie: JSESSIONID=abc; HttpOnly</td><td>next</td>"
    assert redact_text(html) == "<td>Set-Cookie: [REDACTED]</td><td>next</td>"


def test_unexpected_exception_text_never_reaches_client(tmp_path, audit_lines):
    class Weird(FakeZap):
        def version(self):
            raise KeyError(f"Cookie leaked {API_KEY} sessionsecret")

    out = _call(build_mcp(_settings(tmp_path), zap=Weird()), "zap_status")
    assert out == {"ok": False, "error": "Internal error (KeyError)."}
    assert audit_lines[-1]["ok"] is False


# ---- F4: ZAP API key leakage via env proxy / redirects ------------------------------

class _Resp:
    def __init__(self, status=200, body=b'{"version": "2.16.1"}'):
        self.status_code, self._body, self.encoding = status, body, "utf-8"

    def iter_content(self, chunk_size):
        for i in range(0, len(self._body), chunk_size):
            yield self._body[i:i + chunk_size]

    def close(self):
        pass


class _Session:
    def __init__(self, resp):
        self.headers, self.trust_env, self.kwargs, self.resp = {}, True, None, resp

    def get(self, url, **kwargs):
        self.kwargs = kwargs
        return self.resp


def test_client_ignores_env_proxies_and_redirects():
    s = _Session(_Resp())
    client = ZapClient("http://127.0.0.1:8080", "K", session=s)
    assert client.version() == "2.16.1"
    assert s.trust_env is False
    assert s.kwargs["allow_redirects"] is False
    assert s.headers["X-ZAP-API-Key"] == "K"


def test_client_redirect_is_an_error_not_followed():
    client = ZapClient("http://127.0.0.1:8080", "K", session=_Session(_Resp(302, b"")))
    with pytest.raises(ZapError):
        client.version()


def test_client_caps_response_size():
    client = ZapClient("http://127.0.0.1:8080", "K", session=_Session(_Resp(body=b"x" * 2000)),
                       max_bytes=1000)
    with pytest.raises(ZapError):
        client.version()


def test_client_wraps_bad_json_and_missing_fields():
    with pytest.raises(ZapError):
        ZapClient("http://127.0.0.1:8080", "K", session=_Session(_Resp(body=b"<html>"))).version()
    with pytest.raises(ZapError):
        ZapClient("http://127.0.0.1:8080", "K", session=_Session(_Resp(body=b"{}"))).version()


def test_client_has_no_arbitrary_path_primitive():
    assert not hasattr(ZapClient, "raw_get")
    assert not hasattr(ZapClient, "report")  # round 2: replaced by generate_report


# ---- F5: config hardening -----------------------------------------------------------

def _write_cfg(tmp_path, **over):
    cfg = {"allowed_hosts": [HOST], "report_dir": str(tmp_path),
           "user_token_hashes": {"alice": hash_token("t")},
           "legacy_static_tokens": True}
    cfg.update(over)
    cfg = with_real_target(cfg)
    p = tmp_path / "config.json"
    p.write_text(json.dumps(cfg), encoding="utf-8")
    return str(p)


def test_config_loads_with_defaults(tmp_path, monkeypatch, no_policy_gate):
    monkeypatch.setenv("ZAP_API_KEY", "k")
    s = config_mod.load_settings(_write_cfg(tmp_path))
    assert s.max_active_scan_minutes == 120 and s.bind_host == "127.0.0.1"


@pytest.mark.parametrize("over", [
    {"zap_url": "http://zap.example:8080"},                       # key over plain http
    {"bind_host": "0.0.0.0"},                                      # exposed without TLS
    {"user_token_hashes": {"REPLACE_WITH_USERNAME": "REPLACE_WITH_SHA256_FROM_gen_token.py"}},
    {"exclusion_regexes": ["(bad"]},
    {"max_active_scan_minutes": 0},
    {"allowed_hosts": ["*.example.com"]},
])
def test_unsafe_config_is_refused(tmp_path, monkeypatch, over):
    monkeypatch.setenv("ZAP_API_KEY", "k")
    with pytest.raises(SystemExit):
        config_mod.load_settings(_write_cfg(tmp_path, **over))


_OAUTH = {"issuer": "https://login.microsoftonline.com/t/v2.0",
          "jwks_url": "https://login.microsoftonline.com/t/discovery/v2.0/keys",
          "audience": "api://zap-mcp", "resource_server_url": "https://zap.example/mcp",
          "tenant_id": "t", "required_scopes": ["Scan.Access"]}


def test_non_loopback_bind_needs_explicit_opt_in(tmp_path, monkeypatch, no_policy_gate):
    # Round 4 (C-6): a non-loopback bind also needs TLS here or at a proxy, and OAuth,
    # because legacy static tokens are refused outside localhost.
    monkeypatch.setenv("ZAP_API_KEY", "k")
    base = {"bind_host": "10.1.2.3", "allow_non_loopback_bind": True,
            "legacy_static_tokens": False, "oauth": _OAUTH}
    with pytest.raises(SystemExit, match="native TLS"):
        config_mod.load_settings(_write_cfg(tmp_path, **base))
    s = config_mod.load_settings(_write_cfg(tmp_path, **base, behind_tls_proxy=True))
    assert s.bind_host == "10.1.2.3" and s.oauth is not None
    with pytest.raises(SystemExit, match="refused outside localhost"):
        config_mod.load_settings(_write_cfg(tmp_path, bind_host="10.1.2.3",
                                            allow_non_loopback_bind=True,
                                            behind_tls_proxy=True))


# ---- F6: auth middleware ------------------------------------------------------------

def _run(app, scope):
    sent = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(msg):
        sent.append(msg)

    asyncio.run(app(scope, receive, send))
    return sent


def test_websocket_scope_is_closed_not_passed_through():
    called = []

    async def inner(scope, receive, send):
        called.append(scope["type"])

    sent = _run(TokenAuth(inner, {"alice": hash_token("x")}), {"type": "websocket", "headers": []})
    assert called == [] and sent == [{"type": "websocket.close", "code": 1008}]


def test_bearer_scheme_is_case_insensitive_and_user_is_recorded():
    seen = {}

    async def inner(scope, receive, send):
        seen["user"] = scope.get(USER_SCOPE_KEY)
        await send({"type": "http.response.start", "status": 200, "headers": []})

    scope = {"type": "http", "method": "POST", "path": "/mcp",
             "headers": [(b"authorization", b"bearer tok")]}
    _run(TokenAuth(inner, {"alice": hash_token("tok")}), scope)
    assert seen["user"] == "alice"


def test_malformed_hash_in_config_is_rejected():
    with pytest.raises(ValueError):
        TokenAuth(lambda *a: None, {"alice": "not-a-hash"})


# ---- F7: input validation -----------------------------------------------------------

def test_report_name_rejects_windows_device_names():
    for bad in ("CON", "nul", "COM1", "lpt9"):
        with pytest.raises(PolicyError):
            check_report_name(bad)


def test_scan_id_must_be_numeric(tmp_path):
    with pytest.raises(PolicyError):
        check_scan_id("1&recurse=false")
    out = _call(build_mcp(_settings(tmp_path), zap=FakeZap()), "scan_status",
                kind="active", scan_id="../x")
    assert out["ok"] is False


def test_get_alerts_validates_and_limits(tmp_path):
    fake = FakeZap()
    fake.alerts_data = [{"risk": "Low", "alert": f"a{i}", "url": f"https://{HOST}/{i}"}
                        for i in range(50)]
    mcp = build_mcp(_settings(tmp_path), zap=fake)
    out = _call(mcp, "get_alerts", limit=10)["result"]
    assert out["count"] == 50 and out["returned"] == 10 and len(out["alerts"]) == 10
    assert ("alerts", (f"https://{HOST}",)) in fake.calls
    assert _call(mcp, "get_alerts", risk="Critical")["ok"] is False
    assert _call(mcp, "get_alerts", limit=100000)["ok"] is False


def test_one_spider_at_a_time(tmp_path):
    class Running(FakeZap):
        def spider_status(self, sid):
            return 40

        def ajax_status(self):
            return "running"

    mcp = build_mcp(_settings(tmp_path), zap=Running())
    _call(mcp, "setup_context")
    assert _call(mcp, "start_spider", target_url=f"https://{HOST}/")["ok"] is True
    assert _call(mcp, "start_spider", target_url=f"https://{HOST}/")["ok"] is False
    assert _call(mcp, "start_spider", target_url=f"https://{HOST}/", ajax=True)["ok"] is False


# ---- Known limit: maximum active-scan duration ----------------------------------------

class FakeTimer:
    created = []

    def __init__(self, interval, fn, args=()):
        self.interval, self.fn, self.args = interval, fn, args
        self.cancelled = self.daemon = False
        FakeTimer.created.append(self)

    def start(self):
        pass

    def cancel(self):
        self.cancelled = True

    def fire(self):
        self.fn(*self.args)


class RunningScan(FakeZap):
    def __init__(self):
        super().__init__()
        self.progress = 30

    def active_status(self, sid):
        return self.progress

    def stop_active(self, sid):
        self._rec("stop", sid)
        self.progress = 100


def test_active_scan_auto_stops_after_max_duration(tmp_path, audit_lines):
    FakeTimer.created.clear()
    fake = RunningScan()
    mcp = build_mcp(_settings(tmp_path), zap=fake, timer_factory=FakeTimer)
    _call(mcp, "setup_context")
    out = _call(mcp, "start_active_scan", target_url=f"https://{HOST}/")
    assert out["result"]["max_minutes"] == 120
    assert not any(c[0] == "active_max" for c in fake.calls)  # no global ZAP option
    timer = FakeTimer.created[-1]
    assert timer.interval == 120 * 60 and timer.daemon is True
    assert _call(mcp, "start_active_scan", target_url=f"https://{HOST}/")["ok"] is False
    timer.fire()
    assert ("stop", ("20",)) in fake.calls
    assert any(e.get("event") == "auto_stop" and e["ok"] for e in audit_lines)
    assert _call(mcp, "start_active_scan", target_url=f"https://{HOST}/")["ok"] is True


def test_manual_stop_cancels_auto_stop_timer(tmp_path):
    FakeTimer.created.clear()
    mcp = build_mcp(_settings(tmp_path), zap=RunningScan(), timer_factory=FakeTimer)
    _call(mcp, "setup_context")
    _call(mcp, "start_active_scan", target_url=f"https://{HOST}/")
    _call(mcp, "stop_active_scan", scan_id="20")
    assert FakeTimer.created[-1].cancelled is True


def test_stale_scan_id_after_zap_restart_does_not_block(tmp_path):
    class Restarted(FakeZap):
        def active_status(self, sid):
            raise ZapError("ZAP error does_not_exist: Does Not Exist")

    mcp = build_mcp(_settings(tmp_path), zap=Restarted(), timer_factory=FakeTimer)
    _call(mcp, "setup_context")
    assert _call(mcp, "start_active_scan", target_url=f"https://{HOST}/")["ok"] is True
    assert _call(mcp, "start_active_scan", target_url=f"https://{HOST}/")["ok"] is True
