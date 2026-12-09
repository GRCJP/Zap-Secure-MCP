"""Round 5f: Sentinel round-5e findings (R5e-L1, R5e-I1, info).

Every case of Sentinel's probes e1_oauth_exception and e1b_bind_resolution is reproduced.
No test here (or anywhere in the suite) performs real DNS: conftest installs a
session-wide resolver guard (R5e-I1) and stubs the names a case needs.
"""
import json
import socket
from pathlib import Path

import conftest
import pytest
from _idp import OAUTH_RAW
from _r5 import REAL_RESOLVE_HOST, install_system_policy, with_real_target

from zap_mcp import config as config_mod

STAGING = "staging.example.com"
TOK = "0" * 64   # sha256-shaped test value, not a secret
RELAXED = {"evidence_mode": "full", "request_guard": "off", "confirm_scans": "off",
           "spider_forms": True, "allowed_methods": ["GET", "POST", "PUT", "DELETE"],
           "exclusion_regexes": []}


@pytest.fixture
def key(monkeypatch):
    monkeypatch.setenv("ZAP_API_KEY", "dummy-not-a-secret-000000")


@pytest.fixture
def stub_dns(monkeypatch):
    """Sentinel's stub names: devbox -> 127.0.1.1, lan-alias -> 192.168.1.20."""
    table = {"devbox": ["127.0.1.1"], "lan-alias": ["192.168.1.20"],
             "mixed": ["127.0.0.1", "192.168.1.20"], "localhost-lan": ["192.168.1.20"]}
    real = socket.getaddrinfo

    def fake(host, port, *a, **k):
        h = (host or "").lower().rstrip(".")
        if h in table:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0)) for ip in table[h]]
        return real(host, port, *a, **k)
    monkeypatch.setattr(socket, "getaddrinfo", fake)


def _base(d: Path) -> dict:
    return {"zap_api_key_source": {"type": "env", "name": "ZAP_API_KEY"},
            "report_dir": str(d / "r"), "audit": {"file": str(d / "logs" / "a.log")}}


def _real(d: Path, hosts) -> dict:
    r = with_real_target({"allowed_hosts": list(hosts)})
    r["audit"] = {**_base(d)["audit"], **r["audit"]}
    return r


def _test_only(d: Path) -> dict:
    return {**_base(d), "allowed_hosts": ["localhost"],
            "test_hosts_allow_http": ["localhost:8080"], **RELAXED}


def _load(d: Path, cfg: dict, mode: str = "http"):
    p = d / "c.json"
    p.write_text(json.dumps(cfg), encoding="utf-8")
    return config_mod.load_settings(str(p), mode)


# ============================================================ R5e-L1 (e1): no exception
E1_BINDS = ["127.0.0.1", "localhost", "127.1", "2130706433", "0x7f.1", "localhost.",
            "localhost.localdomain", "devbox"]


@pytest.mark.parametrize("bind", E1_BINDS)
@pytest.mark.parametrize("dev", [False, True])
def test_r5el1_e1_loopback_spellings_refused_without_policy(tmp_path, key, stub_dns, bind,
                                                            dev):
    cfg = {**_test_only(tmp_path), "oauth": OAUTH_RAW, "bind_host": bind,
           "allow_non_loopback_bind": True, "behind_tls_proxy": True}
    if dev:
        cfg["dev_no_system_policy"] = True
    with pytest.raises(SystemExit, match="R5e-L1"):
        _load(tmp_path, cfg)


def test_r5el1_e1_lan_bind_with_tls_proxy_claim_refused(tmp_path, key):
    cfg = {**_test_only(tmp_path), "oauth": OAUTH_RAW, "bind_host": "192.168.1.20",
           "allow_non_loopback_bind": True, "behind_tls_proxy": True}
    with pytest.raises(SystemExit, match="R5e-L1"):
        _load(tmp_path, cfg)


@pytest.mark.parametrize("relaxed", [False, True])
def test_r5el1_e1_real_hosts_on_127_1_refused(tmp_path, key, relaxed):
    cfg = {**_base(tmp_path), **_real(tmp_path, ["10.20.30.40", STAGING]), "oauth": OAUTH_RAW,
           "bind_host": "127.1"}
    if relaxed:
        cfg.update(RELAXED)
    with pytest.raises(SystemExit):
        _load(tmp_path, cfg)


def test_r5el1_e1_dev_flag_plus_legacy_refused(tmp_path, key):
    cfg = {**_test_only(tmp_path), "bind_host": "127.0.0.1", "legacy_static_tokens": True,
           "user_token_hashes": {"probe": TOK}, "dev_no_system_policy": True}
    with pytest.raises(SystemExit, match="R5d-M1"):
        _load(tmp_path, cfg)


def test_r5el1_dev_flag_is_stdio_only(tmp_path, key):
    s = _load(tmp_path, {**_test_only(tmp_path), "dev_no_system_policy": True}, "stdio")
    assert any("DEV MODE" in w for w in s.startup_warnings)
    with pytest.raises(SystemExit, match="R5e-L1"):
        _load(tmp_path, {**_test_only(tmp_path), "oauth": OAUTH_RAW, "bind_host": "127.0.0.1",
                         "dev_no_system_policy": True})


def test_r5el1_server_with_policy_still_starts(tmp_path, key, monkeypatch):
    install_system_policy(tmp_path, monkeypatch, [STAGING])
    s = _load(tmp_path, {**_base(tmp_path), **_real(tmp_path, [STAGING]), "oauth": OAUTH_RAW,
                         "bind_host": "127.0.0.1"})
    assert s.system_policy is not None and s.oauth is not None


# ============================================================ R5e-L1: self-hosted issuer
@pytest.mark.parametrize("field,url", [
    ("issuer", "http://127.0.0.1:9999/"),             # Sentinel's verify_sync case
    ("issuer", "https://127.1/"),
    ("issuer", "https://localhost./tenant/v2.0"),
    ("issuer", "https://idp.localhost/"),
    ("issuer", "https://2130706433/"),
    ("jwks_url", "http://127.0.0.1:9999/keys"),
    ("jwks_url", "https://[::1]/keys"),
    ("jwks_url", "https://0x7f.1/keys"),
])
def test_r5el1_loopback_or_http_issuer_refused_for_real_targets(tmp_path, key, monkeypatch,
                                                                field, url):
    install_system_policy(tmp_path, monkeypatch, [STAGING])
    oauth = {**OAUTH_RAW, field: url}
    with pytest.raises(SystemExit, match="R5e-L1|must be https"):
        _load(tmp_path, {**_base(tmp_path), **_real(tmp_path, [STAGING]), "oauth": oauth,
                         "bind_host": "127.0.0.1"})


def test_r5el1_loopback_issuer_allowed_for_test_only(tmp_path, key, monkeypatch):
    install_system_policy(tmp_path, monkeypatch, ["localhost"], allowed_rule_profiles=[
        "conservative", "full"])
    oauth = {**OAUTH_RAW, "issuer": "http://127.0.0.1:9999/",
             "jwks_url": "http://127.0.0.1:9999/keys"}
    s = _load(tmp_path, {**_test_only(tmp_path), "oauth": oauth, "bind_host": "127.0.0.1"})
    assert s.oauth is not None and s.all_test_hosts


@pytest.mark.parametrize("host,loop", [
    ("localhost", True), ("LOCALHOST.", True), ("a.localhost", True),
    ("localhost.localdomain", True), ("127.1", True), ("2130706433", True), ("0x7f.1", True),
    ("::1", True), ("login.microsoftonline.com", False), ("10.0.0.1", False),
    ("deadbeef", False), ("", False),
])
def test_r5el1_url_host_is_loopback_without_dns(host, loop):
    assert config_mod.url_host_is_loopback(host) is loop


# ============================================================ R5e-L1: proxy is the policy's call
def _lan_proxy(d):
    return {**_base(d), **_real(d, [STAGING]), "oauth": OAUTH_RAW, "bind_host": "10.1.2.3",
            "allow_non_loopback_bind": True, "behind_tls_proxy": True}


def test_r5el1_behind_tls_proxy_needs_policy_permission(tmp_path, key, monkeypatch):
    install_system_policy(tmp_path, monkeypatch, [STAGING])
    with pytest.raises(SystemExit, match="allow_behind_tls_proxy"):
        _load(tmp_path, _lan_proxy(tmp_path))


@pytest.mark.parametrize("val", ["true", 1, None])
def test_r5el1_behind_tls_proxy_only_literal_true(tmp_path, key, monkeypatch, val):
    install_system_policy(tmp_path, monkeypatch, [STAGING], allow_behind_tls_proxy=val)
    with pytest.raises(SystemExit, match="allow_behind_tls_proxy"):
        _load(tmp_path, _lan_proxy(tmp_path))


def test_r5el1_behind_tls_proxy_allowed_by_policy(tmp_path, key, monkeypatch):
    install_system_policy(tmp_path, monkeypatch, [STAGING], allow_behind_tls_proxy=True)
    s = _load(tmp_path, _lan_proxy(tmp_path))
    assert s.behind_tls_proxy is True


def test_r5el1_native_tls_needs_no_proxy_permission(tmp_path, key, monkeypatch):
    install_system_policy(tmp_path, monkeypatch, [STAGING])
    cfg = {**_lan_proxy(tmp_path), "behind_tls_proxy": False,
           "tls_cert_file": str(tmp_path / "c.pem"), "tls_key_file": str(tmp_path / "k.pem")}
    assert _load(tmp_path, cfg).behind_tls_proxy is False


# ============================================================ R5e-L1 (e1b): resolved loopback
@pytest.mark.parametrize("host,loop", [
    ("127.0.0.1", True), ("127.1", True), ("2130706433", True), ("0x7f.1", True),
    ("localhost", True), ("localhost.", True), ("localhost.localdomain", True),
    ("::1", True), ("[::1]", True), ("devbox", True),
    ("192.168.1.20", False), ("lan-alias", False), ("mixed", False),
    ("localhost-lan", False), ("10.1.2.3", False),
])
def test_r5el1_e1b_bind_is_loopback_by_address(stub_dns, host, loop):
    assert config_mod.bind_is_loopback(host) is loop


def test_r5el1_e1b_unresolvable_bind_is_not_loopback(monkeypatch):
    def fail(*a, **k):
        raise socket.gaierror("no")
    monkeypatch.setattr(socket, "getaddrinfo", fail)
    assert config_mod.bind_is_loopback("nowhere") is False


@pytest.mark.parametrize("spelling", ["127.1", "2130706433", "0x7f.1"])
def test_r5el1_e1b_os_binds_legacy_spelling_to_loopback(spelling):
    """Sentinel e1b: the OS binds these to 127.0.0.1; bind_is_loopback agrees."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((spelling, 0))
        assert s.getsockname()[0] == "127.0.0.1"
    assert config_mod.bind_is_loopback(spelling) is True


def test_r5el1_e1b_localhost_mapped_to_lan_needs_tls(monkeypatch, key, tmp_path):
    """/etc/hosts mapping 'localhost' to a LAN address: the bind is not loopback, so the
    non-loopback rules (explicit opt-in + TLS) apply."""
    real = socket.getaddrinfo

    def fake(host, port, *a, **k):
        if (host or "").lower() == "localhost":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.20", 0))]
        return real(host, port, *a, **k)
    monkeypatch.setattr(socket, "getaddrinfo", fake)
    install_system_policy(tmp_path, monkeypatch, [STAGING])
    with pytest.raises(SystemExit, match="not loopback"):
        _load(tmp_path, {**_base(tmp_path), **_real(tmp_path, [STAGING]), "oauth": OAUTH_RAW,
                         "bind_host": "localhost"})


# ============================================================ R5e-I1: no State DNS
def test_r5ei1_session_dns_guard_blocks_real_names():
    start = len(conftest.DNS_ATTEMPTS)
    with pytest.raises(socket.gaierror, match="test DNS guard"):
        socket.getaddrinfo(STAGING, None)
    with pytest.raises(socket.gaierror, match="test DNS guard"):
        socket.gethostbyname(STAGING)
    with pytest.raises(OSError):
        REAL_RESOLVE_HOST(STAGING, timeout=1.0)   # the production resolver hits the guard too
    assert conftest.DNS_ATTEMPTS[start:] == [STAGING, STAGING, STAGING]
    del conftest.DNS_ATTEMPTS[start:]          # expected here; do not fail this test


def test_r5ei1_guard_answers_literals_and_loopback_without_dns():
    assert socket.getaddrinfo("127.1", None)[0][4][0] == "127.0.0.1"
    assert socket.getaddrinfo("localhost.", None)[0][4][0] == "127.0.0.1"
    assert socket.gethostbyname("::1") == "::1"


def test_r5ei1_lab_check_with_stubbed_resolver_warns(tmp_path, key, monkeypatch):
    """d2 with the resolver stubbed: STAGING by name is not resolved; the policy loads with an
    audited warning."""
    install_system_policy(tmp_path, monkeypatch, [STAGING], lab_test_ranges=["10.20.30.0/24"])
    s = _load(tmp_path, {**_base(tmp_path), **_real(tmp_path, [STAGING])}, "stdio")
    assert any("could not resolve real target" in w for w in s.startup_warnings)


# ============================================================ info
def test_info_default_acl_on_folder_refused(monkeypatch):
    monkeypatch.setattr(config_mod.os, "listxattr",
                        lambda p: ["system.posix_acl_default"], raising=False)
    assert config_mod._has_posix_acl(Path("/etc/zap-mcp")) is True


@pytest.mark.parametrize("host,denied", [
    ("app.courts.example", True), ("lab.corp.example", True), ("x.co.region.test", True),
    ("file01.corp.local", True), ("corp.lab", True), ("md-health.lab", False),
    ("juice.lab.example", False),
])
def test_info_recommended_denylist(tmp_path, monkeypatch, host, denied):
    rec = ["courts.example", "lottery.example", "region.test", "*.corp.*", "corp.local"]
    install_system_policy(tmp_path, monkeypatch, [STAGING], lab_test_hosts=[host],
                          lab_denied_suffixes=rec)
    if denied:
        with pytest.raises(SystemExit, match="denied internal name"):
            config_mod.load_system_policy()
    else:
        assert config_mod.load_system_policy()[0] is not None
