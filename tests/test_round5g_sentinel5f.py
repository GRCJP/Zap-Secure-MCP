"""Round 5g (final freeze): Sentinel round-5f findings (R5f-L1, info).

None of these tests uses the ``no_policy_gate`` fixture: every server-profile check runs
against a (stubbed-ownership) system policy. No real DNS: the session guard in conftest
applies, and the bind names used here are stubbed.
"""
import json
import re
import socket
from pathlib import Path

import pytest
from _idp import OAUTH_RAW
from _r5 import install_system_policy, with_real_target

from zap_mcp import config as config_mod
from zap_mcp import server as server_mod

STAGING = "staging.example.com"
TOK = "0" * 64   # sha256-shaped test value, not a secret


@pytest.fixture
def key(monkeypatch):
    monkeypatch.setenv("ZAP_API_KEY", "dummy-not-a-secret-000000")


class FlipDNS:
    """Sentinel's 'late' name: loopback while the config loads, a LAN address afterwards."""

    def __init__(self, monkeypatch, name="late", first="127.0.0.1", later="192.168.1.20"):
        self.name, self.answer, self.later, self.calls = name, first, later, 0
        real = socket.getaddrinfo

        def fake(host, port, *a, **k):
            if (host or "").lower().rstrip(".") == self.name:
                self.calls += 1
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (self.answer, port or 0))]
            return real(host, port, *a, **k)
        monkeypatch.setattr(socket, "getaddrinfo", fake)

    def flip(self):
        self.answer = self.later


def _base(d: Path) -> dict:
    return {"zap_api_key_source": {"type": "env", "name": "ZAP_API_KEY"},
            "report_dir": str(d / "r"), "audit": {"file": str(d / "logs" / "a.log")}}


def _real(d: Path, hosts) -> dict:
    r = with_real_target({"allowed_hosts": list(hosts)})
    r["audit"] = {**_base(d)["audit"], **r["audit"]}
    return r


def _test_only(d: Path) -> dict:
    return {**_base(d), "allowed_hosts": ["localhost"],
            "test_hosts_allow_http": ["localhost:8080"]}


def _load(d: Path, cfg: dict, mode: str = "http"):
    p = d / "c.json"
    p.write_text(json.dumps(cfg), encoding="utf-8")
    return config_mod.load_settings(str(p), mode)


# ================================================================ R5f-L1: bind TOCTOU
@pytest.mark.parametrize("auth", ["oauth", "legacy"])
def test_r5fl1_checked_address_is_what_uvicorn_binds(tmp_path, key, monkeypatch, auth):
    """The resolver answers 127.0.0.1 at load and 192.168.1.20 afterwards: settings carry the
    checked numeric address and server.run hands exactly that to uvicorn, never the name."""
    dns = FlipDNS(monkeypatch)
    install_system_policy(tmp_path, monkeypatch, ["localhost"])
    cfg = {**_test_only(tmp_path), "bind_host": "late"}
    cfg.update({"oauth": OAUTH_RAW} if auth == "oauth" else
               {"legacy_static_tokens": True, "user_token_hashes": {"probe": TOK}})
    s = _load(tmp_path, cfg)
    assert dns.calls >= 1 and s.bind_host == "late" and s.bind_address == "127.0.0.1"
    dns.flip()                                     # the name now points at the LAN
    assert config_mod.bind_addresses("late")[0].exploded == "192.168.1.20"
    captured = {}
    import uvicorn
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: captured.update(kw))
    monkeypatch.setattr(server_mod, "start_watchdog", lambda *a, **k: None)
    server_mod.run(s)
    assert captured["host"] == "127.0.0.1"         # the checked address, not "late"
    with socket.socket() as sock:                  # and the OS binds it on loopback
        sock.bind((captured["host"], 0))
        assert sock.getsockname()[0] == "127.0.0.1"


def test_r5fl1_resolved_once_at_load(tmp_path, key, monkeypatch):
    dns = FlipDNS(monkeypatch)
    install_system_policy(tmp_path, monkeypatch, ["localhost"])
    _load(tmp_path, {**_test_only(tmp_path), "bind_host": "late", "oauth": OAUTH_RAW})
    # one getaddrinfo for the wildcard check, one for the address that is checked and bound;
    # the loopback decision and the legacy-token rule reuse it (no third lookup)
    assert dns.calls <= 2


def test_r5fl1_lan_answer_at_load_needs_opt_in_and_tls(tmp_path, key, monkeypatch):
    FlipDNS(monkeypatch, first="192.168.1.20")
    install_system_policy(tmp_path, monkeypatch, ["localhost"])
    with pytest.raises(SystemExit, match="not loopback"):
        _load(tmp_path, {**_test_only(tmp_path), "bind_host": "late", "oauth": OAUTH_RAW})


def test_r5fl1_mixed_answer_is_non_loopback(tmp_path, key, monkeypatch):
    real = socket.getaddrinfo

    def fake(host, port, *a, **k):
        if host == "mixed":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0)),
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.20", 0))]
        return real(host, port, *a, **k)
    monkeypatch.setattr(socket, "getaddrinfo", fake)
    install_system_policy(tmp_path, monkeypatch, ["localhost"])
    with pytest.raises(SystemExit, match="not loopback"):
        _load(tmp_path, {**_test_only(tmp_path), "bind_host": "mixed", "oauth": OAUTH_RAW,
                         "legacy_static_tokens": False})


def test_r5fl1_unresolvable_bind_refused(tmp_path, key, monkeypatch):
    def fail(*a, **k):
        raise socket.gaierror("no")
    install_system_policy(tmp_path, monkeypatch, ["localhost"])
    monkeypatch.setattr(socket, "getaddrinfo", fail)
    with pytest.raises(SystemExit, match="does not resolve|0.0.0.0"):
        _load(tmp_path, {**_test_only(tmp_path), "bind_host": "nowhere", "oauth": OAUTH_RAW})


@pytest.mark.parametrize("spelling,addr", [("127.1", "127.0.0.1"), ("2130706433", "127.0.0.1"),
                                           ("0x7f.1", "127.0.0.1"), ("::1", "::1"),
                                           ("[::1]", "::1"), ("localhost", "127.0.0.1")])
def test_r5fl1_bind_address_is_numeric(tmp_path, key, monkeypatch, spelling, addr):
    install_system_policy(tmp_path, monkeypatch, ["localhost"])
    s = _load(tmp_path, {**_test_only(tmp_path), "bind_host": spelling, "oauth": OAUTH_RAW})
    assert s.bind_address == addr


def test_r5fl1_stdio_default_bind_address():
    assert config_mod.Settings.__dataclass_fields__["bind_address"].default == "127.0.0.1"


# ================================================================ server checks, no opt-out
def _lan(d, **over):
    return {**_base(d), **_real(d, [STAGING]), "oauth": OAUTH_RAW, "bind_host": "10.0.0.5",
            **over}


def test_gate_non_loopback_bind_needs_explicit_opt_in(tmp_path, key, monkeypatch):
    install_system_policy(tmp_path, monkeypatch, [STAGING])
    with pytest.raises(SystemExit, match="not loopback"):
        _load(tmp_path, _lan(tmp_path, tls_cert_file="c.pem", tls_key_file="k.pem"))


def test_gate_non_loopback_with_native_tls(tmp_path, key, monkeypatch):
    install_system_policy(tmp_path, monkeypatch, [STAGING])
    s = _load(tmp_path, _lan(tmp_path, allow_non_loopback_bind=True,
                             tls_cert_file="c.pem", tls_key_file="k.pem"))
    assert s.bind_address == "10.0.0.5" and s.system_policy is not None


def test_gate_non_loopback_without_tls_refused(tmp_path, key, monkeypatch):
    install_system_policy(tmp_path, monkeypatch, [STAGING])
    with pytest.raises(SystemExit, match="native TLS"):
        _load(tmp_path, _lan(tmp_path, allow_non_loopback_bind=True))


def test_gate_proxy_refused_unless_policy_allows(tmp_path, key, monkeypatch):
    install_system_policy(tmp_path, monkeypatch, [STAGING])
    with pytest.raises(SystemExit, match="allow_behind_tls_proxy"):
        _load(tmp_path, _lan(tmp_path, allow_non_loopback_bind=True, behind_tls_proxy=True))


def test_gate_proxy_warns_when_policy_allows(tmp_path, key, monkeypatch, capsys):
    install_system_policy(tmp_path, monkeypatch, [STAGING], allow_behind_tls_proxy=True)
    s = _load(tmp_path, _lan(tmp_path, allow_non_loopback_bind=True, behind_tls_proxy=True))
    assert s.behind_tls_proxy is True and "clear text" in capsys.readouterr().err


def test_gate_self_hosted_issuer_refused(tmp_path, key, monkeypatch):
    install_system_policy(tmp_path, monkeypatch, [STAGING])
    with pytest.raises(SystemExit, match="R5e-L1"):
        _load(tmp_path, {**_base(tmp_path), **_real(tmp_path, [STAGING]), "bind_host": "127.0.0.1",
                         "oauth": {**OAUTH_RAW, "issuer": "http://127.0.0.1:9999/"}})


def test_gate_server_without_policy_refused(tmp_path, key):
    with pytest.raises(SystemExit, match="R5e-L1"):
        _load(tmp_path, {**_test_only(tmp_path), "bind_host": "127.0.0.1", "oauth": OAUTH_RAW})


def test_gate_opt_out_fixture_not_used_by_gate_tests():
    """The fixture that skips the policy gates is never used by the round-5e/5f/5g gate tests."""
    here = Path(__file__).parent
    for f in ("test_round5e_sentinel5d.py", "test_round5f_sentinel5e.py",
              "test_round5g_sentinel5f.py"):
        src = (here / f).read_text(encoding="utf-8")
        assert not re.search(r"def test_\w+\([^)]*\bno_policy_gate\b", src), f


# ================================================================ info: denylist validation
@pytest.mark.parametrize("entry", ["*.corp.local", "*.corp", "corp.*", "*corp*", "*.*", "",
                                   "   ", "corp..local", "*.", ".", "md h.gov", 5, None,
                                   "*.corp.local.*"])
def test_info_malformed_denylist_entry_refused(tmp_path, monkeypatch, entry):
    install_system_policy(tmp_path, monkeypatch, [STAGING], lab_denied_suffixes=[entry])
    with pytest.raises(SystemExit, match="lab_denied_suffixes entry .* is not valid.*Accepted"):
        config_mod.load_system_policy()


def test_info_denylist_must_be_a_list(tmp_path, monkeypatch):
    install_system_policy(tmp_path, monkeypatch, [STAGING], lab_denied_suffixes="corp.local")
    with pytest.raises(SystemExit, match="must be a list"):
        config_mod.load_system_policy()


@pytest.mark.parametrize("entries,host", [
    (["courts.example"], "app.courts.example"), ([".corp.local"], "fs.corp.local"),
    (["*.corp.*"], "lab.corp.example"), (["REGION.TEST"], "x.co.region.test"),
    (["corp.local."], "corp.local"),
])
def test_info_accepted_denylist_forms_work(tmp_path, monkeypatch, entries, host):
    install_system_policy(tmp_path, monkeypatch, [STAGING], lab_test_hosts=[host],
                          lab_denied_suffixes=entries)
    with pytest.raises(SystemExit, match="denied internal name"):
        config_mod.load_system_policy()


def test_info_recommended_denylist_is_valid():
    rec = ["courts.example", "lottery.example", "region.test", "*.corp.*", "corp.local"]
    assert config_mod.denied_suffixes(rec) == tuple(rec)
