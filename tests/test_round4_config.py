"""Round 4 config: modes, C-6 bind rules, legacy tokens, key sources, rule profiles."""
import json
import os

import pytest
from _idp import OAUTH_RAW
from _r5 import AUDIT_KEY, install_system_policy, with_real_target
from test_server import HOST

from zap_mcp import config as config_mod
from zap_mcp import rules
from zap_mcp.policy import PolicyError


def _cfg(tmp_path, **over):
    cfg = {"allowed_hosts": [HOST], "report_dir": str(tmp_path), "oauth": OAUTH_RAW}
    cfg.update(over)
    cfg = with_real_target({k: v for k, v in cfg.items() if v is not None})
    p = tmp_path / "config.json"
    p.write_text(json.dumps(cfg), encoding="utf-8")
    return str(p)


@pytest.fixture(autouse=True)
def _key(monkeypatch):
    monkeypatch.setenv("ZAP_API_KEY", "k")


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "[::]", "0:0:0:0:0:0:0:0", ""])
def test_wildcard_bind_is_refused_even_with_opt_in(tmp_path, host):
    with pytest.raises(SystemExit, match="all interfaces"):
        config_mod.load_settings(_cfg(tmp_path, bind_host=host, allow_non_loopback_bind=True,
                                      behind_tls_proxy=True))


def test_non_loopback_with_native_tls(tmp_path, no_policy_gate):
    s = config_mod.load_settings(_cfg(tmp_path, bind_host="10.0.0.5",
                                      allow_non_loopback_bind=True,
                                      tls_cert_file="c.pem", tls_key_file="k.pem"))
    assert s.tls_cert_file == "c.pem" and not s.behind_tls_proxy


def test_proxy_mode_warns(tmp_path, capsys, no_policy_gate):
    config_mod.load_settings(_cfg(tmp_path, bind_host="10.0.0.5", allow_non_loopback_bind=True,
                                  behind_tls_proxy=True))
    assert "behind_tls_proxy" in capsys.readouterr().err


def test_half_tls_config_refused(tmp_path):
    with pytest.raises(SystemExit, match="both"):
        config_mod.load_settings(_cfg(tmp_path, tls_cert_file="c.pem"))


def test_http_mode_requires_oauth_by_default(tmp_path):
    with pytest.raises(SystemExit, match="needs an oauth section"):
        config_mod.load_settings(_cfg(tmp_path, oauth=None))


def test_legacy_tokens_default_off_and_loopback_only(tmp_path, capsys, no_policy_gate):
    from zap_mcp.auth import hash_token
    s = config_mod.load_settings(_cfg(tmp_path))
    assert s.legacy_static_tokens is False and s.user_token_hashes == {}
    legacy = {"oauth": None, "legacy_static_tokens": True,
              "user_token_hashes": {"bob": hash_token("t")}}
    s = config_mod.load_settings(_cfg(tmp_path, **legacy))
    assert s.legacy_static_tokens and "do not meet" in capsys.readouterr().err
    with pytest.raises(SystemExit, match="refused outside localhost"):
        config_mod.load_settings(_cfg(tmp_path, **legacy, bind_host="10.0.0.5",
                                      allow_non_loopback_bind=True, behind_tls_proxy=True))
    with pytest.raises(SystemExit, match="not both"):
        config_mod.load_settings(_cfg(tmp_path, **{**legacy, "oauth": OAUTH_RAW}))


def test_stdio_mode_needs_no_auth_and_uses_os_user(tmp_path, monkeypatch):
    install_system_policy(tmp_path, monkeypatch, [HOST])
    s = config_mod.load_settings(_cfg(tmp_path, oauth=None, mode="stdio"))
    assert s.mode == "stdio" and s.oauth is None and s.stdio_user
    s = config_mod.load_settings(_cfg(tmp_path, oauth=None), mode="stdio")  # CLI override
    assert s.mode == "stdio"
    s = config_mod.load_settings(_cfg(tmp_path, oauth=None, mode="stdio", stdio_user="jdoe"))
    assert s.stdio_user == "jdoe"


def test_bad_mode_refused(tmp_path):
    with pytest.raises(SystemExit, match="mode must be"):
        config_mod.load_settings(_cfg(tmp_path, mode="sse"))


def test_zap_key_from_env_name_and_file(tmp_path, monkeypatch, no_policy_gate):
    monkeypatch.setenv("VAULT_ZAP_KEY", "from-vault")
    s = config_mod.load_settings(_cfg(tmp_path, zap_api_key_source={"type": "env",
                                                                     "name": "VAULT_ZAP_KEY"}))
    assert s.zap_api_key == "from-vault" and s.zap_api_key_source == "env:VAULT_ZAP_KEY"
    f = tmp_path / "zapkey"
    f.write_text("from-file\n")
    os.chmod(f, 0o600)
    s = config_mod.load_settings(_cfg(tmp_path, zap_api_key_source={"type": "file",
                                                                     "path": str(f)}))
    assert s.zap_api_key == "from-file"
    if os.name == "posix":
        os.chmod(f, 0o644)
        with pytest.raises(SystemExit, match="readable by other users"):
            config_mod.load_settings(_cfg(tmp_path, zap_api_key_source={"type": "file",
                                                                         "path": str(f)}))


def test_missing_key_message(tmp_path, monkeypatch):
    monkeypatch.delenv("ZAP_API_KEY")
    with pytest.raises(SystemExit, match="ZAP_API_KEY"):
        config_mod.load_settings(_cfg(tmp_path))


def test_rule_profiles(tmp_path, no_policy_gate):
    s = config_mod.load_settings(_cfg(tmp_path))
    assert s.active_scan_rules == rules.CONSERVATIVE and 40018 not in s.active_scan_rules
    s = config_mod.load_settings(_cfg(tmp_path, active_scan_rules="standard"))
    assert 40018 in s.active_scan_rules
    s = config_mod.load_settings(_cfg(tmp_path, active_scan_rules=[40012, 6]))
    assert s.active_scan_rules == (6, 40012) and s.rule_profile == "custom"
    with pytest.raises(SystemExit, match="only allowed when every allowed host"):
        config_mod.load_settings(_cfg(tmp_path, active_scan_rules="full"))
    s = config_mod.load_settings(_cfg(tmp_path, allowed_hosts=["localhost"],
                                      test_hosts_allow_http=["localhost:3000"],
                                      active_scan_rules="full"))
    assert s.active_scan_rules is None
    with pytest.raises(SystemExit):
        config_mod.load_settings(_cfg(tmp_path, active_scan_rules=["40012"]))


def test_dangerous_rules_never_in_named_profiles():
    dangerous = {90020, 90019, 90037, 40014, 40016, 40017, 10048, 20018, 40045, 40048,
                 40043, 90023, 40044, 30001, 30002}
    assert not dangerous & set(rules.STANDARD)


def test_test_host_with_port(tmp_path, no_policy_gate):
    s = config_mod.load_settings(_cfg(tmp_path, allowed_hosts=[HOST, "localhost"],
                                      test_hosts_allow_http=["localhost:3000"]))
    p = s.policy
    assert p.check_target("http://localhost:3000/#/search") == "http://localhost:3000/"
    assert p.site_urls() == ["http://localhost:3000", f"https://{HOST}"]
    assert p.context_include_regexes()[0] == r"^http://localhost:3000/.*"
    assert p.in_scope_url("http://localhost:3000/rest") and not p.in_scope_url(
        "http://localhost:3001/rest")
    for bad in ("http://localhost/", "http://localhost:8080/", f"http://{HOST}/"):
        with pytest.raises(PolicyError):
            p.check_target(bad)


def test_example_configs_load(tmp_path, monkeypatch):
    root = os.path.dirname(os.path.dirname(__file__))
    monkeypatch.setenv("ZAP_MCP_AUDIT_KEY", AUDIT_KEY)
    install_system_policy(tmp_path, monkeypatch, ["staging.example.com"],
                          allow_behind_tls_proxy=True)   # round 5f: the policy decides
    for name, mode in (("config.example.json", "http"), ("config.local.example.json", "stdio"),
                       ("config.server.example.json", "http")):
        s = config_mod.load_settings(os.path.join(root, name))
        assert s.mode == mode
        assert "zap_report_dir" in json.loads(open(os.path.join(root, name)).read())


def test_example_exclusions_block_destructive_paths(monkeypatch, no_policy_gate):
    root = os.path.dirname(os.path.dirname(__file__))
    monkeypatch.setenv("ZAP_MCP_AUDIT_KEY", AUDIT_KEY)
    s = config_mod.load_settings(os.path.join(root, "config.server.example.json"))
    for path in ("/admin/remove-user", "/session/destroy", "/account/deactivate",
                 "/users/42/delete", "/cache/purge", "/password/reset", "/logout",
                 "/admin/users/reset"):
        assert s.policy.is_excluded(f"https://{HOST}{path}"), path
    for path in ("/", "/search?q=x", "/profile", "/admin/report"):
        assert not s.policy.is_excluded(f"https://{HOST}{path}"), path
