"""Setup wizard, profile selection and the never-prompt-without-a-TTY rule."""
import io
import json
import os

import pytest
from _r5 import AUDIT_KEY, install_system_policy

from zap_mcp import __main__ as cli
from zap_mcp import config as config_mod
from zap_mcp import setup as setup_mod


def _answers(*values):
    it = iter(values)

    def ask(question, default=""):
        try:
            v = next(it)
        except StopIteration:
            return default
        return default if v is None else v
    return ask


def test_non_tty_without_mode_exits_with_clear_error(tmp_path, monkeypatch):
    monkeypatch.setattr(setup_mod, "is_interactive", lambda: False)
    cfg = tmp_path / "c.json"
    cfg.write_text(json.dumps({"allowed_hosts": ["x.example"]}))
    with pytest.raises(SystemExit, match="Pass --mode stdio\\|http"):
        cli.main(["--config", str(cfg)])
    with pytest.raises(SystemExit, match="not a terminal"):
        cli.resolve_mode(None, cfg, interactive=False)


def test_non_tty_never_calls_input(tmp_path, monkeypatch):
    monkeypatch.setattr(setup_mod, "is_interactive", lambda: False)
    monkeypatch.setattr("builtins.input", lambda *a: pytest.fail("prompted"))
    monkeypatch.setattr(setup_mod, "tty_ask", lambda *a: pytest.fail("prompted"))
    with pytest.raises(SystemExit):
        cli.main(["--config", str(tmp_path / "missing.json")])


def test_mode_from_cli_then_config(tmp_path):
    cfg = tmp_path / "c.json"
    cfg.write_text(json.dumps({"mode": "stdio"}))
    assert cli.resolve_mode("http", cfg, interactive=False) == "http"
    assert cli.resolve_mode(None, cfg, interactive=False) == "stdio"


def test_interactive_asks_local_or_server(tmp_path):
    cfg = tmp_path / "none.json"
    assert cli.resolve_mode(None, cfg, True, ask=_answers("l")) == "stdio"
    assert cli.resolve_mode(None, cfg, True, ask=_answers("server")) == "http"
    assert cli.resolve_mode(None, cfg, True, ask=_answers("x", "s")) == "http"


def test_setup_refuses_without_tty(monkeypatch):
    monkeypatch.setattr(setup_mod, "is_interactive", lambda: False)
    with pytest.raises(SystemExit, match="interactive"):
        setup_mod.run_setup(profile="local")


def test_setup_local_writes_config_and_stdio_snippet(tmp_path, monkeypatch):
    out = io.StringIO()
    path, snippet = setup_mod.run_setup(
        out_dir=tmp_path, out=out,
        ask=_answers("l", None, "localhost:3000", str(tmp_path / "rep"), None, "jdoe"))
    assert path.name == "config.local.json"
    if os.name == "posix":
        assert (os.stat(path).st_mode & 0o777) == 0o600
    entry = snippet["mcpServers"]["zap-mcp-local"]
    assert entry["args"][:4] == ["-m", "zap_mcp", "--mode", "stdio"]
    assert str(path.resolve()) in entry["args"]
    assert "zap-mcp-local" in out.getvalue()
    raw = path.read_text()
    assert "ZAP_API_KEY" in raw and "apikey" not in raw.lower().replace("zap_api_key", "")
    monkeypatch.setenv("ZAP_API_KEY", "k")
    monkeypatch.setenv("ZAP_MCP_AUDIT_KEY", AUDIT_KEY)
    with pytest.raises(SystemExit, match="admin-owned system policy"):
        config_mod.load_settings(str(path))
    install_system_policy(tmp_path, monkeypatch, [setup_mod.DEFAULT_HOST])
    # R5b-H1: a loopback test host is not exempt from the admin policy (a local port
    # forward could reach any host); the policy must name it.
    with pytest.raises(SystemExit, match="R5b-H1"):
        config_mod.load_settings(str(path))
    install_system_policy(tmp_path, monkeypatch, [setup_mod.DEFAULT_HOST],
                          lab_test_hosts=["localhost"])
    s = config_mod.load_settings(str(path))
    assert s.mode == "stdio" and s.stdio_user == "jdoe"
    assert s.confirm_scans == "required" and s.audit_hmac_key == AUDIT_KEY.encode()
    assert "localhost" in s.policy.http_hosts and s.policy.http_port("localhost") == 3000
    with pytest.raises(SystemExit, match="already exists"):
        setup_mod.run_setup(profile="local", out_dir=tmp_path, out=io.StringIO(),
                            ask=_answers())


def test_setup_server_writes_oauth_config_and_remote_snippet(tmp_path, monkeypatch, no_policy_gate):
    out = io.StringIO()
    path, snippet = setup_mod.run_setup(
        profile="server", out_dir=tmp_path, out=out,
        ask=_answers(None, "", str(tmp_path / "rep"), None, "tenant-guid", "api-guid",
                     "https://zap-mcp.agency.example/mcp"))
    assert path.name == "config.server.json"
    entry = snippet["mcpServers"]["zap-mcp-server"]
    assert entry["url"] == "https://zap-mcp.agency.example/mcp"
    assert entry["oauth"]["scopes"] == ["api://api-guid/Scan.Access"]
    monkeypatch.setenv("ZAP_API_KEY", "k")
    monkeypatch.setenv("ZAP_MCP_AUDIT_KEY", AUDIT_KEY)
    s = config_mod.load_settings(str(path))
    assert s.mode == "http" and s.oauth.issuer.endswith("/tenant-guid/v2.0")
    assert s.oauth.max_lifetime_minutes == 60  # round 6f (MAU-05)
    assert s.legacy_static_tokens is False


def test_check_flag_validates_config(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("ZAP_API_KEY", "k")
    monkeypatch.setenv("ZAP_MCP_AUDIT_KEY", AUDIT_KEY)
    install_system_policy(tmp_path, monkeypatch, [setup_mod.DEFAULT_HOST])
    root = os.path.dirname(os.path.dirname(__file__))
    cli.main(["--config", os.path.join(root, "config.local.example.json"), "--check"])
    assert "mode=stdio" in capsys.readouterr().err
