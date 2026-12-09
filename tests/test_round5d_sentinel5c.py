"""Round 5d: Sentinel round-5c findings (R5c-M1, R5c-L1, R5c-L2, R5c-L3, carried L6, info)."""
import json
import logging
import os
import re
import stat as stat_mod
from pathlib import Path

import pytest
from test_round5b_evidence import EvilZap, _every_tool_result, _evil_alert
from test_round5c_sentinel5b import BENIGN
from test_server import HOST, _call, _settings

from zap_mcp import audit, evidence, server
from zap_mcp import config as config_mod
from zap_mcp.server import build_mcp
from zap_mcp.setup import DEFAULT_EXCLUSIONS
from zap_mcp.zap_client import ZapError

STAGING = "staging.example.com"


@pytest.fixture
def records():
    lines = []

    class H(logging.Handler):
        def emit(self, record):
            lines.append(json.loads(record.getMessage()))
    h = H()
    audit.audit_log.addHandler(h)
    audit.audit_log.setLevel(logging.INFO)
    yield lines
    audit.audit_log.removeHandler(h)


@pytest.fixture
def key(monkeypatch):
    monkeypatch.setenv("ZAP_API_KEY", "dummy-not-a-secret-000000")


def _cfg(d: Path, **over) -> str:
    p = d / "c.json"
    p.write_text(json.dumps({"zap_api_key_source": {"type": "env", "name": "ZAP_API_KEY"},
                             "report_dir": str(d / "r"), "mode": "stdio",
                             "audit": {"file": str(d / "logs" / "a.log")}, **over}))
    return str(p)


# ======================================================================= R5c-M1
def test_r5cm1_sentinel_c2_substitution_probe(tmp_path, key, monkeypatch):
    """Sentinel's probes/c2_policy_substitution.py: a policy owned by another (non-root)
    account, picked via ZAP_MCP_POLICY, with lab_test_ranges 0.0.0.0/0. Real admin_owned
    and load_settings; os.getuid patched to 4242 as in the probe."""
    alt = tmp_path / "altacct"
    alt.mkdir()
    os.chmod(alt, 0o755)  # noqa: S103 - reproduces Sentinel's probe (a readable folder)
    pol = alt / "policy.json"
    pol.write_text(json.dumps({"allowed_hosts": ["10.20.30.40"],
                               "lab_test_ranges": ["0.0.0.0/0"]}))
    os.chmod(pol, 0o644)
    cfg = _cfg(tmp_path, allowed_hosts=["10.20.30.40"],
               test_hosts_allow_http=["10.20.30.40:80"], evidence_mode="full",
               request_guard="off", confirm_scans="off", spider_forms=True,
               allowed_methods=["GET", "POST", "PUT", "DELETE"], exclusion_regexes=[])
    monkeypatch.setenv(config_mod.SYSTEM_POLICY_ENV, str(pol))
    for uid in (os.getuid(), 4242):
        monkeypatch.setattr(config_mod.os, "getuid", lambda u=uid: u)
        assert config_mod.admin_owned(pol) is False          # not root-owned
        with pytest.raises(SystemExit):
            config_mod.load_settings(cfg, "stdio")
    # As if root: the env var is honoured, but the file must still be root-owned.
    monkeypatch.setattr(config_mod, "running_as_admin", lambda: True)
    with pytest.raises(SystemExit, match="writable by the current user|owned"):
        config_mod.load_settings(cfg, "stdio")


def test_r5cm1_env_ignored_unless_admin_and_audited(tmp_path, key, monkeypatch, records):
    pol = tmp_path / "policy.json"
    pol.write_text(json.dumps({"allowed_hosts": ["localhost"]}))
    monkeypatch.setenv(config_mod.SYSTEM_POLICY_ENV, str(pol))
    monkeypatch.setattr(config_mod, "admin_owned", lambda p: True)
    monkeypatch.setattr(config_mod, "running_as_admin", lambda: False)
    cfg = _cfg(tmp_path, allowed_hosts=["localhost"], test_hosts_allow_http=["localhost:3000"],
               dev_no_system_policy=True)
    s = config_mod.load_settings(cfg, "stdio")
    assert s.system_policy is None                            # env var not used
    assert any("ZAP_MCP_POLICY is set but ignored" in w for w in s.startup_warnings)
    server.audit_startup(s)
    start = next(r for r in records if r.get("event") == "startup")
    assert start["system_policy"] is None and start["startup_warnings"]
    warns = [r["message"] for r in records if r.get("event") == "config_warning"]
    assert any("R5c-M1" in w for w in warns) and any("DEV MODE" in w for w in warns)
    # As root the env var is honoured and the policy hash is audited.
    monkeypatch.setattr(config_mod, "running_as_admin", lambda: True)
    s = config_mod.load_settings(cfg, "stdio")
    assert s.system_policy == str(pol) and len(s.system_policy_sha256) == 64


def test_r5cm1_running_as_admin_posix(monkeypatch):
    monkeypatch.setattr(config_mod.os, "geteuid", lambda: 0)
    assert config_mod.running_as_admin() is True
    monkeypatch.setattr(config_mod.os, "geteuid", lambda: 1000)
    assert config_mod.running_as_admin() is False


class _St:
    def __init__(self, uid, mode):
        self.st_uid, self.st_mode = uid, mode


def _fake_stats(monkeypatch, table):
    def fake(self, *a, **k):
        for prefix, st in table:
            if str(self) == prefix:
                return st
        return _St(0, stat_mod.S_IFDIR | 0o755)
    monkeypatch.setattr(Path, "stat", fake)
    monkeypatch.setattr(Path, "resolve", lambda self, strict=False: self)


@pytest.mark.parametrize("table,ok", [
    ([], True),                                                          # all root, 755/644
    ([("/etc/zap-mcp/policy.json", _St(1000, 0o100644))], False),       # file not root
    ([("/etc/zap-mcp", _St(1000, 0o40755))], False),                    # folder not root
    ([("/etc", _St(0, 0o40775))], False),                               # parent g+w
    ([("/", _St(0, 0o40757))], False),                                  # root dir o+w
    ([("/etc/zap-mcp/policy.json", _St(0, 0o100664))], False),          # file g+w
])
def test_r5cm1_posix_root_chain(monkeypatch, table, ok):
    _fake_stats(monkeypatch, table)
    assert config_mod.admin_owned(Path("/etc/zap-mcp/policy.json")) is ok


def test_r5cm1_sticky_tmp_refused(tmp_path):
    # /tmp is root-owned but world-writable (sticky): not an admin-only chain.
    assert config_mod.admin_owned(Path("/tmp")) is False  # noqa: S108 - read-only stat


def test_r5cm1_symlink_target_chain_checked(monkeypatch):
    def fake_stat(self, *a, **k):
        return _St(1000, 0o100644) if str(self).startswith("/home/u") else \
            _St(0, 0o40755)
    monkeypatch.setattr(Path, "stat", fake_stat)
    monkeypatch.setattr(Path, "resolve",
                        lambda self, strict=False: Path("/home/u/evil.json")
                        if str(self) == "/etc/zap-mcp/policy.json" else self)
    assert config_mod.admin_owned(Path("/etc/zap-mcp/policy.json")) is False


# ======================================================================= R5c-L1
def test_r5cl1_stdio_without_policy_needs_dev_flag(tmp_path, key):
    cfg = _cfg(tmp_path, allowed_hosts=["localhost"], test_hosts_allow_http=["localhost:3000"])
    with pytest.raises(SystemExit, match="R5c-L1"):
        config_mod.load_settings(cfg, "stdio")


def test_r5cl1_dev_flag_loud_and_loopback_only(tmp_path, key, capsys):
    cfg = _cfg(tmp_path, allowed_hosts=["localhost", "127.0.0.1"],
               test_hosts_allow_http=["localhost:3000", "127.0.0.1:3001"],
               dev_no_system_policy=True)
    s = config_mod.load_settings(cfg, "stdio")
    err = capsys.readouterr().err
    assert "zap-mcp DEV MODE" in err and "!!!!" in err
    assert any("DEV MODE" in w for w in s.startup_warnings)
    with pytest.raises(SystemExit, match="must be true or false"):
        config_mod.load_settings(_cfg(tmp_path, allowed_hosts=["localhost"],
                                      test_hosts_allow_http=["localhost:3000"],
                                      dev_no_system_policy="yes"), "stdio")


def test_r5cl1_dev_flag_does_not_cover_a_real_target(tmp_path, key):
    from _r5 import with_real_target
    cfg = with_real_target({"allowed_hosts": [HOST], "dev_no_system_policy": True})
    with pytest.raises(SystemExit, match="system policy|R5c-L1"):
        config_mod.load_settings(_cfg(tmp_path, **cfg), "stdio")


def test_r5cl1_flag_ignored_with_policy(tmp_path, key, monkeypatch):
    from _r5 import install_system_policy
    install_system_policy(tmp_path, monkeypatch, ["localhost"])
    s = config_mod.load_settings(_cfg(tmp_path, allowed_hosts=["localhost"],
                                      test_hosts_allow_http=["localhost:3000"],
                                      dev_no_system_policy=True), "stdio")
    assert s.system_policy and any("ignored" in w for w in s.startup_warnings)


# ======================================================================= R5c-L3
@pytest.mark.parametrize("pol,why", [
    ({"lab_test_ranges": ["0.0.0.0/0"]}, "wider than /24"),
    ({"lab_test_ranges": ["10.0.0.0/16"]}, "wider than /24"),
    ({"lab_test_ranges": ["10.20.30.0/23"]}, "wider than /24"),
    ({"lab_test_ranges": ["::/0"]}, "wider than /64"),
    ({"lab_test_ranges": ["fd00::/48"]}, "wider than /64"),
    ({"lab_test_ranges": ["8.8.8.0/24"]}, "not private"),
    ({"allowed_hosts": [STAGING, "10.9.9.9"], "lab_test_ranges": ["10.9.9.0/24"]},
     "contains real target"),
    ({"lab_test_hosts": [STAGING]}, "also a real target"),
    ({"lab_test_hosts": ["juice.examplestate.example"]}, "examplestate.example"),
    ({"lab_test_hosts": ["lab.mycorpnet.examplestate.example"]}, "examplestate.example"),
])
def test_r5cl3_lab_entries_sanity_limited(tmp_path, key, monkeypatch, pol, why):
    from _r5 import install_system_policy
    hosts = pol.pop("allowed_hosts", [STAGING])
    install_system_policy(tmp_path, monkeypatch, hosts, **pol)
    with pytest.raises(SystemExit, match=f"R5c-L3.*{re.escape(why)}"):
        config_mod.load_settings(_cfg(tmp_path, allowed_hosts=["localhost"],
                                      test_hosts_allow_http=["localhost:3000"]), "stdio")


def test_r5cl3_sane_lab_entries_accepted(tmp_path, key, monkeypatch):
    from _r5 import install_system_policy
    install_system_policy(tmp_path, monkeypatch, [STAGING], lab_test_ranges=["10.20.30.0/24",
                                                                          "fd00:1::/64"],
                          lab_test_hosts=["juice.lab.example"])
    s = config_mod.load_settings(_cfg(tmp_path, allowed_hosts=["10.20.30.40"],
                                      test_hosts_allow_http=["10.20.30.40:8080"]), "stdio")
    assert s.all_test_hosts


# ======================================================================= R5c-L2
def test_r5cl2_leak_test_names_in_path_and_tainted_titles(tmp_path):
    planted = {"msmith": "msmith", "jane": "jane-doe", "jdoe": "jdoeplanted",
               "title": "Planted Title Value", "short": "qzx"}
    zap = EvilZap()
    a = _evil_alert(20)
    a.update({"url": f"https://{HOST}/u/msmith", "attack": "x"})
    b = _evil_alert(21)
    b.update({"url": f"https://{HOST}/profile/jane-doe"})
    c = _evil_alert(22)
    c.update({"url": f"https://{HOST}/jdoeplanted/profile",
              "alert": "Cross Site Scripting (Reflected) Planted Title Value"})
    d = _evil_alert(23)
    d.update({"alert": "XSS qzx", "name": "XSS qzx"})            # 3-char value
    e = _evil_alert(24)
    e.update({"pluginId": "99999", "alert": "Scripted rule for jane-doe"})
    zap.alerts_data = [a, b, c, d, e] + zap.alerts_data
    results = _every_tool_result(build_mcp(_settings(tmp_path), zap=zap), f"https://{HOST}/")
    text = json.dumps(results)
    assert [k for k, v in planted.items() if v in text] == []
    rows = results[7]["result"]["alerts"]
    urls = {r["url"] for r in rows}
    assert {f"https://{HOST}/[SEG]/[SEG]", f"https://{HOST}/profile/[SEG]",
            f"https://{HOST}/[SEG]/profile"} <= urls
    names = {r["name"] for r in rows}
    assert names == {"Cross Site Scripting (Reflected)", "[rule 40012]", "[rule 99999]"}
    assert {r["rule_name"] for r in rows} == {"Cross Site Scripting (Reflected)", ""}


def test_r5cl2_rule_names_unavailable_fail_closed(tmp_path):
    class NoNames(EvilZap):
        def rule_names(self):
            raise ZapError("down")
    rows = _call(build_mcp(_settings(tmp_path), zap=NoNames()), "get_alerts")["result"]["alerts"]
    assert {r["name"] for r in rows} == {"[rule 40012]"}


def test_r5cl2_static_dictionary_only():
    assert evidence.summary_url("https://h/api/rest/admin/login/static/assets/x") == \
        "https://h/api/rest/admin/login/static/assets/[SEG]"
    for name in ("msmith", "jane-doe", "jdoe", "u", "janedoe"):
        assert name not in evidence.STATIC_SEGMENTS
    assert evidence._static_name("1", {"1": "Bad\nname<script>"}) == ""


# ======================================================================= carried L6
NEW_SHAPES = ["/tickets/4/escalate", "/cases/9/reopen", "/pr/3/merge", "/docs/7/sign",
              "/accounts/2/unlock", "/features/x/toggle", "/api/rule?enabled=false",
              "/api/user/5?active=0", "/x/toggle?id=1"]


@pytest.mark.parametrize("path", NEW_SHAPES)
def test_r5dl6_new_shapes_excluded(path):
    assert any(re.search(rx, path) for rx in DEFAULT_EXCLUSIONS), path


@pytest.mark.parametrize("path", BENIGN + ["/signin", "/sign-in", "/signup", "/#/register",
                                          "/rest/user/login", "/api/Users?enabled=true",
                                          "/designs", "/toggles-help", "/merged-list"])
def test_r5dl6_benign_still_pass(path):
    assert [rx for rx in DEFAULT_EXCLUSIONS if re.search(rx, path)] == []


@pytest.mark.parametrize("path", ["/admin/users/1/edit", "/api/users/1/update",
                                  "/api?update=1", "/mail"])
def test_r5dl6_sign_off_shapes_documented_not_excluded(path):
    assert [rx for rx in DEFAULT_EXCLUSIONS if re.search(rx, path)] == []
    if not (Path(__file__).parent.parent / "SUBMISSION-CHECKLIST.md").exists():
        pytest.skip("public tree: internal submission checklist not published (code check ran)")
    text = (Path(__file__).parent.parent / "SUBMISSION-CHECKLIST.md").read_text("utf-8")
    assert "`/mail`" in text and "`/edit`" in text


# ======================================================================= info
def test_r5c_info_stale_comment_fixed():
    src = Path(config_mod.__file__).read_text()
    assert "mocked PowerShell output" not in src
