"""Round 5e: Sentinel round-5d findings (R5d-M1, R5d-L1, info: POSIX ACL).

Every case of Sentinel's d1 probe (out/d1_policy_absent_paths.txt) and d2 probe
(out/d2_lab_policy.txt) is reproduced here; Windows is simulated (os.name = "nt").
"""
import hashlib
import json
import pathlib
import re
import uuid
from pathlib import Path

import pytest
from _idp import OAUTH_RAW
from _r5 import REAL_DEFAULT_POLICY_PATH, REAL_RESOLVE_HOST, install_system_policy, with_real_target

from zap_mcp import config as config_mod

STAGING = "staging.example.com"
TOK = hashlib.sha256(b"probe-token-not-secret").hexdigest()   # test value, not a secret
RELAXED = {"evidence_mode": "full", "request_guard": "off", "confirm_scans": "off",
           "spider_forms": True, "allowed_methods": ["GET", "POST", "PUT", "DELETE"],
           "exclusion_regexes": []}
LEGACY = {"bind_host": "127.0.0.1", "legacy_static_tokens": True,
          "user_token_hashes": {"probe": TOK}}


@pytest.fixture
def key(monkeypatch):
    monkeypatch.setenv("ZAP_API_KEY", "dummy-not-a-secret-000000")


def _base(d: Path) -> dict:
    return {"zap_api_key_source": {"type": "env", "name": "ZAP_API_KEY"},
            "report_dir": str(d / "r"), "audit": {"file": str(d / "logs" / "a.log")}}


def _real(d: Path, hosts) -> dict:
    r = with_real_target({"allowed_hosts": list(hosts)})
    r["audit"] = {**_base(d)["audit"], **r["audit"]}
    return r


def _load(d: Path, cfg: dict, mode: str):
    p = d / "c.json"
    p.write_text(json.dumps(cfg), encoding="utf-8")
    return config_mod.load_settings(str(p), mode)


# ================================================================ R5d-M1 (a) Windows
def test_r5dm1_known_folder_guid_is_programdata():
    g = config_mod._known_folder_guid(config_mod.FOLDERID_PROGRAM_DATA)
    assert bytes(g) == uuid.UUID("62AB5D82-FDC1-4DC3-A9DD-070D1D495D97").bytes_le


def test_r5dm1_source_never_reads_programdata_env():
    src = Path(config_mod.__file__).read_text(encoding="utf-8")
    assert not re.search(r"environ[^\n]*ProgramData|getenv\([^)]*ProgramData", src)
    assert "SHGetKnownFolderPath" in src


def _as_windows(monkeypatch):
    monkeypatch.setattr(config_mod, "default_system_policy_path", REAL_DEFAULT_POLICY_PATH)
    monkeypatch.setattr(config_mod, "Path", pathlib.PosixPath)   # usable Path while faked
    monkeypatch.setattr(config_mod.os, "name", "nt")


def test_r5dm1_d1a_programdata_env_redirect_ignored(tmp_path, monkeypatch):
    """d1(a): ProgramData pointed at an empty, user-made folder no longer moves the path."""
    empty, real = tmp_path / "empty", tmp_path / "ProgramDataKF"
    empty.mkdir()
    (real / "zap-mcp").mkdir(parents=True)
    (real / "zap-mcp" / "policy.json").write_text(json.dumps({"allowed_hosts": [STAGING]}))
    monkeypatch.setenv("ProgramData", str(empty))
    monkeypatch.setattr(config_mod, "windows_program_data", lambda: str(real))
    monkeypatch.setattr(config_mod, "running_as_admin", lambda: False)
    monkeypatch.setattr(config_mod, "admin_owned", lambda p: True)
    monkeypatch.delenv(config_mod.SYSTEM_POLICY_ENV, raising=False)
    _as_windows(monkeypatch)
    path = config_mod.default_system_policy_path()
    sp, where = config_mod.load_system_policy()
    monkeypatch.undo()
    assert str(path) == str(real / "zap-mcp" / "policy.json")
    assert sp is not None and sp["allowed_hosts"] == [STAGING] and str(real) in str(where)


@pytest.mark.parametrize("exc", [OSError("E_FAIL"), AttributeError("no shell32"), ValueError()])
def test_r5dm1_known_folder_failure_refuses(monkeypatch, exc):
    def boom():
        raise exc
    monkeypatch.setattr(config_mod, "windows_program_data", boom)
    _as_windows(monkeypatch)
    with pytest.raises(SystemExit) as ei:
        config_mod.default_system_policy_path()
    monkeypatch.undo()
    assert "Known Folder API" in str(ei.value) and "R5d-M1" in str(ei.value)


def test_r5dm1_posix_default_path(monkeypatch):
    assert REAL_DEFAULT_POLICY_PATH() == Path("/etc/zap-mcp/policy.json")


# ================================================================ R5d-M1 (b) no policy
def test_r5dm1_d1b_stdio_loopback_dev_flag_accepted(tmp_path, key):
    s = _load(tmp_path, {**_base(tmp_path), "allowed_hosts": ["localhost"],
                         "test_hosts_allow_http": ["localhost:8080"],
                         "dev_no_system_policy": True, **RELAXED}, "stdio")
    assert s.system_policy is None and any("DEV MODE" in w for w in s.startup_warnings)


def test_r5dm1_d1b_stdio_no_flag_refused(tmp_path, key):
    with pytest.raises(SystemExit, match="R5d-M1.*every mode"):
        _load(tmp_path, {**_base(tmp_path), "allowed_hosts": ["localhost"],
                         "test_hosts_allow_http": ["localhost:8080"], **RELAXED}, "stdio")


def test_r5dm1_d1b_stdio_real_host_dev_flag_refused(tmp_path, key):
    with pytest.raises(SystemExit, match="R5d-M1"):
        _load(tmp_path, {**_base(tmp_path), **_real(tmp_path, ["10.20.30.40"]),
                         "dev_no_system_policy": True}, "stdio")


@pytest.mark.parametrize("label,hosts,relaxed", [
    ("loopback test host, relaxed", ["localhost"], True),
    ("real internal host 10.20.30.40", ["10.20.30.40"], False),
    ("two hosts incl. another non-test host", [STAGING, "other-agency-host.example.com"], False),
])
@pytest.mark.parametrize("dev", [False, True])
def test_r5dm1_d1b_http_legacy_tokens_refused_without_policy(tmp_path, key, label, hosts,
                                                            relaxed, dev):
    """d1(b): the three http + legacy-token cases Sentinel saw ACCEPTED are now refused,
    with or without the dev flag."""
    if relaxed:
        cfg = {**_base(tmp_path), **LEGACY, "allowed_hosts": hosts,
               "test_hosts_allow_http": ["localhost:8080"], **RELAXED}
    else:
        cfg = {**_base(tmp_path), **LEGACY, **_real(tmp_path, hosts)}
    if dev:
        cfg["dev_no_system_policy"] = True
    with pytest.raises(SystemExit, match="R5d-M1"):
        _load(tmp_path, cfg, "http")


def test_r5dm1_legacy_message_names_legacy(tmp_path, key):
    with pytest.raises(SystemExit, match="legacy_static_tokens needs the admin-owned"):
        _load(tmp_path, {**_base(tmp_path), **LEGACY, **_real(tmp_path, ["10.20.30.40"])},
              "http")


def test_r5dm1_legacy_allowed_with_policy(tmp_path, key, monkeypatch):
    install_system_policy(tmp_path, monkeypatch, ["10.20.30.40"])
    s = _load(tmp_path, {**_base(tmp_path), **LEGACY, **_real(tmp_path, ["10.20.30.40"])},
              "http")
    assert s.system_policy is not None


def test_r5dm1_oauth_loopback_without_policy_refused(tmp_path, key):
    with pytest.raises(SystemExit, match="R5e-L1"):
        _load(tmp_path, {**_base(tmp_path), "oauth": OAUTH_RAW, "bind_host": "127.0.0.1",
                         **_real(tmp_path, [STAGING])}, "http")


# Round 5f (Sentinel R5e-L1): the two OAuth no-policy cases this file accepted in round 5e
# (dev flag on an http loopback bind; OAuth on a non-loopback TLS bind) are now refused;
# see tests/test_round5f_sentinel5e.py.


def test_r5dm1_missing_policy_file_refused(tmp_path, key, monkeypatch):
    """The default path does not exist: no policy, no flag -> refused (fail closed)."""
    monkeypatch.setattr(config_mod, "default_system_policy_path",
                        lambda: tmp_path / "absent" / "policy.json")
    monkeypatch.delenv(config_mod.SYSTEM_POLICY_ENV, raising=False)
    with pytest.raises(SystemExit, match="absent/policy.json"):
        _load(tmp_path, {**_base(tmp_path), "allowed_hosts": ["localhost"]}, "stdio")


# ================================================================ R5d-L1 lab names
def _lab(tmp_path, monkeypatch, **extra):
    install_system_policy(tmp_path, monkeypatch, [STAGING], **extra)
    return config_mod.load_system_policy()


@pytest.mark.parametrize("host", [
    "lab.stategov.example", "staging.dept.state.region.test", "stategov.example",
    "staging.corpnet.local", "mycorpnet.test",
    "app.corpnet.example", "examplestate.example.lab.example", "examplestategov.lab",
    "examplestate-gov.lab",
    "LAB.EXAMPLESTATE.EXAMPLE.", "juice.examplestate.example",
])
def test_r5dl1_state_lab_names_refused(tmp_path, monkeypatch, host):
    with pytest.raises(SystemExit, match="R5d-L1.*protected or denied internal name"):
        _lab(tmp_path, monkeypatch, lab_test_hosts=[host])


def test_r5dl1_admin_denylist(tmp_path, monkeypatch):
    with pytest.raises(SystemExit, match="denied internal name"):
        _lab(tmp_path, monkeypatch, lab_test_hosts=["staging.agency.example"],
             lab_denied_suffixes=["agency.example"])
    sp, _ = _lab(tmp_path, monkeypatch, lab_test_hosts=["juice.lab.example"],
                 lab_denied_suffixes=["agency.example"])
    assert sp is not None


@pytest.mark.parametrize("host", ["juice.lab.example", "md-lab.example", "gov.lab"])
def test_r5dl1_ordinary_lab_names_accepted(tmp_path, monkeypatch, host):
    sp, _ = _lab(tmp_path, monkeypatch, lab_test_hosts=[host])
    assert sp is not None


# ================================================================ R5d-L1 lab ranges
@pytest.mark.parametrize("net", [
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",    # TEST-NET-1/2/3
    "198.18.0.0/24", "198.19.5.0/24",                       # benchmarking 198.18/15
    "240.0.0.0/24", "255.255.255.0/24", "0.0.0.0/24",       # reserved / broadcast / this-net
    "169.254.1.0/24", "169.254.169.0/24", "127.0.0.0/24",   # link-local / metadata / loopback
    "100.64.0.0/24", "224.0.0.0/24", "8.8.8.0/24",          # CGNAT / multicast / public
    "2001:db8::/64", "::ffff:0:0/96", "fe80::/64", "::1/128", "ff02::/64",
])
def test_r5dl1_reserved_and_documentation_ranges_refused(tmp_path, monkeypatch, net):
    with pytest.raises(SystemExit, match="not private address space"):
        _lab(tmp_path, monkeypatch, lab_test_ranges=[net])


@pytest.mark.parametrize("net", ["10.20.30.0/24", "172.16.5.0/24", "192.168.1.0/24",
                                 "fd00::/64", "10.20.30.7/32"])
def test_r5dl1_private_ranges_accepted(tmp_path, monkeypatch, net):
    sp, _ = _lab(tmp_path, monkeypatch, lab_test_ranges=[net])
    assert sp is not None


def test_r5dl1_range_containing_resolved_real_target_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(config_mod, "resolve_host",
                        lambda h, timeout=3.0: ["10.20.30.7"] if h == STAGING else [])
    with pytest.raises(SystemExit, match=r"contains real target .*resolves to \['10.20.30.7'\]"):
        _lab(tmp_path, monkeypatch, lab_test_ranges=["10.20.30.0/24"])


def test_r5dl1_resolved_outside_range_accepted(tmp_path, monkeypatch):
    monkeypatch.setattr(config_mod, "resolve_host", lambda h, timeout=3.0: ["10.99.0.5"])
    sp, _ = _lab(tmp_path, monkeypatch, lab_test_ranges=["10.20.30.0/24"])
    assert sp is not None


def test_r5dl1_resolution_failure_warns_and_audits(tmp_path, key, monkeypatch):
    install_system_policy(tmp_path, monkeypatch, [STAGING], lab_test_ranges=["10.20.30.0/24"])
    s = _load(tmp_path, {**_base(tmp_path), **_real(tmp_path, [STAGING])}, "stdio")
    hits = [w for w in s.startup_warnings if "R5d-L1: could not resolve real target" in w]
    assert hits and STAGING in hits[0]


def test_r5dl1_no_dns_without_lab_ranges(tmp_path, monkeypatch):
    called = []
    monkeypatch.setattr(config_mod, "resolve_host", lambda h, timeout=3.0: called.append(h))
    _lab(tmp_path, monkeypatch, lab_test_hosts=["juice.lab.example"])
    assert called == []


def test_r5dl1_resolve_host_real_function(monkeypatch):
    import socket

    def boom(*a, **k):
        raise socket.gaierror("no")
    monkeypatch.setattr(socket, "getaddrinfo", boom)
    with pytest.raises(OSError, match="failed"):
        REAL_RESOLVE_HOST("x.invalid", timeout=1.0)
    ans = [(2, 1, 6, "", ("10.0.0.1", 0))] * 2
    monkeypatch.setattr(socket, "getaddrinfo", lambda h, p: ans)
    assert REAL_RESOLVE_HOST("x", timeout=1.0) == ["10.0.0.1"]


def test_r5dl1_resolve_host_times_out(monkeypatch):
    import socket
    import threading
    gate = threading.Event()
    monkeypatch.setattr(socket, "getaddrinfo", lambda h, p: gate.wait(5) or [])
    try:
        with pytest.raises(OSError, match="timed out"):
            REAL_RESOLVE_HOST("slow.example", timeout=0.05)
    finally:
        gate.set()


# ================================================================ info: POSIX ACL
def test_info_posix_acl_detected(monkeypatch):
    monkeypatch.setattr(config_mod.os, "listxattr",
                        lambda p: ["system.posix_acl_access"], raising=False)
    assert config_mod._has_posix_acl(Path("/etc/zap-mcp/policy.json")) is True
    monkeypatch.setattr(config_mod.os, "listxattr", lambda p: ["security.selinux"],
                        raising=False)
    assert config_mod._has_posix_acl(Path("/etc/zap-mcp/policy.json")) is False

    def err(p):
        raise OSError(95, "not supported")
    monkeypatch.setattr(config_mod.os, "listxattr", err, raising=False)
    assert config_mod._has_posix_acl(Path("/x")) is False
    monkeypatch.delattr(config_mod.os, "listxattr", raising=False)
    assert config_mod._has_posix_acl(Path("/x")) is False


def test_info_admin_owned_refuses_acl(monkeypatch):
    import stat as stat_mod

    class St:
        st_uid, st_mode = 0, stat_mod.S_IFREG | 0o644
    monkeypatch.setattr(Path, "stat", lambda self, *a, **k: St())
    monkeypatch.setattr(Path, "resolve", lambda self, strict=False: self)
    monkeypatch.setattr(config_mod.os, "listxattr", lambda p: [], raising=False)
    assert config_mod.admin_owned(Path("/etc/zap-mcp/policy.json")) is True
    monkeypatch.setattr(config_mod.os, "listxattr",
                        lambda p: ["system.posix_acl_access"] if p == "/etc/zap-mcp" else [],
                        raising=False)
    assert config_mod.admin_owned(Path("/etc/zap-mcp/policy.json")) is False
