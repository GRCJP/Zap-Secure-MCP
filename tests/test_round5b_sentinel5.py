"""Round 5b: fixes for Sentinel's round-5 findings (R5-M1, R5-M2, R5-L1, R5-L2, R5-L3,
R5-L5, R5-L6, R5-L7)."""
import json
import logging
import shutil
import subprocess
import time
from pathlib import Path

import pytest
from _r5 import install_system_policy, with_real_target
from test_review_fixes import FakeTimer
from test_round4_server import URL, Clock, _with
from test_server import HOST, FakeZap, _call, _settings

from zap_mcp import audit, guard
from zap_mcp import config as config_mod
from zap_mcp.policy import Policy, decode_candidates, zap_exclude_regex
from zap_mcp.server import build_mcp
from zap_mcp.setup import DEFAULT_EXCLUSIONS
from zap_mcp.state import StateStore

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(autouse=True)
def _zapkey(monkeypatch):
    monkeypatch.setenv("ZAP_API_KEY", "k")
    monkeypatch.setenv("ZAP_MCP_TEST_AUDIT_KEY", "test-only-audit-hmac-key-0123456789abcdef")


def _write(tmp_path, cfg, name="config.json"):
    p = tmp_path / name
    p.write_text(json.dumps(cfg), encoding="utf-8")
    return str(p)


def _stdio_cfg(tmp_path, **over):
    cfg = with_real_target({"allowed_hosts": [HOST], "mode": "stdio",
                            "report_dir": str(tmp_path / "reports")})
    cfg.update(over)
    return cfg


class _Capture(logging.Handler):
    def __init__(self):
        super().__init__()
        self.events = []

    def emit(self, record):
        try:
            self.events.append(json.loads(record.getMessage()))
        except ValueError:
            pass


@pytest.fixture
def captured():
    h = _Capture()
    audit.audit_log.addHandler(h)
    audit.audit_log.setLevel(logging.INFO)
    yield h.events
    audit.audit_log.removeHandler(h)


# ====================================================== R5-M1 Windows policy ACL check
GOOD = "O:BAG:SYD:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)"
GOOD_OI = "O:SYD:AI(A;OICIID;FA;;;SY)(A;OICIIO;GA;;;CO)(A;OICIID;FR;;;BU)"


@pytest.mark.parametrize("sddl,why", [
    ("O:S-1-5-21-1-2-3-1001D:(A;;FA;;;SY)", "owner"),
    ("O:BAD:(A;;FA;;;BA)(A;;FW;;;BU)", "write-type"),
    ("O:BAD:(A;;0x2;;;AU)", "write-type"),
    ("O:BAD:(A;;GA;;;WD)", "write-type"),
    ("O:BAD:(A;;WD;;;S-1-5-21-9-9-9-500)", "write-type"),      # WRITE_DAC
    ("O:BAD:(A;;SD;;;BU)", "write-type"),                       # DELETE
    ("O:BAD:NO_ACCESS_CONTROL", "NULL DACL"),
])
def test_r5m1_sddl_user_write_or_foreign_owner_is_refused(sddl, why):
    probs = config_mod.sddl_problems(sddl)
    assert probs and any(why in p for p in probs)


@pytest.mark.parametrize("sddl", [GOOD, GOOD_OI, "O:SYD:(A;;FA;;;BA)",
                                  "O:BAD:(D;;FA;;;BU)(A;;FR;;;BU)", "O:BAD:"])
def test_r5m1_admin_only_sddl_passes(sddl):
    assert config_mod.sddl_problems(sddl) == []


@pytest.mark.parametrize("bad", ["", "D:(A;;FA;;;SY)", "O:BA", "O:BAD:(A;;FA;;;SY",
                                 "O:BAD:(A;;ZZ;;;BU)", "O:BAD:(X;;FA;;;BU)",
                                 "O:BAD:(A;;FA;;;QQ)", "O:BAD:(A;;FA)"])
def test_r5m1_unparsable_sddl_fails_closed(bad, monkeypatch, tmp_path):
    try:
        probs = config_mod.sddl_problems(bad)
    except config_mod.AclError:
        probs = None
    assert probs is None or probs  # never "admin-only"
    monkeypatch.setattr(config_mod, "read_sddl", lambda p: bad)
    assert config_mod.windows_admin_owned(tmp_path / "p.json") is False


def test_r5m1_pywin32_path_checks_file_and_folder(monkeypatch, tmp_path):
    seen = []

    def fake(p):
        seen.append(p)
        return GOOD if p.name == "p.json" else "O:BAD:(A;;FW;;;BU)"
    monkeypatch.setattr(config_mod, "_sddl_pywin32", fake)
    assert config_mod.windows_admin_owned(tmp_path / "p.json") is False
    assert seen == [tmp_path / "p.json", tmp_path]
    monkeypatch.setattr(config_mod, "_sddl_pywin32", lambda p: GOOD)
    assert config_mod.windows_admin_owned(tmp_path / "p.json") is True


@pytest.mark.parametrize("ch", ["\u2018", "\u2019", "\u201a", "\u201b", "'"])
def test_r5bm2_pywin32_required_no_subprocess(monkeypatch, tmp_path, ch):
    """Round 5c (Sentinel R5b-M2): the PowerShell fallback is gone. Quote-like characters
    (U+2018..U+201B, the ones PowerShell treats as single quotes) reach only pywin32;
    without pywin32 the check fails closed and no process is ever started."""
    import subprocess as sp
    started = []
    monkeypatch.setattr(sp, "run", lambda *a, **k: started.append(a))
    monkeypatch.setattr(sp, "Popen", lambda *a, **k: started.append(a))
    target = tmp_path / f"x{ch};calc{ch}.json"
    seen = []
    monkeypatch.setattr(config_mod, "_sddl_pywin32", lambda p: seen.append(p) or GOOD)
    assert config_mod.windows_admin_owned(target) is True
    assert seen[0] == target and str(seen[0]).count(ch) == 2

    def no_pywin32(p):
        raise ImportError("win32security")
    monkeypatch.setattr(config_mod, "_sddl_pywin32", no_pywin32)
    assert config_mod.windows_admin_owned(target) is False
    assert "pywin32" in config_mod.windows_policy_problems(target)[0]
    assert started == []
    assert not hasattr(config_mod, "_sddl_powershell")
    src = Path(config_mod.__file__).read_text()
    assert "import subprocess" not in src and "-LiteralPath" not in src


def test_r5m1_pywin32_exception_fails_closed(monkeypatch, tmp_path):
    class PyWinError(Exception):
        pass

    def err(p):
        raise PyWinError("access denied")
    monkeypatch.setattr(config_mod, "_sddl_pywin32", err)
    assert config_mod.windows_admin_owned(tmp_path / "p.json") is False
    assert "cannot read ACL" in config_mod.windows_policy_problems(tmp_path / "p.json")[0]


def test_r5m1_admin_owned_uses_windows_check_off_posix(monkeypatch, tmp_path):
    monkeypatch.setattr(config_mod.os, "name", "nt")
    monkeypatch.setattr(config_mod, "windows_admin_owned", lambda p: "called")
    assert config_mod.admin_owned(tmp_path / "x") == "called"


# ====================================================== R5-L6 caps default to strictest
def test_r5l6_missing_cap_keys_default_to_builtin_caps(tmp_path, monkeypatch):
    install_system_policy(tmp_path, monkeypatch, [HOST])
    with pytest.raises(SystemExit, match="exceeds the system policy cap"):
        config_mod.load_settings(_write(tmp_path, _stdio_cfg(tmp_path,
                                                             max_active_scan_minutes=600)))
    for key in config_mod.SETTING_DEFAULTS:
        with pytest.raises(SystemExit, match="exceeds the system policy cap"):
            config_mod.load_settings(_write(tmp_path, _stdio_cfg(
                tmp_path, **{key: config_mod.SETTING_DEFAULTS[key] + 1})))
    s = config_mod.load_settings(_write(tmp_path, _stdio_cfg(tmp_path)))
    assert s.max_active_scan_minutes == 120 and s.max_spider_minutes == 30


def test_r5l6_omitted_key_is_clamped_to_a_lower_cap(tmp_path, monkeypatch):
    install_system_policy(tmp_path, monkeypatch, [HOST],
                          max={"max_active_scan_minutes": 45, "spider_threads": 1})
    s = config_mod.load_settings(_write(tmp_path, _stdio_cfg(tmp_path)))
    assert s.max_active_scan_minutes == 45 and s.spider_threads == 1
    assert s.max_spider_minutes == 30
    s = config_mod.load_settings(_write(tmp_path, _stdio_cfg(tmp_path,
                                                             max_active_scan_minutes=20)))
    assert s.max_active_scan_minutes == 20


def test_r5l6_unknown_cap_key_is_refused(tmp_path, monkeypatch):
    install_system_policy(tmp_path, monkeypatch, [HOST], max={"max_scan_hours": 1})
    with pytest.raises(SystemExit):
        config_mod.load_settings(_write(tmp_path, _stdio_cfg(tmp_path)))


# ====================================================== R5-L1 guard regex semantics
SENTINEL_DIVERGENT = ["/%0a/%6cogout", "/%0d/%6cogout", "/%0D%0A/%6cogout", "/%85/%6cogout",
                      "/%6cogout%0a", "/a?b=%0a&action=%64elete",
                      "/a?b=%250a&action=%2564elete", "/%c5%bfignout"]


def test_r5l1_guard_uses_dotall_and_unicode_case():
    body = guard.render(Policy(frozenset({HOST}), tuple(DEFAULT_EXCLUSIONS)))
    assert "Pattern.CASE_INSENSITIVE | Pattern.DOTALL | Pattern.UNICODE_CASE" in body
    assert "__FLAGS__" not in body and "decodeURIComponent" in body
    assert zap_exclude_regex("/logout").startswith("(?s")
    assert zap_exclude_regex("(?i)/x") == "(?si)(?:.{2049}.*+|.*(?:/x).*)"  # round 6f URL cap


@pytest.mark.parametrize("path", SENTINEL_DIVERGENT)
def test_r5l1_sentinel_divergent_urls_are_excluded_in_python(path):
    pol = Policy(frozenset({HOST}), tuple(DEFAULT_EXCLUSIONS))
    assert pol.is_excluded(f"https://{HOST}{path}")


def test_r5l1_decode_candidates_mirror_guard_loop():
    assert decode_candidates("/%c5%bfignout")[:2] == ["/%c5%bfignout", "/\u017fignout"]
    assert decode_candidates("/a%zz%6c") == ["/a%zz%6c", "/a%zzl"]  # stray %: no UTF-8 step
    assert decode_candidates("/%ff%6c")[1] == "/\xffl"               # invalid UTF-8: skipped
    assert len(decode_candidates("%25" * 10 + "x")) <= 8


def _parity_corpus():
    urls = [f"https://{HOST}{p}" for p in SENTINEL_DIVERGENT]
    # Sentinel's round-5 Java-harness URL list (copied from its guardemu/urls.txt).
    sentinel = ROOT / "tests" / "java" / "sentinel-r5-urls.txt"
    urls += [u for u in sentinel.read_text(encoding="utf-8").splitlines() if u.strip()]
    for p in ["/", "/rest/products/search?q=apple", "/api/Users/1", "/%2e%2e/logout",
              "/LOGOUT", "/Log%4Fut", "/\u017fign-out", "/x?Action=Delete", "/x;delete",
              "/user/deleteAccount", "/password-reset", "/a%0a%0dlogout", "/%e2%80%a8logout",
              "/admin/users/1/edit", "/assets/i18n/en.json", "/%", "/%%6cogout",
              "/a%c3%28logout", "/%u006cogout", "/a+b?x=%2b", "/ftp/", "/%25%36%63ogout"]:
        urls.append(f"https://{HOST}{p}")
    return urls


@pytest.mark.skipif(shutil.which("java") is None, reason="no JVM on this host")
def test_r5l1_java_regex_parity_with_python(tmp_path):
    """Compile the guard's own pattern strings with java.util.regex and the guard's flags
    and compare every verdict with Policy.is_excluded (Python search + same decode loop)."""
    pol = Policy(frozenset({HOST}), tuple(DEFAULT_EXCLUSIONS))
    pats = guard.guard_config(pol, ("GET",))["block"]
    urls = _parity_corpus()
    (tmp_path / "pats.txt").write_text("\n".join(pats) + "\n", encoding="utf-8")
    (tmp_path / "urls.txt").write_text("\n".join(urls) + "\n", encoding="utf-8")
    out = subprocess.run(  # noqa: S603  # nosec B603 - fixed argv
        [shutil.which("java") or "java", "-Dfile.encoding=UTF-8", "-Dstdout.encoding=UTF-8",
         str(ROOT / "tests" / "java" / "GuardParity.java"),
         str(tmp_path / "pats.txt"), str(tmp_path / "urls.txt")],
        capture_output=True, timeout=180, check=True)
    java = {}
    for line in out.stdout.decode("utf-8").splitlines():
        verdict, url = line.split("\t", 1)
        java[url] = verdict == "EXCL"
    assert set(java) == set(urls)
    diverge = [u for u in urls if java[u] != pol.is_excluded(u)]
    assert diverge == []
    assert all(java[f"https://{HOST}{p}"] for p in SENTINEL_DIVERGENT)


# ====================================================== R5-L2 more GET shapes
SENTINEL_R5L2 = ["/api?delete=1", "/api?delete", "/api/userDelete", "/api/user/doDelete",
                 "/password/update", "/user/password-reset", "/api/users/1;delete",
                 "/session?logout"]
# Left for the STAGING owner's C-8 sign-off (GET usually renders a form; not excluded).
C8_SIGNOFF = ["/admin/users/1/edit", "/api/users/1/update", "/api?update=1"]


@pytest.mark.parametrize("path", SENTINEL_R5L2)
def test_r5l2_sentinel_shapes_are_now_excluded(path):
    assert Policy(frozenset({HOST}), tuple(DEFAULT_EXCLUSIONS)).is_excluded(
        f"https://{HOST}{path}")


@pytest.mark.parametrize("path", C8_SIGNOFF)
def test_r5l2_documented_c8_shapes_are_not_silently_claimed(path):
    assert not Policy(frozenset({HOST}), tuple(DEFAULT_EXCLUSIONS)).is_excluded(
        f"https://{HOST}{path}")
    if not (ROOT / "SUBMISSION-CHECKLIST.md").exists():
        pytest.skip("public tree: internal submission checklist not published (code check ran)")
    assert path in (ROOT / "SUBMISSION-CHECKLIST.md").read_text(encoding="utf-8")


@pytest.mark.parametrize("path", ["/x?action=delete", "/x?logout", "/x?logout=1",
                                  "/x;delete", "/api/user/deleteAccount", "/resetPassword",
                                  "/account/password-reset", "/pwd/update", "/x?do=remove"])
def test_r5l2_new_default_shapes_are_excluded(path):
    assert Policy(frozenset({HOST}), tuple(DEFAULT_EXCLUSIONS)).is_excluded(
        f"https://{HOST}{path}")


@pytest.mark.parametrize("path", ["/", "/rest/products/search?q=apple", "/api/Products/1",
                                  "/assets/public/images/products/apple_juice.jpg",
                                  "/rest/languages", "/ftp/legal.md", "/#/login"])
def test_r5l2_benign_paths_still_scanned(path):
    assert not Policy(frozenset({HOST}), tuple(DEFAULT_EXCLUSIONS)).is_excluded(
        f"https://{HOST}{path}")


# ====================================================== R5-L7 instance-keyed records
def test_r5l7_records_are_keyed_by_zap_instance(tmp_path, captured):
    fake = Clock()
    store = StateStore(tmp_path / "state.json")
    mcp = build_mcp(_settings(tmp_path), zap=fake, timer_factory=FakeTimer, state_store=store)
    _call(mcp, "setup_context")
    sid = _call(mcp, "start_active_scan", target_url=URL)["result"]["scan_id"]
    first = fake.global_vars["zmg.inst"]
    assert store.get("active", sid)["zap_instance"] == first
    raw = json.loads((tmp_path / "state.json").read_text())
    assert any(k.startswith(first + "|active:") for k in json.dumps(raw).split('"'))
    # ZAP restarts: global vars are gone, scan ids restart at 0.
    fake.global_vars.clear()
    out = _call(mcp, "scan_status", kind="active", scan_id=sid)
    assert out["ok"] is False and "not started by this server" in out["error"]
    second = fake.global_vars["zmg.inst"]
    assert second and second != first
    old = StateStore(tmp_path / "state.json")
    old.instance = first
    assert old.get("active", sid)["end_reason"] == "zap_instance_changed"
    assert any(e.get("event") == "scan_record_orphaned" for e in captured)
    # The same numeric id in the new instance is a new, separate record.
    _call(mcp, "setup_context")
    sid2 = _call(mcp, "start_active_scan", target_url=URL)["result"]["scan_id"]
    assert store.get("active", sid2)["zap_instance"] == second
    assert StateStore.key_for(first, "active", sid) != StateStore.key_for(second, "active", sid)


def test_r5l7_watchdog_survives_unreachable_zap(tmp_path):
    from zap_mcp.zap_client import ZapError

    class Down(FakeZap):
        def get_global_var(self, name):
            raise ZapError("down")
    mcp = build_mcp(_settings(tmp_path), zap=Down(), timer_factory=FakeTimer,
                    state_store=StateStore(tmp_path / "s.json"))
    assert mcp.zap_mcp_watchdog_tick() == []


# ====================================================== R5-L5 anchors and forwarding
def test_r5l5_head_file_beside_log_refused_for_real_target(tmp_path, monkeypatch, capsys,
                                                           tmp_path_factory, no_policy_gate):
    logdir = tmp_path / "logs"
    cfg = with_real_target({"allowed_hosts": [HOST], "report_dir": str(tmp_path / "r"),
                            "oauth": json.loads(json.dumps(__import__("_idp").OAUTH_RAW))})
    cfg["audit"] = {**cfg["audit"], "file": str(logdir / "a.log"),
                    "head_file": str(logdir / "a.head.json")}
    with pytest.raises(SystemExit, match="R5-L5.*head_file"):
        config_mod.load_settings(_write(tmp_path, cfg))
    keyf = logdir / "k.txt"
    logdir.mkdir()
    keyf.write_text("x" * 40)
    keyf.chmod(0o600)
    # R5b-L5: tmp_path is the log folder's parent (the zone); the anchor goes outside it.
    cfg["audit"] = {**cfg["audit"], "head_file": str(tmp_path_factory.mktemp("anc") / "h.json"),
                    "hmac_key_source": {"type": "file", "path": str(keyf)}}
    with pytest.raises(SystemExit, match="hmac_key_source file"):
        config_mod.load_settings(_write(tmp_path, cfg))
    cfg["audit"]["hmac_key_source"] = {"type": "env", "name": "ZAP_MCP_TEST_AUDIT_KEY"}
    s = config_mod.load_settings(_write(tmp_path, cfg))
    assert s.audit_require_forwarding is True
    cfg["audit"]["require_forwarding"] = False
    with pytest.raises(SystemExit, match="require_forwarding must be true"):
        config_mod.load_settings(_write(tmp_path, cfg))


def test_r5l5_test_host_only_warns(tmp_path, capsys):
    cfg = {"allowed_hosts": ["localhost"], "test_hosts_allow_http": ["localhost:3000"],
           "report_dir": str(tmp_path), "mode": "stdio", "dev_no_system_policy": True,
           "audit": {"file": str(tmp_path / "a.log"), "head_file": str(tmp_path / "h.json")}}
    s = config_mod.load_settings(_write(tmp_path, cfg))
    assert s.audit_require_forwarding is False
    assert "AUDIT ANCHOR WARNING" in capsys.readouterr().err


def test_r5l5_windows_paths_compared_as_windows():
    assert config_mod._same_dir(Path(r"C:\ZAP-reports\a.log"), Path(r"c:\zap-reports\h.json"))
    assert not config_mod._same_dir(Path(r"C:\ZAP-reports\a.log"),
                                    Path(r"\\anchor\zap-mcp\h.json"))


class _Failing(audit._QueueForwarder):
    name_for_log = "test-sink"

    def send(self, levelno, line):
        raise ConnectionRefusedError("down")


def test_r5l5_forwarding_failure_is_visible_audited_and_blocks_scans(tmp_path, captured):
    fwd = _Failing()
    audit.audit_log.addHandler(fwd)
    try:
        fake = Clock()
        mcp = build_mcp(_with(_settings(tmp_path), audit_require_forwarding=True), zap=fake,
                        timer_factory=FakeTimer, state_store=StateStore(tmp_path / "s.json"))
        assert _call(mcp, "setup_context")["ok"] is True
        sid = _call(mcp, "start_spider", target_url=URL)["result"]["scan_id"]
        deadline = time.time() + 5
        while fwd.failing_since is None and time.time() < deadline:
            time.sleep(0.05)
        early = _call(mcp, "zap_status")["result"]["audit_forwarding"][0]
        assert early["ok"] is False and early["blocking"] is False   # visible at once
        assert _call(mcp, "scan_status", kind="spider", scan_id=sid)["ok"] is True
        fwd.failing_since = time.monotonic() - audit.FORWARD_GRACE_S - 1
        st = _call(mcp, "zap_status")["result"]
        assert st["audit_forwarding"][0]["ok"] is False
        assert st["audit_forwarding"][0]["blocking"] is True
        assert st["audit_forwarding"][0]["last_error"] == "ConnectionRefusedError"
        out = _call(mcp, "start_active_scan", target_url=URL)
        assert out["ok"] is False and "forwarding is failing" in out["error"]
        assert any(e.get("forwarding_unhealthy") for e in captured)
        assert any(e.get("event") == "audit_forwarding" and e.get("ok") is False
                   for e in captured)
        assert _call(mcp, "scan_status", kind="spider", scan_id=sid)["ok"] is True
        fwd.failing_since = None
        mcp.zap_mcp_watchdog_tick()
        assert any(e.get("event") == "audit_forwarding" and e.get("ok") is True
                   for e in captured)
        assert _call(mcp, "start_active_scan", target_url=URL)["ok"] is True
    finally:
        audit.audit_log.removeHandler(fwd)
        fwd._stop.set()


# ====================================================== R5-L3 / R5-M2 reproducibility
def _tree_hash_mod():
    import importlib.util
    spec = importlib.util.spec_from_file_location("tree_hash", ROOT / "tools" / "tree_hash.py")
    th = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(th)
    return th


def test_r5l3_generated_files_do_not_change_the_code_hash(tmp_path):
    th = _tree_hash_mod()
    (tmp_path / "a.py").write_text("x = 1\n")
    first = th.tree_hash(tmp_path)
    for junk in ("review/changes.diff", "x.diff", "TESTLOG.txt", "MANIFEST.sha256",
                 "evidence/e.json"):
        (tmp_path / junk).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / junk).write_text("regenerated later")
    assert th.tree_hash(tmp_path) == first
    assert [r for r, _ in th.files(tmp_path)] == ["a.py"]


def test_r5m2_dev_lock_agrees_with_runtime_lock():
    import importlib.util
    spec = importlib.util.spec_from_file_location("lock_agree", ROOT / "tools" / "lock_agree.py")
    la = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(la)
    assert la.problems(ROOT / "requirements.lock", ROOT / "requirements-dev.lock") == []
    assert la.pins(ROOT / "requirements.lock")["mcp"][0] == "1.30.0"
    assert "semgrep" not in la.pins(ROOT / "requirements-dev.lock")
    assert "mcp>=1.30.0" in (ROOT / "requirements.txt").read_text()


def test_r5m2_ci_installs_runtime_lock_last_and_pins_image():
    for f in (".github/workflows/security.yml", "ci/gitlab-ci-security.yml"):   # 6f path
        text = (ROOT / f).read_text()
        assert text.index("-r requirements-dev.lock") < text.index("-r requirements.lock")
        assert "lock_agree.py --installed" in text and "requirements-semgrep.lock" in text
    assert "python:3.13-slim@sha256:" in (ROOT / "ci" / "gitlab-ci-security.yml").read_text()
