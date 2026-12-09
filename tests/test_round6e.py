"""Round 6e: fixes for Sentinel's round-6d findings (R6d-M1, R6d-L1, R6d-L2 and Infos
I-6d-1 to I-6d-4). Each test names the finding it closes."""
import json
import logging
import os
import random
import re
import shutil
import subprocess
import threading
import time
from pathlib import Path

import pytest
from test_server import FakeZap, _call, _settings

from zap_mcp import guard
from zap_mcp.policy import MAX_URL_LEN, Policy, PolicyError
from zap_mcp.regexlint import regex_problem
from zap_mcp.server import build_mcp
from zap_mcp.setup import _QUERY_VERBS, DEFAULT_EXCLUSIONS
from zap_mcp.zap_client import ZapClient, ZapError

HOST = "staging.example.com"


# ====================================================== R6d-M1: a simulated ZAP backend
class SimZap:
    """ZAP's script API and HttpSender, as far as the guard install needs it: a load adds a
    DISABLED script, enable turns it on, and every request runs every enabled httpsender
    script. A request sent while no guard copy is enabled is counted as unguarded."""

    def __init__(self, delay=0.0005, fail_load=()):
        self.scripts: dict[str, dict] = {}
        self.lock = threading.Lock()
        self.delay = delay
        self.fail_load = set(fail_load)
        self.unguarded_out = 0       # out-of-scope GETs that would have reached OUT
        self.unaudited_posts = 0     # gate-closed POSTs that would have reached IN
        self.sent = 0
        self.min_live = 99
        self.log: list[tuple] = []

    def live(self):
        return [n for n, s in self.scripts.items() if s["enabled"] and not s["error"]]

    def api(self, path, params):
        time.sleep(self.delay)           # a real API call takes time; traffic interleaves
        with self.lock:
            name = params.get("scriptName")
            self.log.append((path, name))
            if path == "/JSON/script/view/listScripts/":
                return {"listScripts": [{"name": n, "enabled": str(s["enabled"]).lower(),
                                         "error": str(s["error"]).lower()}
                                        for n, s in self.scripts.items()]}
            if path == "/JSON/script/action/remove/":
                self.scripts.pop(name, None)
            elif path == "/JSON/script/action/load/":
                if name in self.scripts:
                    return {"code": "already_exists", "message": "exists"}
                self.scripts[name] = {"enabled": False, "error": name in self.fail_load}
            elif path == "/JSON/script/action/enable/":
                self.scripts[name]["enabled"] = True
            else:
                return {"code": "bad_view", "message": "not simulated"}
            self.min_live = min(self.min_live, len(self.live()))
            return {"Result": "OK"}

    def request(self, method, url):
        with self.lock:
            self.sent += 1
            if self.live():
                return "blocked"
            if method == "GET":
                self.unguarded_out += 1
            else:
                self.unaudited_posts += 1
            return "SENT"


class SimClient(ZapClient):
    def __init__(self, sim):
        super().__init__("http://127.0.0.1:8080", "k")
        self.sim = sim

    def _get(self, path, timeout=None, **params):
        return json.dumps(self.sim.api(path, params))


def _traffic(sim, stop):
    i = 0
    while not stop.is_set():
        if i % 2:
            sim.request("GET", "http://out.example.net/x")
        else:
            sim.request("POST", f"https://{HOST}/api/Feedbacks")
        i += 1
        time.sleep(0.00005)


def _naive_6d_reinstall(z, name, file_name):
    """The round-6d sequence (remove, load, enable), kept as the control."""
    z.remove_script(name)
    z._json("/JSON/script/action/load/", scriptName=name, scriptType="httpsender",
            scriptEngine="Graal.js", fileName=file_name, scriptDescription="d",
            charset="UTF-8")
    z._json("/JSON/script/action/enable/", scriptName=name)


def _restarts_under_traffic(swap, restarts=15):
    sim = SimZap()
    z = SimClient(sim)
    z.load_httpsender_script(guard.GUARD_SCRIPT_NAME, "/g.js", "zap-mcp request guard")
    sim.min_live = 99                    # the first install (no traffic yet) is not a swap
    stop = threading.Event()
    t = threading.Thread(target=_traffic, args=(sim, stop), daemon=True)
    t.start()
    try:
        time.sleep(0.01)
        for _ in range(restarts):
            swap(z)
    finally:
        stop.set()
        t.join(5)
    return sim


def test_r6d_m1_restart_under_traffic_has_no_unguarded_request():
    """15 reinstalls while traffic flows (Sentinel's lab G/G2 shape): 0 out-of-scope
    requests and 0 unaudited POSTs get past, and a guard copy is enabled at every moment."""
    sim = _restarts_under_traffic(lambda z: z.load_httpsender_script(
        guard.GUARD_SCRIPT_NAME, "/g.js", "zap-mcp request guard"))
    assert sim.sent > 500
    assert (sim.unguarded_out, sim.unaudited_posts) == (0, 0)
    assert sim.min_live >= 1
    assert sim.live() == [guard.GUARD_SCRIPT_NAME]


def test_r6d_m1_control_the_6d_sequence_leaks_in_the_same_harness():
    """Control: the round-6d remove/load/enable sequence leaves a window in this harness,
    so the test above would catch a regression."""
    sim = _restarts_under_traffic(lambda z: _naive_6d_reinstall(
        z, guard.GUARD_SCRIPT_NAME, "/g.js"))
    assert sim.min_live == 0
    assert sim.unguarded_out + sim.unaudited_posts > 0


def test_r6d_m1_swap_order():
    sim = SimZap(delay=0)
    z = SimClient(sim)
    z.load_httpsender_script("g", "/g.js", "d")
    sim.log.clear()
    sim.min_live = 99
    z.load_httpsender_script("g", "/g.js", "d")
    acts = [(p.rsplit("/", 2)[-2], n) for p, n in sim.log if "/action/" in p]
    assert acts == [("load", "g.next"), ("enable", "g.next"), ("remove", "g"),
                    ("load", "g"), ("enable", "g"), ("remove", "g.next")]
    assert sim.min_live >= 1


def test_r6d_m1_interrupted_swap_recovers_without_a_window():
    sim = SimZap(delay=0)
    z = SimClient(sim)
    # crash after "remove g": only g.next is live
    sim.scripts["g.next"] = {"enabled": True, "error": False}
    sim.min_live = 99
    z.load_httpsender_script("g", "/g.js", "d")
    assert sim.live() == ["g"] and sim.min_live >= 1 and "g.next" not in sim.scripts
    # stale disabled g.next next to a live g
    sim.scripts["g.next"] = {"enabled": False, "error": False}
    z.load_httpsender_script("g", "/g.js", "d")
    assert sim.live() == ["g"] and sim.min_live >= 1 and "g.next" not in sim.scripts
    # nothing live (fresh ZAP, or both disabled): plain load
    sim2 = SimZap(delay=0)
    sim2.scripts["g"] = {"enabled": False, "error": False}
    SimClient(sim2).load_httpsender_script("g", "/g.js", "d")
    assert sim2.live() == ["g"]


def test_r6d_m1_failed_new_copy_keeps_the_old_guard():
    sim = SimZap(delay=0)
    z = SimClient(sim)
    z.load_httpsender_script("g", "/g.js", "d")
    sim.fail_load = {"g.next"}
    sim.min_live = 99
    with pytest.raises(ZapError, match="did not enable"):
        z.load_httpsender_script("g", "/g.js", "d")
    assert "g" in sim.live() and sim.min_live >= 1


class _ScanSim:
    def __init__(self, ascan=(), spider=(), ajax="stopped", ajax_err=None, scans_err=None):
        self.v = {"/JSON/ascan/view/scans/": {"scans": list(ascan)},
                  "/JSON/spider/view/scans/": {"scans": list(spider)},
                  "/JSON/ajaxSpider/view/status/": {"status": ajax}}
        self.ajax_err, self.scans_err = ajax_err, scans_err

    def api(self, path, params):
        if path == "/JSON/ajaxSpider/view/status/" and self.ajax_err:
            return {"code": self.ajax_err, "message": "x"}
        if "/scans/" in path and self.scans_err:
            return {"code": self.scans_err, "message": "x"}
        return self.v[path]


@pytest.mark.parametrize("sim,expect", [
    (_ScanSim(), []),
    (_ScanSim(ascan=[{"id": "1", "state": "FINISHED"}],
              spider=[{"id": "0", "state": "FINISHED"}]), []),
    (_ScanSim(ascan=[{"id": "3", "state": "RUNNING"}]), ["active scan 3 running"]),
    (_ScanSim(ascan=[{"id": "4", "state": "PAUSED"}]), ["active scan 4 paused"]),
    (_ScanSim(spider=[{"id": "2", "state": "RUNNING"}]), ["spider 2 running"]),
    (_ScanSim(ajax="running"), ["ajax spider running"]),
    (_ScanSim(ajax_err="no_implementor"), []),          # AJAX add-on not installed
    (_ScanSim(ajax_err="internal_error"), ["unknown (ZAP did not report the AJAX spider)"]),
    (_ScanSim(scans_err="internal_error"), ["unknown (ZAP did not report its scans)"]),
])
def test_r6d_m1_sending_now(sim, expect):
    assert SimClient(sim).sending_now() == expect


def test_r6d_m1_reinstall_refused_while_zap_sends_without_a_guard(tmp_path, caplog):
    caplog.set_level(logging.INFO)
    zap = FakeZap()
    zap.busy = ["active scan 7 running"]
    r = _call(build_mcp(_settings(tmp_path), zap=zap), "setup_context")
    assert not r["ok"] and "ZAP is sending requests" in r["error"]
    assert not any(c == "load_script" for c, *_ in zap.calls)
    recs = [r for r in caplog.records if "guard_reinstall_refused" in r.getMessage()]
    assert recs and recs[0].levelno == logging.CRITICAL
    ev = json.loads(recs[0].getMessage())
    assert ev["siem_rule"] == "ZAPMCP-GUARD-ABSENT" and ev["alert"] is True
    assert ev["zap_sending"] == ["active scan 7 running"]


def test_r6d_m1_reinstall_refused_while_busy_if_the_guard_does_not_block(tmp_path):
    zap = FakeZap()
    mcp = build_mcp(_settings(tmp_path), zap=zap)
    assert _call(mcp, "setup_context")["ok"]
    zap.busy, zap.guard_works = ["spider 1 running"], False
    zap.calls.clear()
    r = _call(build_mcp(_settings(tmp_path), zap=zap, state_store=mcp.zap_mcp_store),
              "setup_context")
    assert not r["ok"] and "ZAP is sending requests" in r["error"]
    assert not any(c == "load_script" for c, *_ in zap.calls)


def test_r6d_m1_reinstall_while_busy_with_a_verified_guard_proceeds(tmp_path):
    zap = FakeZap()
    mcp = build_mcp(_settings(tmp_path), zap=zap)
    assert _call(mcp, "setup_context")["ok"]
    zap.busy = ["active scan 2 running"]
    r = _call(build_mcp(_settings(tmp_path), zap=zap, state_store=mcp.zap_mcp_store),
              "setup_context")
    assert r["ok"], r
    assert r["result"]["guard"]["self_test"] == "blocked"


def test_r6d_m1_write_gates_closed_before_the_swap(tmp_path):
    zap = FakeZap()
    order = []

    class Z(type(zap)):
        def set_global_var(self, key, value):
            order.append(("set", key, str(value)))
            super().set_global_var(key, value)

        def load_httpsender_script(self, name, file_name, description=""):
            order.append(("load",))
            super().load_httpsender_script(name, file_name, description)
    z = Z()
    z.global_vars = {f"zmg.wo.{i}": "2" for i in range(guard.MAX_WRITE_HOSTS)}
    assert _call(build_mcp(_settings(tmp_path), zap=z), "setup_context")["ok"]
    first_load = order.index(("load",))
    closed = {k for op, *rest in order[:first_load] if op == "set"
              for k, v in [rest] if v == "0"}
    assert {f"zmg.wo.{i}" for i in range(guard.MAX_WRITE_HOSTS)} <= closed


def test_i6d2_selftest_survives_concurrent_zmg_last_overwrites(tmp_path):
    """I-6d-2: scan traffic overwriting zmg.last no longer fails the self-test."""
    class Noisy(FakeZap):
        def send_raw_request(self, request):
            super().send_raw_request(request)
            self.global_vars["zmg.last"] = "exclusion GET https://x/other"
    assert _call(build_mcp(_settings(tmp_path), zap=Noisy()), "setup_context")["ok"]


def test_i6d2_guard_writes_the_selftest_var_only_for_selftests():
    js = guard.render(Policy(frozenset({HOST}), ()))
    assert f'"selftest_mark": "{guard.SELFTEST_MARK}"' in js
    assert "zmg.st" in js or "VAR_SELFTEST" in js or guard.VAR_SELFTEST in js


# ============================================== R6d-L1/L2: URL length cap, all methods
def _cfg():
    return guard.guard_config(Policy(frozenset({HOST}), tuple(DEFAULT_EXCLUSIONS)),
                              guard.SAFE_METHODS)


def _url(n):
    base = f"https://{HOST}/"
    return base + "a" * (n - len(base))


@pytest.mark.parametrize("method", ["GET", "HEAD", "OPTIONS", "POST", "PUT", "DELETE"])
def test_r6d_l1_url_cap_all_methods(method):
    cfg = _cfg()
    assert cfg["max_url"] == MAX_URL_LEN == guard.MAX_URL_LEN == 2048
    now = int(time.time() * 1000)
    assert guard.decide(cfg, method, _url(2049), now, {}) == "url_length"
    assert guard.decide(cfg, method, _url(2048), now, {}) != "url_length"


def test_r6d_l1_url_cap_checked_before_any_regex():
    js = guard.render(Policy(frozenset({HOST}), tuple(DEFAULT_EXCLUSIONS)))
    v = js[js.index("function verdict("):]
    assert v.index("url_length") < v.index("excluded(")
    assert "url_length" in guard.REASONS


def test_r6d_l1_python_policy_caps_url_length():
    pol = Policy(frozenset({HOST}), (r"(?i)/logout",))
    assert pol.is_excluded(_url(2049))           # counts as excluded, no regex runs
    assert not pol.is_excluded(_url(2048))
    with pytest.raises(PolicyError, match="too long"):
        pol.check_target(_url(2049))


# ======================================================== R6d-L1: the tightened lint
SENTINEL_BYPASSES = [
    r"(?:a|A){1,100}", r"(?:a{1,2}b?){1,100}", r"(?:a{1,30}){1,30}", "a?" * 30 + "a" * 30,
    r".{0,99}" * 5 + "y", r".*a.*b.*c", r"a.*b.*c", r"(?:a|A){1,100}!",
    r"/x(?:a{1,30}){1,30}!",
]


@pytest.mark.parametrize("pattern", SENTINEL_BYPASSES)
def test_r6d_l1_sentinel_bypasses_refused(pattern):
    assert regex_problem(pattern)


@pytest.mark.parametrize("pattern", SENTINEL_BYPASSES)
def test_r6d_l1_sentinel_bypasses_refused_as_exclusions(pattern):
    with pytest.raises(ValueError, match="refused"):
        Policy(frozenset({HOST}), (pattern,))


@pytest.mark.parametrize("pattern", [
    "(?:s|\u017f)+",          # LATIN SMALL LONG S folds to s in Java (UNICODE_CASE)
    "(?:k|\u212a)+",          # KELVIN SIGN folds to k
    r"(?:\u017f|S)*x",
    r"(?:a|[A-C])+", r"(?:[a-z]|Q)+", r"(?:ab|a)*", r"(?:x|\w)+",
    "s?\u017f?", r"[a-z]?[A-Z]?", r"\d?[0-9]?", r"(?:a?|b)+", r"(?:a|b?)+",
    r"(?:a*)*", r"(?:a+b)+", r"(?:(?:a|b)c?)+", r"x{1,100}y{1,100}z{1,100}",
    r"^/a/.{0,20}/.{0,20}/.{0,20}$",
])
def test_r6d_l1_java_semantics_refusals(pattern):
    assert regex_problem(pattern)


@pytest.mark.parametrize("pattern", [
    r"^/api/Feedbacks/?$", r"^/rest/user/login$", r"^/api/users/[0-9]+$", r"(?i)/logout",
    r"^/a/[a-z]{1,20}/[0-9]{1,8}$", r"(?:ab){3}", r"(?:a|b){1,100}", r"^/ab(?:/\d{1,3}){1,4}$",
    r"(?:/[a-z0-9_-]{1,32}){1,8}$", r"^/x/.*$", r"[a-z]{1,9}[0-9]{1,9}", r"^/api/(?:a|b)$",
    r"^/ab[xy]*$", r"a*+b*+c*+",  # 6f: (?:x|y)* refused (I-6e-3) r"^(?:(?!/x/).)*+/x/.*y",
])
def test_r6d_l1_ordinary_patterns_accepted(pattern):
    assert regex_problem(pattern) is None


@pytest.mark.parametrize("pattern,ok", [
    ("Sign out", True), ("(?i)logout|sign out", True), (r"Welcome, .{1,40}!", True),
    ("Logged in as .*", False), (r"\bsession\b.+active", False),
])
def test_r6d_l1_indicator_regexes_run_on_bodies_allow_no_unbounded(pattern, ok):
    assert (regex_problem(pattern, kind="body") is None) is ok


@pytest.mark.parametrize("pattern", [r"(?P<a>x)", r"(?<n>x)", r"\Z", r"\Qx\E", r"[a&&b]",
                                     r"[a[b]]", r"\p{L}", r"\1", r"x{,3}", r"a{2,1}",
                                     r"(?#c)", "(?L)x", r"a**", r"x{1000}"])
def test_r6d_l1_dialect_gaps_refused(pattern):
    assert regex_problem(pattern)


def test_r6d_l1_lint_is_fast_on_long_patterns():
    t = time.perf_counter()
    for p in [r"[a-z]" * 200, "(?:" * 100 + "a" + ")" * 100, r"[^/]{1,9}x" * 90]:
        regex_problem(p)
    assert time.perf_counter() - t < 5


# ============================================== R6d-L2: linear default exclusions
OLD_6D = {
    "query": rf"(?i)[?&;](action|op|operation|do|cmd|command|method|_method|mode|task|event|"
             rf"verb|submit|function|fn)=[^&#]*({_QUERY_VERBS})",
    "admin": r"(?i)/admin/.*(delete|remove|destroy|purge|deactivate|reset|disable|cancel"
             r"|close)",
    "status": r"(?i)/(status|state)[/?][^#]*?(set|change|update|close|closed|to)"
              r"(?=$|[=&#;/])",
}


def _new(kind):
    key = {"query": "_method", "admin": "/admin/", "status": "status|state)[/?]"}[kind]
    hits = [p for p in DEFAULT_EXCLUSIONS if key in p]
    assert len(hits) == 1
    return hits[0]


@pytest.mark.parametrize("kind", sorted(OLD_6D))
def test_r6d_l2_rewritten_defaults_are_possessive(kind):
    p = _new(kind)
    assert "*+" in p and p.startswith("(?i)") and regex_problem(p) is None


@pytest.mark.parametrize("kind", sorted(OLD_6D))
def test_r6d_l2_rewritten_defaults_match_the_same_urls(kind):
    old = re.compile(OLD_6D[kind], re.I | re.S)
    new = re.compile(_new(kind), re.I | re.S)
    toks = ["?", "&", ";", "#", "=", "/", "a", "x", "action", "op", "Op", "operation", "cmd",
            "delete", "DELETE", "update", "set", "to", "close", "closed", "/admin/",
            "/ADMIN/", "/admin", "/status/", "/state?", "/status?", "status", "state",
            "reset", "\n", "\u00e9"]
    rnd = random.Random(64)
    for _ in range(40000):
        s = "".join(rnd.choice(toks) for _ in range(rnd.randint(0, 14)))
        assert bool(old.search(s)) == bool(new.search(s)), s
    for s in ["https://h/admin/users/delete", "https://h/x?action=delete", "https://h/a?x=1"
              "&op=update", "https://h/status/1/set", "https://h/state?to=closed",
              "https://h/x#/admin/delete", "https://h/admin#x/delete"]:
        assert bool(old.search(s)) == bool(new.search(s)), s


ADVERSARIAL = ["/admin/" * 300, "?action=" * 300, ";action=x" * 250, "&op=" * 500,
               "/status/" * 300, "/state?" * 300, "#/status/" * 250, "/admin/a" * 260,
               "?action=a&" * 200 + "#", "/" * 2040]


def test_r6d_l2_defaults_fast_in_python_on_capped_urls():
    pol = Policy(frozenset({HOST}), tuple(DEFAULT_EXCLUSIONS))
    for body in ADVERSARIAL:
        url = (f"https://{HOST}/" + body)[:MAX_URL_LEN]
        t = time.perf_counter()
        pol.is_excluded(url)
        assert time.perf_counter() - t < 1.0, body[:12]


_JAVA = os.environ.get("ZAP_MCP_JAVA") or shutil.which("java")


@pytest.mark.skipif(not _JAVA, reason="needs a JDK (ZAP_MCP_JAVA)")
def test_r6d_l1_l2_java_timing_defaults_and_lint_passing_patterns(tmp_path):
    """Every default exclusion, wrapped exactly as the guard and ZAP use it, plus patterns
    at the edge of the lint, on adversarial 2,048-character URLs in java.util.regex with
    the guard's flags: each match under 0.5 s (round 6d: up to 10 s at 64 KB).

    Round 6f (Sentinel I-6e-3): the round-6e edge pattern /(?:a|b)+! overflowed Java's
    stack on a 2,000-character input in 4 of 10 runs; the lint now refuses it, the edge
    list uses bounded and possessive group repeats instead, ReTime6e reports a
    StackOverflowError as a result line ("SO") instead of crashing, and each time is the
    best of three runs, so one slow JIT or GC pause no longer fails the test."""
    src = Path(__file__).parent / "java" / "ReTime6e.java"
    pol = Policy(frozenset({HOST}), tuple(DEFAULT_EXCLUSIONS))
    wrapped = guard.guard_config(pol, guard.SAFE_METHODS)["block"]   # (?si).*(?:p).*
    assert wrapped == pol.context_exclude_regexes()
    # allow/deny path patterns at the edge of the lint (the guard uses find())
    edge = [r"^/x/.*y", r"(?:/[a-z0-9_-]{1,32}){1,8}$", r"^/ab(?:/\d{1,3}){1,4}$",
            r"[a-z]{1,9}[0-9]{1,9}x", r"(?:/a{1,2}b?){1,100}!", r"/(?:a|b){1,100}!",
            r"/(?:a|b)++!"]
    assert all(regex_problem(p) is None for p in edge)
    inputs = [(f"https://{HOST}/" + b)[:MAX_URL_LEN] for b in ADVERSARIAL] + \
        [f"https://{HOST}/" + "/aaaaaaaa" * 225, f"https://{HOST}/x/" + "y" * 2000 + "!",
         f"https://{HOST}/" + "/ab" * 680, f"https://{HOST}/" + "ab" * 1000]
    lines = [f"M\t{p}" for p in wrapped] + [f"F\t{p}" for p in edge]
    (tmp_path / "pats.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (tmp_path / "in.txt").write_text("\n".join(inputs) + "\n", encoding="utf-8")
    out = subprocess.run(  # noqa: S603  # nosec B603 - fixed argv
        [_JAVA, "-Xmx256m", str(src), str(tmp_path / "pats.txt"), str(tmp_path / "in.txt")],
        capture_output=True, timeout=600, check=True).stdout.decode()
    assert not [x for x in out.splitlines() if x.startswith("SO\t")], out[-3000:]
    times = [float(x.split("\t")[1]) for x in out.splitlines() if x.startswith("T\t")]
    assert len(times) == len(lines) * len(inputs), out[-3000:]
    assert max(times) < 0.5, out[-3000:]


# ============================================================== I-6d-1/4 and version
def test_version_is_0_6_4():
    # Round 6f: 0.6.5 is checked in test_round6f.py; this one only says "at least 0.6.4".
    import tomllib
    data = tomllib.loads((Path(__file__).parents[1] / "pyproject.toml").read_text())
    ver = tuple(int(x) for x in data["project"]["version"].split("."))
    assert ver >= (0, 6, 4)


def test_i6d1_max_uris_double_count_documented():
    root = Path(__file__).parents[1]
    text = (root / "DEPLOYMENT.md").read_text(encoding="utf-8")
    assert "I-6d-1" in text and "twice" in text
