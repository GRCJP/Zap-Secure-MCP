"""Round 6f (zap-mcp 0.6.5): the identity and supply-chain audit
items (MPV-03, MSC-02, MHE-04, MAU-05, R8,
doc counts) and Sentinel's round-6e findings (R6e-L1, R6e-L2, I-6e-3, I-6e-7). Each test
names the item it closes."""
import json
import os
import random
import re
import shutil
import subprocess
import time
from pathlib import Path

import pytest
import tomllib
from test_round6 import PASS_VAL, USER_VAL, R6Zap, _ready
from test_server import _call

from zap_mcp import guard, oauth, regexlint
from zap_mcp.policy import (
    MAX_BODY_SCAN,
    MAX_URL_LEN,
    Policy,
    zap_exclude_regex,
    zap_indicator_regex,
)
from zap_mcp.regexlint import JAVA_FOLD_EXTRA, fold, regex_problem
from zap_mcp.server import TOOL_ROLES
from zap_mcp.setup import DEFAULT_EXCLUSIONS

ROOT = Path(__file__).resolve().parents[1]
HOST = "staging.example.com"
_JAVA = os.environ.get("ZAP_MCP_JAVA") or shutil.which("java")
needs_java = pytest.mark.skipif(not _JAVA, reason="needs a JDK (ZAP_MCP_JAVA)")


def _java_times(tmp_path, pats, inputs):
    """Run tests/java/ReTime6e.java: returns ([(seconds, pattern, input)], stack overflows)."""
    (tmp_path / "pats.txt").write_text("\n".join(pats) + "\n", encoding="utf-8")
    (tmp_path / "in.txt").write_text("\n".join(inputs) + "\n", encoding="utf-8")
    out = subprocess.run(  # noqa: S603  # nosec B603 - fixed argv
        [_JAVA, "-Xmx512m", str(ROOT / "tests" / "java" / "ReTime6e.java"),
         str(tmp_path / "pats.txt"), str(tmp_path / "in.txt")],
        capture_output=True, timeout=600, check=True).stdout.decode()
    times = [(float(x.split("\t")[1]), int(x.split("\t")[2]), int(x.split("\t")[3]))
             for x in out.splitlines() if x.startswith("T\t")]
    sos = [x for x in out.splitlines() if x.startswith("SO\t")]
    return times, sos


# ================================================= R6e-L1 (a): Java case folding
def test_r6e_l1_fold_covers_java_pairs():
    for a, b in JAVA_FOLD_EXTRA:
        assert b in fold(a) and a in fold(b), (hex(ord(a)), hex(ord(b)))
    assert {"i", "I", "\u0130", "\u0131"} <= fold("i")
    assert "\u212a" in fold("k") and "\u017f" in fold("s")     # Kelvin sign, long s


@pytest.mark.parametrize("pattern,kind", [
    (r"^/api/Feedbacks(?:\u0130|i){1,99}!$", "url"),       # Sentinel's bypass
    (r"(?:\u0130|i){1,99}!", "exclusion"),
    (r"(?:İ|i){1,99}!", "url"),
    (r"^/x(?:\u019b|\ua7dc){1,50}!", "url"),               # Unicode 16 pair
    (r"^/x(?:é|y){1,50}!", "url"),                          # any non-ASCII alternative
    (r"^/x(?:[\u00c0-\u00ff]|y){1,50}!", "url"),
])
def test_r6e_l1_non_ascii_or_java_folded_alternation_refused(pattern, kind):
    assert regex_problem(pattern, kind) is not None


def test_r6e_l1_ascii_alternation_still_accepted():
    assert regex_problem(r"^/x(?:a|b){1,50}!") is None
    assert regex_problem(r"^/caf\u00e9/[a-z]{1,9}$") is None   # non-ASCII outside a repeat


@needs_java
def test_r6e_l1_fold_table_covers_java_relation_for_every_bmp_char():
    """Java's own key for every BMP character: each Java equivalence class must lie inside
    one of the lint's fold classes (over-merging is allowed, missing a pair is not)."""
    out = subprocess.run(  # noqa: S603  # nosec B603 - fixed argv
        [_JAVA, str(ROOT / "tests" / "java" / "CaseFold6f.java")],
        capture_output=True, timeout=300, check=True).stdout.decode()
    groups: dict[int, set[int]] = {}
    for line in out.splitlines():
        c, k = (int(x, 16) for x in line.split("\t"))
        groups.setdefault(k, {k}).add(c)
    assert len(groups) > 1000
    missing = [sorted(hex(x) for x in g) for g in groups.values()
               if not {chr(x) for x in g} <= fold(chr(next(iter(g))))]
    assert missing == []


# ============================================ R6e-L1 (b): span x unbounded under find()
@pytest.mark.parametrize("pattern", [
    r"a.{0,99}a.{0,9}a.*b", r".{0,99}x.*y", r"/api/[a-z]{0,50}/.*x", r"(?i)x.{1,20}y.*z",
    r"(?:^/a|/b).{0,9}c.*d",                     # not every branch anchored
])
def test_r6e_l1_unanchored_span_with_unbounded_refused(pattern):
    why = regex_problem(pattern)
    assert why is not None and "unanchored" in why, why


@pytest.mark.parametrize("pattern", [
    r"^a.{0,99}a.{0,9}a.*b", r"\A/api/.{0,99}x.*y", r"(?i)^/api/[a-z]{0,50}/.*x",
    r"(?:^/a|^/b).{0,9}c.*d", r"a.*b", r".{0,99}x", r"^/api/.*",
])
def test_r6e_l1_anchored_or_single_kind_patterns_accepted(pattern):
    assert regex_problem(pattern) is None


@needs_java
def test_r6e_l1_sentinel_find_bypass_now_bounded_in_java(tmp_path):
    url = f"https://{HOST}/" + "a" * (MAX_URL_LEN - len(HOST) - 9)
    assert len(url) <= MAX_URL_LEN
    times, sos = _java_times(tmp_path, ["F\t" + r"^a.{0,99}a.{0,9}a.*b"],
                             [url, "a" * 2041])
    assert not sos and max(t for t, _, _ in times) < 0.5, times


# =============================== R6e-L1 (c): exclusion and login-indicator input caps
def test_r6e_l1_context_exclusion_form_caps_input():
    w = zap_exclude_regex("(?i)/logout")
    assert w == f"(?si)(?:.{{{MAX_URL_LEN + 1}}}.*+|.*(?:/logout).*)"
    pol = Policy(frozenset({HOST}), ("(?i)/logout", ".{0,99}a.{0,9}b"))
    rx = [re.compile(p, re.I | re.S) for p in pol.context_exclude_regexes()]
    long_url = f"https://{HOST}/" + "a" * 1_000_000
    t = time.perf_counter()
    assert all(r.fullmatch(long_url) for r in rx)          # over the cap: excluded
    assert time.perf_counter() - t < 1.0
    assert pol.is_excluded(long_url)


def test_r6e_l1_context_exclusion_form_same_verdict_as_policy_up_to_the_cap():
    pats = list(DEFAULT_EXCLUSIONS) + ["(?i)/api/.{0,99}delete", "(?i)/logout"]
    pol = Policy(frozenset({HOST}), tuple(pats))
    rx = [re.compile(p, re.I | re.S) for p in pol.context_exclude_regexes()]
    rnd = random.Random(65)
    toks = ["/", "api", "delete", "logout", "admin", "?action=", "x", "&op=", "close", "#",
            "status", "/state?", "a"]
    for _ in range(3000):
        url = f"https://{HOST}/" + "".join(rnd.choice(toks) for _ in range(rnd.randint(0, 12)))
        assert any(r.fullmatch(url) for r in rx) == any(
            p.search(url) for p in pol._compiled), url


def test_r6e_l1_indicator_form_caps_start_and_keeps_meaning():
    assert zap_indicator_regex("(?i)logout") == \
        f"(?i)\\A(?s:.{{0,{MAX_BODY_SCAN}}}?)(?:logout)"
    assert zap_indicator_regex("x") == f"\\A(?s:.{{0,{MAX_BODY_SCAN}}}?)(?:x)"
    near = "a" * (MAX_BODY_SCAN - 10) + "Logout"
    far = "a" * (MAX_BODY_SCAN + 10) + "Logout"
    w = zap_indicator_regex("(?i)logout")
    assert re.search(w, near) and not re.search(w, far)
    assert re.search(zap_indicator_regex("^HTTP/1.1 200"), "HTTP/1.1 200 OK")
    assert not re.search(zap_indicator_regex("^OK"), "HTTP/1.1 200 OK")


def test_r6e_l1_setup_auth_gives_zap_the_capped_indicator(tmp_path, monkeypatch):
    monkeypatch.setenv("R6_TEST_USER", USER_VAL)
    monkeypatch.setenv("R6_TEST_PASS", PASS_VAL)
    seen = {}

    class Z(R6Zap):
        def authenticate_as_user(self, cid, uid, li, lo=""):
            seen["li"], seen["lo"] = li, lo
            return super().authenticate_as_user(cid, uid, li, lo)

    mcp, zap = _ready(tmp_path, zap=Z())
    assert _call(mcp, "setup_auth", profile="staging-test")["ok"]
    sent = [a for c, a in zap.calls if c in ("logged_in", "logged_out")]
    assert sent and all(a[0].startswith(("\\A(?s:", "(?")) and
                        f".{{0,{MAX_BODY_SCAN}}}?" in a[0] for a in sent), sent
    assert f".{{0,{MAX_BODY_SCAN}}}?" in seen["li"]
    assert not seen["lo"] or f".{{0,{MAX_BODY_SCAN}}}?" in seen["lo"]


def test_r6e_l1_indicator_span_limit():
    assert regexlint.MAX_SPAN_PRODUCT_BODY == 250
    assert regex_problem(r"(?i).{0,24}a.{0,9}b", "body") is None            # 25 x 10
    assert regex_problem(r"(?i).{0,24}a.{0,10}b", "body") is not None       # 25 x 11
    assert regex_problem(r"(?i).{0,24}a.{0,10}b", "exclusion") is None


@needs_java
def test_r6e_l1_capped_exclusion_and_indicator_fast_in_java_on_1mb(tmp_path):
    big = "a" * (1 << 20)
    pats = ["M\t" + zap_exclude_regex(".{0,99}a.{0,9}b"),          # was 7.1 s at 1 MB
            "F\t" + zap_indicator_regex(".{0,24}a.{0,9}b")]        # was 5.4 s at 1 MB
    times, sos = _java_times(tmp_path, pats, [big])
    assert not sos and len(times) == 2
    assert max(t for t, _, _ in times) < 0.5, times


# ================================================== I-6e-3: Java stack overflow
@pytest.mark.parametrize("pattern", [
    r"(a|b)+!", r"/(?:a|b)+!", r"((((a|b))))+!", r"(?:ab)*c", r"^/x(?:/[a-z]{1,9})+$",
    r"(?:a|b){2,}!", r"(?:a|b)*?!",
])
def test_i6e3_unbounded_group_repeat_refused(pattern):
    why = regex_problem(pattern)
    assert why is not None and "stack" in why, why


@pytest.mark.parametrize("pattern", [
    r"[ab]+!", r"/(?:a|b){1,100}!", r"/(?:a|b)++!", r"^(?:(?!/x/).)*+/x/.*y",
    r"^/x(?:/[a-z]{1,9}){1,8}$",
])
def test_i6e3_bounded_or_possessive_group_repeat_accepted(pattern):
    assert regex_problem(pattern) is None


def test_i6e3_defaults_still_pass_the_lint():
    assert all(regex_problem(p) is None for p in DEFAULT_EXCLUSIONS)
    Policy(frozenset({HOST}), tuple(DEFAULT_EXCLUSIONS))


@needs_java
def test_i6e3_single_level_group_repeats_never_overflow_java(tmp_path):
    # Round 6g (Sentinel I-6f-6): single-level forms only; nested fixed-count forms are
    # covered by test_round6g.py (R6f-L1).
    pats = ["F\t/(?:a|b){1,100}!", "F\t/(?:a|b)++!", "F\t(?:/a{1,2}b?){1,100}!",
            "F\t[ab]+!"]
    inputs = [f"https://{HOST}/" + "ab" * 1000, f"https://{HOST}/" + "a" * 2020]
    for _ in range(3):                                    # the 6e test failed 4/10 runs
        times, sos = _java_times(tmp_path, pats, inputs)
        assert sos == [] and len(times) == len(pats) * len(inputs)
        assert max(t for t, _, _ in times) < 0.5, times


# ======================================================= R6e-L2: advice and possessive
@pytest.mark.parametrize("pattern,kind", [
    (r"(?i)/api/.*+regenerate", "exclusion"), (r"(?i)/api/.*+regenerate", "url"),
    (r"(?i)/api/[^/]*+[a-z]", "url"), (r"(?i)/x/.++y", "body"),
])
def test_r6e_l2_possessive_repeat_that_can_never_match_refused(pattern, kind):
    why = regex_problem(pattern, kind)
    assert why is not None and "possessive" in why, why
    # and it really never matches (Python 3.11+ supports possessive quantifiers)
    assert not re.search(pattern, "https://h/api/x/regenerate/xy")


def test_r6e_l2_possessive_that_can_match_still_accepted():
    assert regex_problem(r"[^?]*+\?") is None           # stops before the next literal
    assert regex_problem(r"^/api/.*+") is None          # nothing after it


def test_r6e_l2_lint_advice_names_only_working_forms():
    for kind, hint in regexlint._HINT.items():
        assert ".{0,200}" not in hint and "*+" not in hint and "possessive" not in hint, kind
        assert all(int(n) <= 100 for n in re.findall(r"\{0,(\d+)\}", hint)), kind
    example = "(?i)/api/.{0,99}delete"
    assert example in regexlint._HINT["exclusion"]
    assert regex_problem(example, "exclusion") is None
    pol = Policy(frozenset({HOST}), (example,))
    assert pol.is_excluded(f"https://{HOST}/api/users/7/delete")
    assert not pol.is_excluded(f"https://{HOST}/api/users/7")


def test_r6e_l2_readme_recommends_only_working_forms():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert ".{0,200}" not in readme
    assert "(?i)/api/.{0,99}delete" in readme
    assert not re.search(r"(?i)(use|rewrite)[^.]{0,80}possessive", readme)


# ================================================================ MAU-05: 60 minutes
def test_mau05_default_token_lifetime_is_60_minutes():
    assert oauth.MAX_LIFETIME_DEFAULT == 60
    for name in ("config.example.json", "config.server.example.json"):
        cfg = json.loads((ROOT / name).read_text(encoding="utf-8"))
        assert cfg["oauth"]["max_lifetime_minutes"] == 60, name
    for doc in ("README.md", "DEPLOYMENT.md"):
        text = (ROOT / doc).read_text(encoding="utf-8")
        assert "default 90" not in text and "≤ 90 min" not in text, doc


# ======================================================= MPV-03, R8: SECURITY.md, PyPI
def test_mpv03_security_policy_present():
    text = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
    version = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
    assert "## Supported versions" in text and f"| {version} | Yes |" in text
    assert "private vulnerability reporting" in text.lower()
    assert "/security/advisories/new" in text
    assert "not published on PyPI" in text and "--require-hashes" in text
    assert "\u2014" not in text                                  # no em dashes


def test_r8_readme_says_never_from_pypi_only_pinned_commit_with_hashes():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "not published on PyPI" in readme
    assert "never run `pip install zap-mcp`" in readme.lower() or \
        "Never run `pip install zap-mcp`" in readme
    assert "pinned commit" in readme and "--require-hashes" in readme


# ============================================== MSC-02: workflows, SBOM, provenance
def _uses(text):
    return re.findall(r"uses:\s*(\S+)", text)


def test_msc02_security_workflow_moved_to_github_workflows():
    assert not (ROOT / "ci" / "github-actions-security.yml").exists()
    text = (ROOT / ".github" / "workflows" / "security.yml").read_text(encoding="utf-8")
    assert "bash scripts/security-check.sh security-out" in text
    assert "permissions:\n  contents: read" in text


def test_msc02_release_workflow_attests_provenance_with_least_privilege():
    text = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    uses = _uses(text)
    assert any(u.startswith("actions/attest-build-provenance@") for u in uses)
    assert all(re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", u) for u in uses), uses
    assert "permissions: {}" in text                       # workflow default: nothing
    build, publish = text.split("\n  publish:\n")
    # Round 6g2 (I-6f-7): the attestation moved to its own job (test_i6f7_*), so "build"
    # here is every job before publish. Round 6g3 (Sentinel I-6g2-4): the build job itself
    # still has contents: read and nothing else.
    assert "id-token: write" in build and "attestations: write" in build
    assert "contents: write" not in build
    build_job = text.split("\n  build:\n", 1)[1].split("\n  verify:\n", 1)[0]
    build_perms = build_job.split("permissions:", 1)[1].split("steps:", 1)[0]
    assert re.findall(r"^\s+([\w-]+):\s*(\w+)", build_perms, re.M) == [("contents", "read")]
    assert "contents: read" in build and "contents: write" not in build
    assert "contents: write" in publish and "id-token" not in publish
    assert "sbom.cdx.json" in build and "SHA256SUMS" in build
    assert "persist-credentials: false" in build
    assert "${{ github.ref_name }}" not in "".join(
        line for line in text.splitlines() if line.strip().startswith("run:"))


# ======================================================== MHE-04, I-6e-7: Dockerfile
def test_mhe04_dockerfile_base_images_pinned_by_digest_and_pip_pinned():
    text = (ROOT / "deploy" / "Dockerfile").read_text(encoding="utf-8")
    froms = re.findall(r"^FROM\s+(\S+)", text, re.M)
    assert len(froms) == 2
    assert all(re.fullmatch(r"python:3\.13-slim@sha256:[0-9a-f]{64}", f) for f in froms), froms
    assert froms[0] == froms[1]
    lock = (ROOT / "requirements-build.lock").read_text(encoding="utf-8")
    assert re.search(r"^pip==[\d.]+ \\\n\s+--hash=sha256:[0-9a-f]{64}$", lock, re.M)
    first = text.index("-r requirements-build.lock")
    assert first < text.index("-r requirements.lock")     # pinned pip installs the rest


# ================================================================== doc counts
def test_doc_counts_tools_and_residuals_are_stated_and_match():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    n_tools = len(TOOL_ROLES)
    assert n_tools == 17
    assert f"exactly **{n_tools} MCP tools**" in readme
    tm = (ROOT / "THREAT-MODEL.md").read_text(encoding="utf-8")
    numbered = re.findall(r"^(\d+)\. \*\*", tm, re.M)
    assert sorted(int(x) for x in numbered) == list(range(1, 22))
    assert "**21 numbered residual risks**" in tm


# ================================================================ version 0.6.5
def test_version_is_0_6_5():
    # Round 6g: 0.6.6 is checked in test_round6g.py; this one only says "at least 0.6.5".
    data = tomllib.loads((ROOT / "pyproject.toml").read_text())
    assert tuple(int(x) for x in data["project"]["version"].split(".")) >= (0, 6, 5)
    assert "## 0.6.5 (round 6f" in (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")


def test_guard_still_uses_the_wrapped_exclusions():
    pol = Policy(frozenset({HOST}), tuple(DEFAULT_EXCLUSIONS))
    assert guard.guard_config(pol, guard.SAFE_METHODS)["block"] == pol.context_exclude_regexes()
