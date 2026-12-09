"""Round 6g (zap-mcp 0.6.6): Sentinel's round-6f findings. R6f-L3 (the security workflow
scanned its own semgrep venv), R6f-L1 (nested fixed-count repeats, (?m) anchors), R6f-L2
(dead possessive/atomic forms behind a group) and I-6f-3 (hash-checked developer install).
Each test names the item it closes."""
import os
import random
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import tomllib

from zap_mcp import regexlint
from zap_mcp.policy import MAX_BODY_SCAN, Policy, zap_indicator_regex
from zap_mcp.regexlint import regex_problem
from zap_mcp.setup import DEFAULT_EXCLUSIONS

ROOT = Path(__file__).resolve().parents[1]
HOST = "staging.example.com"
KINDS = ("url", "exclusion", "body")
_JAVA = os.environ.get("ZAP_MCP_JAVA") or shutil.which("java")
needs_java = pytest.mark.skipif(not _JAVA, reason="needs a JDK (ZAP_MCP_JAVA)")


def _stack_times(tmp_path, pats, inputs, stack_kb=512, jvm=()):
    """Run tests/java/Stack6g.java (find() on a thread with a small stack)."""
    (tmp_path / "pats.txt").write_text("\n".join(pats) + "\n", encoding="utf-8")
    (tmp_path / "in.txt").write_text("\n".join(inputs) + "\n", encoding="utf-8")
    out = subprocess.run(  # noqa: S603  # nosec B603 - fixed argv
        [_JAVA, "-Xmx512m", *jvm, str(ROOT / "tests" / "java" / "Stack6g.java"),
         str(tmp_path / "pats.txt"), str(tmp_path / "in.txt"), str(stack_kb)],
        capture_output=True, timeout=600, check=True).stdout.decode()
    times = [(float(x.split("\t")[1]), int(x.split("\t")[2]), int(x.split("\t")[3]))
             for x in out.splitlines() if x.startswith("T\t")]
    sos = [(int(x.split("\t")[1]), int(x.split("\t")[2]))
           for x in out.splitlines() if x.startswith("SO\t")]
    return times, sos


# ======================================== R6f-L1 (a): nested fixed-count group repeats
NESTED_REFUSED = [
    r"(?:(?:a|b){50}){40}!",            # Sentinel: StackOverflowError on a 2 KB URL
    r"(?:(?:a|b){100}){20}!",
    r"(?:(?:ab){100}){10}!",
    r"(?:a|b){100}(?:a|b){100}(?:a|b){100}!",
    r"(?:a|b){100}(?:a|b){100}!",       # iterations add up along the pattern
    r"(?:(?:a|b){11}){10}!",            # just over the limit
]


@pytest.mark.parametrize("pattern", NESTED_REFUSED)
@pytest.mark.parametrize("kind", KINDS)
def test_r6f_l1_nested_group_repeat_iterations_refused(pattern, kind):
    why = regex_problem(pattern, kind)
    assert why is not None and "nested iterations" in why, why


@pytest.mark.parametrize("pattern", [
    r"(?:[ab]{100}){100}!",             # Sentinel: about 2 s per 64 KB response
    r"[ab]{100}" * 11 + "!",
    r"(?:[ab]{100}x){11}!",
])
@pytest.mark.parametrize("kind", KINDS)
def test_r6f_l1_long_fixed_count_match_width_refused(pattern, kind):
    why = regex_problem(pattern, kind)
    assert why is not None and str(regexlint.MAX_MATCH_WIDTH) in why, why


NESTED_ACCEPTED = [r"(?:(?:a|b){10}){10}!", r"(?:a|b){1,100}!", r"[ab]{100}!",
                   r"(?:[ab]{10}){20}!", r"(?:[ab]{100}){5}!", r"^/api/(?:/\d{1,3}){1,4}$"]


@pytest.mark.parametrize("pattern", NESTED_ACCEPTED)
def test_r6f_l1_bounded_group_repeats_still_accepted(pattern):
    assert regex_problem(pattern, "url") is None
    assert regex_problem(pattern, "body") is None


@pytest.mark.parametrize("pattern", [r"[ab]*+!", r"(?:a|b)++!", r"x[^<]++<", r"(?>a*+)!"])
def test_r6g_possessive_unbounded_refused_in_login_indicators_only(pattern):
    """Found while writing the R6f-L1 Java test: a login indicator may start anywhere in
    the first 64 KB and then run to the end of the response, so a possessive unbounded
    repeat is quadratic there ([ab]*+! 1.3 s, (?:a|b)++! 29 s on a 64 KB body). URLs and
    exclusions are capped at 2,048 characters, so they keep it."""
    why = regex_problem(pattern, "body")
    assert why is not None and "possessive" in why, why
    assert regex_problem(pattern, "url") is None


def test_r6f_l1_defaults_still_pass_the_lint():
    assert all(regex_problem(p) is None for p in DEFAULT_EXCLUSIONS)
    Policy(frozenset({HOST}), tuple(DEFAULT_EXCLUSIONS))


@needs_java
def test_r6f_l1_lint_passing_nested_forms_never_overflow_java_small_stack(tmp_path):
    """The lint's limits hold in Java at a 512 KB thread stack (half ZAP's default).
    (1) Normal JVM: every accepted form runs without StackOverflowError and in under 1.5 s
    on a 2 KB URL and as a login indicator on a 64 KB body. (2) Interpreter only (-Xint,
    the largest stack frames, so the deepest recursion per byte of stack): the accepted
    forms still do not overflow on the URL, and the control that the lint refuses does.
    With the JIT the control's frames can shrink enough to fit, so (2) is the stable check."""
    rnd = random.Random(6)
    body = "".join(rnd.choice("ab") for _ in range(MAX_BODY_SCAN))
    url = f"https://{HOST}/" + body[:2020]
    pats = [p for p in NESTED_ACCEPTED if not p.startswith("^")]
    lines = list(pats) + [zap_indicator_regex(p) for p in pats]
    times, sos = _stack_times(tmp_path, lines, [url, body])
    assert sos == [] and len(times) == 2 * len(lines), sos
    assert max(t for t, _, _ in times) < 1.5, sorted(times)[-3:]
    control = r"(?:(?:a|b){50}){40}!"
    assert regex_problem(control, "url") is not None
    times, sos = _stack_times(tmp_path, [*pats, control], [url], jvm=("-Xint",))
    assert sos == [(len(pats), 0)], sos                          # only the control overflows
    assert len(times) == len(pats)


# ============================================== R6f-L1 (b): (?m) is not an anchor
@pytest.mark.parametrize("pattern", [
    r"(?m)^a.{0,99}a.{0,9}a.*b", r"(?mi)^a.{0,99}a.*b", r"(?m:^a.{0,99}a.*b)",
    # Round 6g4: ^a.{0,99}(?m)a.*b moved to tests/test_round6g4.py
    # (test_r6g4_patterns_python_cannot_compile_are_refused): Python 3.11+ cannot compile
    # a global flag after the start, so the lint now refuses it for that reason first.
])
def test_r6f_l1_multiline_caret_is_not_an_anchor(pattern):
    why = regex_problem(pattern, "url")
    assert why is not None and "unanchored" in why, why


@pytest.mark.parametrize("pattern", [
    r"^a.{0,99}a.{0,9}a.*b", r"(?i)^a.{0,99}a.{0,9}a.*b", r"\Aa.{0,99}a.{0,9}a.*b",
    r"(?m)\Aa.{0,99}a.*b",
    # Round 6g4: (?-m)^a.{0,99}a.*b moved to tests/test_round6g4.py (Python cannot compile
    # a global flag removal; the callers' re.compile always refused it).
])
def test_r6f_l1_real_start_anchors_still_accepted(pattern):
    assert regex_problem(pattern, "url") is None


# ===================================== R6f-L2: dead possessive or atomic behind a group
DEAD = [
    (r"(?i)/api/(?:.*+)regenerate", "/api/xxx/regenerate"),
    (r"(?i)/api/.*+(?:)regenerate", "/api/xxx/regenerate"),
    (r"(?i)/api/(?:x|.*+)delete", "/api/xxx/delete"),
    (r"(?i)/api/(?>.*)delete", "/api/xxx/delete"),
    (r"(?i)/api/(?:(?:.*+))delete", "/api/xxx/delete"),
    (r"(?i)/api/(?:a.*+)(?:delete)", "/api/axx/delete"),
    (r"(?i)/api/[a-z]*+(?:[0-9]|x)", "/api/abcx"),
    (r"(?i)/api/(?>[^/]*)[a-z]", "/api/abc"),
]


@pytest.mark.parametrize("pattern,sample", DEAD)
@pytest.mark.parametrize("kind", KINDS)
def test_r6f_l2_dead_possessive_or_atomic_across_groups_refused(pattern, sample, kind):
    why = regex_problem(pattern, kind)
    assert why is not None, (pattern, kind)
    if kind == "url":                       # other kinds may stop at the unbounded limit
        assert "possessive" in why, why


@pytest.mark.parametrize("pattern,sample", DEAD[:4])
def test_r6f_l2_sentinel_forms_really_never_match(pattern, sample):
    assert not re.search(pattern, f"https://{HOST}{sample}")
    working = re.sub(r"\(\?:\.\*\+\)|\.\*\+\(\?:\)|\(\?:x\|\.\*\+\)|\(\?>\.\*\)", ".{0,99}",
                     pattern)
    assert ".{0,99}" in working and regex_problem(working, "exclusion") is None
    assert re.search(working, f"https://{HOST}{sample}")


@pytest.mark.parametrize("pattern", [
    r"(?i)/api/(?>.*?)delete",            # lazy inside atomic commits to the shortest
    r"(?i)/api/(?>[a-z]*)/x",             # the tail cannot consume "/"
    r"[^/]*+/x", r"^/api/.*+", r"(?i)/api/(?:[^/]*+)/x", r"(?i)/api/(?:x|[0-9]*+)/y",
])
def test_r6f_l2_possessive_or_atomic_that_can_match_still_accepted(pattern):
    assert regex_problem(pattern, "url") is None


# ======================================== R6f-L3: CI never scans its own tool venvs
def test_r6f_l3_security_workflow_keeps_tool_venv_and_downloads_outside_checkout():
    wf = (ROOT / ".github" / "workflows" / "security.yml").read_text(encoding="utf-8")
    assert "venv .venv-semgrep" not in wf and ".venv-semgrep/bin" not in wf
    assert 'python -m venv "$RUNNER_TEMP/venv-semgrep"' in wf
    assert 'SEMGREP="$RUNNER_TEMP/venv-semgrep/bin/semgrep"' in wf
    assert wf.index('cd "$RUNNER_TEMP"') < wf.index("curl -fsSL")
    gl = (ROOT / "ci" / "gitlab-ci-security.yml").read_text(encoding="utf-8")
    assert "venv .venv-semgrep" not in gl and ".venv-semgrep/bin" not in gl
    assert "/tmp/venv-semgrep" in gl  # noqa: S108 - a path in the CI file, not a temp file
    assert 'f="/tmp/gitleaks_' in gl


def test_r6f_l3_scanners_exclude_venv_folders():
    sh = (ROOT / "scripts" / "security-check.sh").read_text(encoding="utf-8")
    ps = (ROOT / "scripts" / "security-check.ps1").read_text(encoding="utf-8")
    # Round 6g4 (I-6g3-3): the excludes live in .semgrepignore, anchored to the repository root,
    # and the scripts pass none on the command line.
    assert "--exclude" not in sh and "--exclude" not in ps
    ign = (ROOT / ".semgrepignore").read_text(encoding="utf-8").splitlines()
    assert "/.venv*/" in ign and "/venv*/" in ign
    gl = tomllib.loads((ROOT / ".gitleaks.toml").read_text(encoding="utf-8"))
    paths = gl["allowlist"]["paths"]
    for p in (".venv-semgrep/lib/python3.13/site-packages/x.py", "venv/lib/a.py",
              "./.venv/bin/activate"):
        assert any(re.search(rx, p) for rx in paths), p
    for p in ("zap_mcp/server.py", "tools/tree_hash.py", "scripts/release.sh"):
        assert not any(re.search(rx, p) for rx in paths), p
    gi = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert ".venv*/" in gi and "security-out/" in gi


@pytest.mark.skipif(not shutil.which("gitleaks"), reason="needs gitleaks on PATH")
def test_r6f_l3_gitleaks_ignores_a_venv_inside_the_tree(tmp_path):
    shutil.copy(ROOT / ".gitleaks.toml", tmp_path / ".gitleaks.toml")
    # assembled at run time (no folded constant in the .pyc): a made-up key, not a real one
    fake = "aws_access_key_id = " + "".join(["AKIA", "Q3EGRIZHN6FBTX7Y"])
    for d in (".venv-semgrep/lib", "src"):
        (tmp_path / d).mkdir(parents=True)
    (tmp_path / ".venv-semgrep" / "lib" / "creds.py").write_text(fake + "\n")
    # Round 6g2 (I-6g-1): run as the security check does, `gitleaks dir .` from the tree root
    # (the venv allow-list is anchored to the root).
    base = ["gitleaks", "dir", ".", "--no-banner", "--redact", "--config", ".gitleaks.toml"]
    ok = subprocess.run(base, capture_output=True, timeout=120, check=False, cwd=tmp_path)  # noqa: S603  # nosec B603
    assert ok.returncode == 0, ok.stderr[-500:]
    (tmp_path / "src" / "creds.py").write_text(fake + "\n")      # control: outside a venv
    bad = subprocess.run(base, capture_output=True, timeout=120, check=False, cwd=tmp_path)  # noqa: S603  # nosec B603
    assert bad.returncode != 0


# ========================================== I-6f-3: hash-checked developer install
def test_i6f3_documented_install_is_hash_checked():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    block = readme[readme.index("## Quick start"):]
    block = block[block.index("```") + 3:]
    block = block[:block.index("```")]
    installs = [ln for ln in block.splitlines() if "pip install" in ln]
    assert installs[0].startswith(
        "python -m pip install --require-hashes --no-deps -r requirements-build.lock")
    assert "pip install --require-hashes -r requirements.lock" in installs[1]
    assert installs[2].startswith("pip install --no-deps --no-build-isolation -e .")
    for ln in installs:
        assert "--require-hashes" in ln or ("--no-build-isolation" in ln and "--no-deps" in ln)
    assert "pip install -e . --no-deps" not in readme
    sec = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
    assert "pip install --no-deps --no-build-isolation ." in sec
    assert "-r requirements-build.lock" in sec


# =========================================================== version 0.6.6 and docs
def test_version_is_0_6_6():
    data = tomllib.loads((ROOT / "pyproject.toml").read_text())
    assert data["project"]["version"] == "0.6.6"
    assert "## 0.6.6 (round 6g" in (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    sec = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
    assert "| 0.6.6 | Yes |" in sec and "| 0.6.5 and earlier | No." in sec


def test_round6g_docs_name_the_new_limits():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "## Round 6g (0.6.6)" in readme
    for needle in ("R6f-L1", "R6f-L2", "R6f-L3", "I-6f-3",
                   f"{regexlint.MAX_GROUP_ITERATIONS} nested iterations",
                   f"{regexlint.MAX_MATCH_WIDTH:,} characters", "(?m)"):
        assert needle in readme, needle
    for doc in ("README.md", "CHANGELOG.md", "SECURITY.md", "THREAT-MODEL.md", "DEPLOYMENT.md"):
        assert "\u2014" not in (ROOT / doc).read_text(encoding="utf-8"), doc
