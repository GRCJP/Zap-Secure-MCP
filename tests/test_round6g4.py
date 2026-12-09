"""Round 6g4 (2026-12-09): Sentinel's round-6g3 findings and the generic public package.

R6g3-L1: the "never matches" check of the regex lint is one recursive pass over Python's
parse tree (zap_mcp/regexlint.py, _never_matches); Sentinel's forms, live look-alikes, a
fail-closed test and a seeded differential fuzz test (tests/_fuzz_regex.py). I-6g3-1:
release files (exactly three, uploaded by name, SBOM checked against requirements.lock).
I-6g3-3: the root-anchored .semgrepignore. I-6g3-2 is in test_round6g2.py. The generic
package: the protected-names profile (zap_mcp/protected.py) and the public-terms check.
"""
import dataclasses
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import _fuzz_regex
import pytest
from conftest import TEST_PROFILE
from test_round6 import HOST, _caps_lab
from test_round6g3 import _jobs, run_toy_verify

from zap_mcp import config as config_mod
from zap_mcp import protected, regexlint
from zap_mcp.capability import CapabilityError
from zap_mcp.policy import Policy
from zap_mcp.regexlint import regex_problem

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import public_terms  # noqa: E402
import sbom_lock_check  # noqa: E402

KINDS = ("url", "exclusion", "body")
TARGET = "/api/users/1/delete"
P = "(?i)/api/"

# ---------------------------------------- R6g3-L1: Sentinel's forms (report section 6.2)
# Each is dead (or has a dead branch) in Python and in Java; the 6g3 lint accepted them.
R6G3_L1_DEAD = [
    P + "(?:.*+){1}delete", P + "(?:.*+){1,1}delete", P + "(?:(?:.*+)){1}delete",
    P + "(?:.*+){2}delete", P + "(?:.*+){1,3}delete", P + "(?:[^?]*+){2}delete",
    P + "(?:a.*+){1,2}delete",
    P + "(?:.*+x?){1}delete", P + "(?:.*+x?){1}+delete", P + "(?:.*+x?){1}?delete",
    P + "(?:.*+x?)?+delete", P + "(?:(?:.*+x?){1}){1}delete",
    P + "(?:.*+|zz){1}delete",
    P + "(?:.*+x?)?delete", P + "(?:.*+x?){0,1}delete", P + "(?:.*+x?)??delete",
    P + "(?:.*+){0,1}delete", P + "(?:.*+)?delete",
    P + "(?>.*){1}delete",
    P + "(?:.{0,99}+){1}delete", P + "(?:.{0,50}+){2}delete", P + "(?:.{0,99}+x?){1}delete",
]
# Bodies only the round-6g4 fuzz test found (each confirmed dead in Python and Java 25).
R6G4_FUZZ_DEAD = [
    r"^/(?>//*){2}+$",                      # the next iteration of a sealed run
    r"(?:x{2})(?>b+){2}$",
    r"/(?:a+|ax){2}+$",                     # a possessive repeat keeps each iteration
    r"/(?>.+x){1,1}x",                      # a sealed greedy run ends at the last x
    r"^/(?:b{1}.+x{1}){1,2}+x",
    r"[ab]{1}(?:[^a]{2})*+[^a]{2}+/x",      # a whole iteration matches what follows
    r"^/(?:.[/x])++x{1,1}+x",
    r"//(?:(?:a{0,1}|[a-b]{0,1}?){0,1})++a++/x",   # one-character paths of a body
    r"^/x+x(?:[^a]{1})*+b",
    r"^/a[/x]{1,2}(?:.*/a?|b{1}[a-b]{0,1}){0,1}+/x",   # the sealed end inside an alternation
]


def _never(pattern):
    return not re.search(pattern, TARGET) and not re.search(pattern, "/api/zzdelete/x") \
        and not re.search(pattern, "/admin/x/logout")


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("pattern", R6G3_L1_DEAD)
def test_r6g4_r6g3_l1_counted_and_optional_groups_refused(pattern, kind):
    assert not re.search(pattern, TARGET)
    problem = regex_problem(pattern, kind)
    assert problem is not None and "never matches" in problem, (pattern, kind, problem)


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("pattern", R6G4_FUZZ_DEAD)
def test_r6g4_fuzz_found_dead_forms_refused(pattern, kind):
    assert regex_problem(pattern, kind) is not None, (pattern, kind)


@pytest.mark.parametrize("pattern", R6G3_L1_DEAD)
def test_r6g4_r6g3_l1_refused_as_lab_deny_path(pattern):
    with pytest.raises(CapabilityError, match="refused"):
        _caps_lab(deny_paths=[pattern])


@pytest.mark.parametrize("pattern", [p.replace("/api/", "/admin/").replace("delete", "logout")
                                     for p in R6G3_L1_DEAD])
def test_r6g4_r6g3_l1_refused_as_context_exclusion(pattern):
    with pytest.raises(ValueError, match="refused"):
        Policy(frozenset({HOST}), ("(?i)/logout", pattern))


@pytest.mark.parametrize("pattern", [p.replace("/api/", "/").replace("delete", "welcome")
                                     for p in R6G3_L1_DEAD])
def test_r6g4_r6g3_l1_refused_as_login_indicator(pattern):
    assert regex_problem(pattern, "body") is not None, pattern


# (pattern, a sample it matches, also valid as an exclusion)
R6G4_LIVE = [
    (P + "(?:[0-9]*+){2}/delete", "/api/12/delete", True),
    (P + "(?:[0-9]++){1}/delete", "/api/12/delete", True),
    (P + "(?:[a-z]++-){1,3}/delete", "/api/users-/delete", True),
    (P + "(?:[0-9]{1,9}+){1}/delete", "/api/123/delete", True),
    (r"(?:[0-9]++(?:x|))/", "12/", True),
    (r"(?:[0-9]++x{0,3})/", "12xx/", True),
    (r"(?:[0-9]++x??)/", "12/", True),
    (r"[0-9]*+(?:x?y?)/", "12/", True),
    (r"(?:[a-c]*+x?)delete", "abdelete", True),
    (r"users/[0-9]++x?/", "users/12/", True),
    (P + "(?:.*+x?)$", "/api/anything", True),
    (P + "(?:[a-z]++|[0-9]++)/delete", "/api/users/delete", True),
    (r"^/api/(?>[0-9]+)x?/delete", "/api/12/delete", False),
]


@pytest.mark.parametrize(("pattern", "sample", "exclusion"), R6G4_LIVE)
def test_r6g4_live_lookalikes_still_accepted(pattern, sample, exclusion):
    assert re.search(pattern, sample, re.I | re.S)
    assert regex_problem(pattern, "url") is None, (pattern, regex_problem(pattern, "url"))
    if exclusion:
        assert regex_problem(pattern, "exclusion") is None, pattern


def test_r6g4_live_lookalike_works_as_deny_path_and_exclusion():
    assert _caps_lab(deny_paths=[P + "(?:[0-9]*+){2}/delete"]) is not None
    Policy(frozenset({HOST}), ("(?i)/logout", P + "(?:[0-9]*+){2}/delete"))


def test_r6g4_builtin_default_exclusions_still_pass():
    from zap_mcp.setup import DEFAULT_EXCLUSIONS
    for p in DEFAULT_EXCLUSIONS:
        assert regex_problem(p, "url") is None, p


@pytest.mark.parametrize("pattern", [r"^a.{0,99}(?m)a.*b", r"(?-m)^a.{0,99}a.*b"])
def test_r6g4_patterns_python_cannot_compile_are_refused(pattern):
    """Moved from test_round6g.py: Python 3.11+ cannot compile a global flag after the
    start or a global flag removal, so the lint refuses them (the callers' re.compile in
    capability.py and policy.py always did)."""
    with pytest.raises(re.error):
        re.compile(pattern)
    problem = regex_problem(pattern, "url")
    assert problem is not None and "cannot read" in problem, problem


@pytest.mark.parametrize("pattern", [r"(a)(?(1)b|c)x", r"(a)\1"])
def test_r6g4_unknown_nodes_fail_closed(pattern):
    """GROUPREF and GROUPREF_EXISTS are not handled by the pass: it refuses them (the Java
    parser refuses back-references too; the pass does not rely on that)."""
    assert regexlint._never_matches(pattern) is not None
    assert regex_problem(pattern, "url") is not None


def test_r6g4_unknown_node_type_is_refused_by_every_part_of_the_pass():
    from re import _constants as sc  # type: ignore[attr-defined]
    for fn in (regexlint._sre_node_props, regexlint._sre_node_one_char,
               regexlint._sre_node_chars, regexlint._sre_node_shapes):
        with pytest.raises(regexlint._Refuse):
            fn(sc.GROUPREF, 1)
    with pytest.raises(regexlint._Refuse):
        regexlint._sre_node_check(sc.GROUPREF, 1, regexlint._END)


# ---------------------------------------- R6g3-L1: seeded differential fuzz test
FUZZ_N = 3000
FUZZ_SEED = 6004


def test_r6g4_fuzz_oracle_finds_no_witness_for_known_dead_patterns():
    import random
    rng = random.Random(1)
    for p in _fuzz_regex.ORACLE_DEAD:
        body = _fuzz_regex.Node("seq", kids=[_fuzz_regex.Node("lit", text="a")])
        assert not _fuzz_regex.has_witness(p, body, "", "", rng), p


def test_r6g4_fuzz_every_accepted_pattern_has_a_witness(capsys):
    stats = _fuzz_regex.run(regex_problem, n=FUZZ_N, seed=FUZZ_SEED, budget_s=240.0)
    with capsys.disabled():
        print("\nround-6g4 fuzz:", json.dumps({k: v for k, v in stats.items()
                                               if k != "missed"}))
    assert stats["generated"] == FUZZ_N
    assert stats["missed"] == [], stats["missed"][:10]
    assert stats["dead"] > 50 and stats["dead_caught"] == stats["dead"]
    assert stats["accepted_any_kind"] > 1000


# ---------------------------------------- I-6g3-1: release files
RELEASE = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")


def test_r6g4_publish_uploads_exactly_the_three_named_files():
    publish = _jobs(RELEASE)["publish"]
    upload = publish[publish.index("gh release upload"):]
    assert "release/*" not in publish and "*" not in upload.split("--repo")[0]
    for f in ('"release/zap-mcp-${v}-source.zip"', "release/sbom.cdx.json",
              "release/SHA256SUMS"):
        assert f in upload, f
    assert publish.index('if [ "$have" != "$need" ]') < publish.index("gh release upload")


def test_r6g4_build_and_verify_check_the_sbom_against_the_lock():
    jobs = _jobs(RELEASE)
    assert "python tools/sbom_lock_check.py release/sbom.cdx.json" in jobs["build"]
    assert "python3 src/tools/sbom_lock_check.py release/sbom.cdx.json" in jobs["verify"]
    tool = (ROOT / "tools" / "sbom_lock_check.py").read_text(encoding="utf-8")
    imports = set(re.findall(r"^(?:import|from) (\w+)", tool, re.M))
    assert imports <= {"__future__", "argparse", "json", "re", "sys", "pathlib"}, imports


@pytest.mark.skipif(not shutil.which("git"), reason="needs git")
def test_r6g4_verify_refuses_a_fourth_file_in_release(tmp_path):
    res = run_toy_verify(tmp_path, extra="notes.txt")
    assert res.returncode != 0 and "release/ holds" in res.stderr, res.stderr


@pytest.mark.skipif(not shutil.which("git"), reason="needs git")
def test_r6g4_verify_refuses_an_sbom_that_does_not_match_the_lock(tmp_path):
    sbom = {"components": [{"purl": "pkg:pypi/demo-pkg@1.1"},
                           {"purl": "pkg:generic/zaproxy@2.17.1"}]}
    res = run_toy_verify(tmp_path, sbom=sbom)
    assert res.returncode != 0 and "demo-pkg==1.1" in res.stdout, (res.stdout, res.stderr)


def test_r6g4_sbom_lock_check_logic():
    lock = (ROOT / "requirements.lock").read_text(encoding="utf-8")
    pins = sbom_lock_check.lock_pins(lock)
    assert len(pins) > 20
    good = {"components": [{"purl": f"pkg:pypi/{n}@{v}"} for n, v in sorted(pins)]
            + [{"purl": "pkg:generic/zaproxy@2.17.1"}]}
    assert sbom_lock_check.check(good, lock, "2.17.1") == []
    missing = {"components": good["components"][1:]}
    assert any("not in the SBOM" in p for p in sbom_lock_check.check(missing, lock, "2.17.1"))
    extra = {"components": good["components"] + [{"purl": "pkg:pypi/evil@1.0"}]}
    assert any("evil==1.0" in p for p in sbom_lock_check.check(extra, lock, "2.17.1"))
    assert sbom_lock_check.check(good, lock, "2.17.0")          # wrong ZAP version


# ---------------------------------------- I-6g3-3: root-anchored .semgrepignore
def _semgrep():
    return os.environ.get("SEMGREP") or shutil.which("semgrep")


def test_semgrepignore_entries_are_root_anchored():
    lines = (ROOT / ".semgrepignore").read_text(encoding="utf-8").splitlines()
    entries = [ln.strip() for ln in lines if ln.strip() and not ln.startswith("#")]
    assert entries and all(e.startswith("/") for e in entries), entries
    assert {"/tests/", "/security-out/", "/.venv*/", "/venv*/"} <= set(entries)


@pytest.mark.skipif(not _semgrep(), reason="needs semgrep ($SEMGREP or on PATH)")
def test_semgrepignore_skips_only_root_folders(tmp_path):
    rule = tmp_path.parent / f"{tmp_path.name}-rule.yml"
    rule.write_text("rules:\n- id: r6g4-eval\n  pattern: eval(...)\n  message: eval\n"
                    "  languages: [python]\n  severity: ERROR\n", encoding="utf-8")
    shutil.copy(ROOT / ".semgrepignore", tmp_path / ".semgrepignore")
    dirs = ["tests", "zap_mcp/tests", "security-out", ".venv1", "venv2", "deploy/venv-tools",
            ".tox", "node_modules", "build", "dist", "zap_mcp/build", "src/.tox"]
    for d in dirs:
        (tmp_path / d).mkdir(parents=True)
        (tmp_path / d / "x.py").write_text("eval(input())\n", encoding="utf-8")
    (tmp_path / "top.py").write_text("eval(input())\n", encoding="utf-8")
    res = subprocess.run(  # noqa: S603  # nosec B603 - fixed argv
        [_semgrep(), "scan", "--metrics=off", "--disable-version-check", "--json",
         "--config", str(rule), "."], capture_output=True, timeout=300, check=False,
        cwd=tmp_path)
    rule.unlink()
    found = sorted(r["path"] for r in json.loads(res.stdout)["results"])
    assert found == ["deploy/venv-tools/x.py", "src/.tox/x.py", "top.py", "zap_mcp/build/x.py",
                     "zap_mcp/tests/x.py"], found


# ---------------------------------------- generic package: protected-names profile
def test_r6g4_public_default_profile_is_empty(tmp_path):
    assert protected.load(tmp_path / "none.json") == protected.Profile()
    empty = protected.Profile()
    assert not empty.protects("anything.example") and empty.describe() == "none shipped"
    assert empty.protects("x.corp.test", ("corp.test",))        # the policy still adds names


def test_r6g4_profile_parse_fails_closed(tmp_path):
    bad = [[], {"protected_domains": "a.example"}, {"protected_domains": ["A.Example"]},
           {"unknown": []}, {"id_keywords": ["(unclosed"]}, {"protected_labels": ["a.b"]},
           {"profile_name": "x" * 80}]
    for raw in bad:
        with pytest.raises(SystemExit):
            protected.parse(raw)
    f = tmp_path / "p.json"
    f.write_text("{not json", encoding="utf-8")
    with pytest.raises(SystemExit):
        protected.load(f)


def test_r6g4_profile_is_read_only_at_runtime():
    prof = protected.active()
    with pytest.raises(dataclasses.FrozenInstanceError):
        prof.domains = ()                                      # type: ignore[misc]
    assert prof == TEST_PROFILE


def test_r6g4_profile_cannot_be_emptied_by_policy_or_user_config(tmp_path, monkeypatch):
    from _r5 import install_system_policy
    monkeypatch.setenv("ZAP_API_KEY", "dummy-not-a-secret-000000")
    install_system_policy(tmp_path, monkeypatch, [HOST],
                          lab_test_hosts=["juice.examplestate.example"],
                          protected_domains=[], protected_labels=[], lab_denied_suffixes=[])
    cfg = tmp_path / "c.json"
    cfg.write_text(json.dumps({
        "zap_api_key_source": {"type": "env", "name": "ZAP_API_KEY"},
        "report_dir": str(tmp_path / "r"), "mode": "stdio",
        "audit": {"file": str(tmp_path / "logs" / "a.log")},
        "allowed_hosts": ["localhost"], "test_hosts_allow_http": ["localhost:3000"],
        "protected_domains": [], "protected_names": {}, "id_keywords": []}), encoding="utf-8")
    with pytest.raises(SystemExit, match="protected or denied internal name"):
        config_mod.load_settings(str(cfg), "stdio")
    assert protected.active() == TEST_PROFILE


def test_r6g4_no_tool_input_names_the_profile(tmp_path):
    """No MCP tool takes an argument that could carry protected names: the profile is read
    once from the installed package."""
    from test_server import _settings, _tools

    from zap_mcp.server import build_mcp
    mcp = build_mcp(_settings(tmp_path))
    for name, tool in _tools(mcp).items():
        props = json.dumps(tool.inputSchema).lower()
        for word in ("protected", "denied_label", "id_keyword", "profile_name"):
            assert word not in props, (name, word)


# ---------------------------------------- generic package: public-terms check
def test_r6g4_public_tree_names_no_customer():
    counts, hits = public_terms.scan(ROOT)
    assert hits == [], hits[:20]
    assert sum(counts.values()) == 0


def test_r6g4_public_terms_check_is_word_bounded_and_case_insensitive(tmp_path):
    t = public_terms.TERMS
    (tmp_path / "a.md").write_text(f"cosmos doitall {t[8].upper()} x.{t[2]} {t[6]}_id\n",
                                   encoding="utf-8")
    (tmp_path / f"{t[6]}-notes.txt").write_text("ok\n", encoding="utf-8")
    counts, hits = public_terms.scan(tmp_path)
    assert counts[t[8]] == 1 and counts[t[2]] == 1 and counts[t[6]] == 2, counts
    assert counts[t[1]] == 0                                    # "doitall" is not a hit
    assert any("file name" in h for h in hits)


def test_r6g4_public_terms_check_runs_in_ci():
    sec = (ROOT / ".github" / "workflows" / "security.yml").read_text(encoding="utf-8")
    assert "python tools/public_terms.py ." in sec
    sh = (ROOT / "scripts" / "security-check.sh").read_text(encoding="utf-8")
    assert "tools/public_terms.py" in sh
