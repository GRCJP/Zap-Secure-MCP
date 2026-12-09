"""Round 6g3 (2026-12-09): Sentinel's round-6g2 findings. R6g2-L1 (tails of a group look
back over items that can match nothing), I-6g2-1 and I-6g2-8 (semgrep and gitleaks excludes
anchored to the repository root), I-6g2-3 (a clean verify job rebuilds the source zip
before signing; publish re-checks SHA256SUMS). I-6g2-2 and I-6g2-4 are in test_round6g2.py
and test_round6f.py."""
import json
import os
import re
import shutil
import subprocess
import zipfile
from pathlib import Path

import pytest
import tomllib
from test_round6 import HOST, _caps_lab

from zap_mcp.capability import CapabilityError
from zap_mcp.policy import Policy
from zap_mcp.regexlint import regex_problem

ROOT = Path(__file__).resolve().parent.parent
KINDS = ("url", "exclusion", "body")
TARGET = "/api/users/1/delete"

# ---------------------------------------- R6g2-L1: the end of a group looks past x?
# Sentinel's six forms (report section 6.3), each dead in Python and in Java.
R6G2_L1_DEAD = [
    r"(?i)/api/(?:.*+x?)delete",
    r"(?i)/api/(?:.*+x?y?)delete",
    r"(?i)/api/(?:(?:.*+)x?)delete",
    r"(?i)/api/(?:.*+(?:x|))delete",
    r"(?i)/api/(?:.*+x?|zz)delete",
    r"(?i)/api/(?:a|.*+x?)delete",
]
# The same mistakes in an atomic group and one level deeper.
R6G2_L1_DEAD_MORE = [
    r"(?i)/api/(?>.*x?)delete",
    r"(?i)/api/(?:(?:.*+x?)y?)delete",
    r"(?i)/admin/(?:.*+x?)logout",
]


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("pattern", R6G2_L1_DEAD + R6G2_L1_DEAD_MORE)
def test_r6g2_l1_dead_group_tail_refused(pattern, kind):
    assert re.search(pattern, TARGET) is None and re.search(pattern, "/admin/x/logout") is None
    problem = regex_problem(pattern, kind)
    assert problem is not None and "possessive" in problem, (pattern, kind, problem)


@pytest.mark.parametrize("pattern", R6G2_L1_DEAD)
def test_r6g2_l1_refused_as_lab_deny_path(pattern):
    with pytest.raises(CapabilityError, match="refused"):
        _caps_lab(deny_paths=[pattern])


@pytest.mark.parametrize("pattern", R6G2_L1_DEAD + [r"(?i)/admin/(?:.*+x?)logout"])
def test_r6g2_l1_refused_as_context_exclusion(pattern):
    with pytest.raises(ValueError, match="refused"):
        Policy(frozenset({HOST}), ("(?i)/logout", pattern))


# Legitimate forms that only look alike: the item after the group, or the group's own end,
# cannot be taken by the possessive repeat, or the group is followed by nothing.
# (pattern, sample, also a valid exclusion: exclusions take no greedy unbounded repeat)
R6G2_L1_LIVE = [
    (r"(?i)/api/(?:[a-z]++-?)/delete", "/api/users-/delete", True),
    (r"(?i)/api/(?:[0-9]++x?)/delete", "/api/12x/delete", True),
    (r"(?i)/api/(?:.*+x?)$", "/api/anything", True),
    (r"^/api/(?>[0-9]+)x?/delete", "/api/12/delete", False),
    (r"(?i)/api/(?:[a-z]++|[0-9]++)/delete", "/api/users/delete", True),
]


@pytest.mark.parametrize(("pattern", "sample", "exclusion"), R6G2_L1_LIVE)
def test_r6g2_l1_live_lookalikes_still_accepted(pattern, sample, exclusion):
    assert re.search(pattern, sample)
    assert regex_problem(pattern, "url") is None, pattern
    if exclusion:
        assert regex_problem(pattern, "exclusion") is None, pattern


def test_r6g2_l1_live_lookalike_works_as_deny_path_and_exclusion():
    caps = _caps_lab(deny_paths=[r"(?i)/api/(?:[a-z]++-?)/delete"])
    assert caps is not None
    Policy(frozenset({HOST}), ("(?i)/logout", r"(?i)/api/(?:[0-9]++x?)/delete"))


# ---------------------------------------- I-6g2-1: semgrep excludes anchored to the root
def _semgrep_excludes():
    """Round 6g4 (I-6g3-3): the skip list is .semgrepignore, not --exclude arguments."""
    lines = (ROOT / ".semgrepignore").read_text(encoding="utf-8").splitlines()
    return [ln.strip() for ln in lines if ln.strip() and not ln.startswith("#")]


def test_i6g2_1_semgrep_venv_excludes_are_anchored():
    ex = _semgrep_excludes()
    assert {"/.venv*/", "/venv*/", "/.tox/", "/node_modules/"} <= set(ex), ex
    assert all(e.startswith("/") for e in ex), ex
    sh = (ROOT / "scripts" / "security-check.sh").read_text(encoding="utf-8")
    ps = (ROOT / "scripts" / "security-check.ps1").read_text(encoding="utf-8")
    assert "--exclude" not in sh and '"--exclude"' not in ps


def _semgrep():
    return os.environ.get("SEMGREP") or shutil.which("semgrep")


@pytest.mark.skipif(not _semgrep(), reason="needs semgrep ($SEMGREP or on PATH)")
def test_i6g2_1_semgrep_scans_nested_venv_named_folders(tmp_path):
    rule = tmp_path.parent / f"{tmp_path.name}-rule.yml"
    rule.write_text("rules:\n- id: r6g3-eval\n  pattern: eval(...)\n  message: eval\n"
                    "  languages: [python]\n  severity: ERROR\n", encoding="utf-8")
    for d in ("venv-x", ".venv-semgrep", "src/venv_helpers", "zap_mcp/venvtools"):
        (tmp_path / d).mkdir(parents=True)
        (tmp_path / d / "bad.py").write_text("eval(input())\n", encoding="utf-8")
    shutil.copy(ROOT / ".semgrepignore", tmp_path / ".semgrepignore")
    res = subprocess.run(  # noqa: S603  # nosec B603 - fixed argv
        [_semgrep(), "scan", "--metrics=off", "--disable-version-check", "--json",
         "--config", str(rule), "."],
        capture_output=True, timeout=300, check=False, cwd=tmp_path)
    found = sorted(r["path"] for r in json.loads(res.stdout)["results"])
    rule.unlink()
    assert found == ["src/venv_helpers/bad.py", "zap_mcp/venvtools/bad.py"], found


# ---------------------------------------- I-6g2-8: gitleaks .tox / node_modules anchored
def test_i6g2_8_gitleaks_tox_and_node_modules_anchored():
    gl = tomllib.loads((ROOT / ".gitleaks.toml").read_text(encoding="utf-8"))
    paths = gl["allowlist"]["paths"]
    for p in (".tox/py313/x.py", "node_modules/a/b.js", "./node_modules/a.js"):
        assert any(re.search(rx, p) for rx in paths), p
    for p in ("src/.tox/x.py", "web/node_modules/a.js", "a/b/node_modules/c.js"):
        assert not any(re.search(rx, p) for rx in paths), p


@pytest.mark.skipif(not shutil.which("gitleaks"), reason="needs gitleaks on PATH")
def test_i6g2_8_gitleaks_scans_nested_tox_and_node_modules(tmp_path):
    shutil.copy(ROOT / ".gitleaks.toml", tmp_path / ".gitleaks.toml")
    fake = "aws_access_key_id = " + "".join(["AKIA", "Q3EGRIZHN6FBTX7Y"])   # made up
    for d in ("web/node_modules/pkg", "src/.tox/py", "node_modules/root", ".tox/root"):
        (tmp_path / d).mkdir(parents=True)
        (tmp_path / d / "conf.py").write_text(fake + "\n", encoding="utf-8")
    report = tmp_path / "r.json"
    subprocess.run(  # noqa: S603  # nosec B603 - fixed argv
        [shutil.which("gitleaks") or "gitleaks", "dir", ".", "--no-banner", "--redact",
         "--config", ".gitleaks.toml", "--report-format", "json", "--report-path", str(report)],
        capture_output=True, timeout=120, check=False, cwd=tmp_path)
    files = sorted({f["File"] for f in json.loads(report.read_text(encoding="utf-8"))})
    # Our allow-list no longer hides a nested .tox/ or node_modules/. gitleaks' own built-in
    # allow-list (kept by useDefault = true) still skips node_modules/ at any depth; that is
    # gitleaks behaviour, documented in THREAT-MODEL.md (round 6g3), not our rule.
    assert "src/.tox/py/conf.py" in files, files
    assert ".tox/root/conf.py" not in files and "node_modules/root/conf.py" not in files, files


# ---------------------------------------- I-6g2-3: clean rebuild before signing
def _jobs(text):
    body = text.split("\njobs:\n", 1)[1]
    parts = re.split(r"\n  (\w[\w-]*):\n", "\n" + body)
    return dict(zip(parts[1::2], parts[2::2], strict=True))


RELEASE = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")


def test_i6g2_3_verify_job_is_read_only_and_runs_no_third_party_code():
    jobs = _jobs(RELEASE)
    verify = jobs["verify"]
    perms = verify.split("permissions:")[1].split("steps:")[0]
    assert re.findall(r"^\s+([\w-]+):\s*(\w+)", perms, re.M) == [("contents", "read")]
    assert "needs: build" in verify
    uses = re.findall(r"uses:\s*(\S+)", verify)
    assert [u.split("@")[0] for u in uses] == ["actions/checkout", "actions/download-artifact"]
    assert all(re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", u) for u in uses), uses
    assert "persist-credentials: false" in verify
    # Round 6g4 (I-6g3-1): the one Python call is the standard-library SBOM check from the
    # checked-out tag (no installs); nothing else runs Python here.
    assert len(re.findall(r"\bpython", verify)) == 1
    body = re.sub(r"python3 src/tools/sbom_lock_check\.py[^\n]*", "", verify)
    for word in ("pip", "pytest", "python", "python3", "setup-python", "cyclonedx"):
        assert not re.search(rf"\b{word}\b", body), word
    assert "git -C src archive" in verify and "sha256sum -c SHA256SUMS" in verify
    assert "${{" not in verify.split("run: |", 1)[1]          # tag only through env
    assert "needs: [build, verify]" in jobs["attest"]
    publish = jobs["publish"]
    assert "needs: [build, verify, attest]" in publish
    assert publish.index("sha256sum -c SHA256SUMS") < publish.index("gh release upload")


def _verify_script():
    run = _jobs(RELEASE)["verify"].split("run: |\n", 1)[1]
    return "\n".join(ln[10:] for ln in run.splitlines())


TOY_LOCK = "demo-pkg==1.0 \\\n    --hash=sha256:" + "0" * 64 + "\n"
TOY_SBOM = {"components": [{"purl": "pkg:pypi/demo-pkg@1.0"},
                           {"purl": "pkg:generic/zaproxy@2.17.1"}]}


def run_toy_verify(tmp_path, tamper=False, sbom=None, extra=None):
    """Run the release workflow's verify script on a one-commit repository and a release/
    folder built like the build job builds it. Round 6g4: the toy repository carries the
    SBOM check, a lock and ZAP_VERSION; ``sbom`` replaces the SBOM, ``extra`` adds a file."""
    git = shutil.which("git") or "git"
    src = tmp_path / "src"
    (src / "tools").mkdir(parents=True)
    (src / "a.txt").write_text("zap-mcp\n", encoding="utf-8")
    shutil.copy(ROOT / "tools" / "sbom_lock_check.py", src / "tools" / "sbom_lock_check.py")
    (src / "requirements.lock").write_text(TOY_LOCK, encoding="utf-8")
    (src / "ZAP_VERSION").write_text("2.17.1\n", encoding="utf-8")
    env = {"PATH": os.environ.get("PATH", ""), "HOME": str(tmp_path), "GIT_AUTHOR_NAME": "t",
           "GIT_AUTHOR_EMAIL": "t@agency.example", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@agency.example", "GIT_CONFIG_NOSYSTEM": "1"}
    for argv in (["init", "-q"], ["add", "."], ["commit", "-q", "-m", "t"]):
        subprocess.run([git, *argv], cwd=src, env=env, check=True)  # noqa: S603  # nosec B603
    sha = subprocess.run(  # noqa: S603  # nosec B603
        [git, "rev-parse", "HEAD"], cwd=src, env=env, check=True,
        capture_output=True, text=True).stdout.strip()
    rel = tmp_path / "release"
    rel.mkdir()
    zp = rel / "zap-mcp-0.6.6-source.zip"
    subprocess.run(  # noqa: S603  # nosec B603
        [git, "-C", str(src), "archive", "--format=zip", "--prefix=zap-mcp-0.6.6/",
         "-o", str(zp), sha], env=env, check=True)
    if tamper:                                  # a build job that wrote a different zip
        with zipfile.ZipFile(zp, "a") as z:
            z.writestr("zap-mcp-0.6.6/extra.txt", "x")
    (rel / "sbom.cdx.json").write_text(json.dumps(TOY_SBOM if sbom is None else sbom),
                                       encoding="utf-8")
    sums = subprocess.run(  # noqa: S603  # nosec B603
        [shutil.which("sha256sum") or "sha256sum", zp.name, "sbom.cdx.json"], cwd=rel, check=True,
        capture_output=True, text=True).stdout
    # matching sums, so only the clean rebuild can catch a changed zip
    (rel / "SHA256SUMS").write_text(sums, encoding="utf-8")
    if extra:
        (rel / extra).write_text("x", encoding="utf-8")
    runner = tmp_path / "runner"
    runner.mkdir()
    return subprocess.run(  # noqa: S603  # nosec B603
        [shutil.which("bash") or "bash", "-c", _verify_script()], cwd=tmp_path,
        capture_output=True, text=True, check=False,
        env={**env, "TAG": "v0.6.6", "GITHUB_SHA": sha, "RUNNER_TEMP": str(runner)})


@pytest.mark.skipif(not shutil.which("git"), reason="needs git")
@pytest.mark.parametrize("tamper", [False, True])
def test_i6g2_3_verify_step_accepts_a_clean_build_and_stops_a_changed_zip(tmp_path, tamper):
    res = run_toy_verify(tmp_path, tamper)
    if tamper:
        assert res.returncode != 0 and "differs from a clean rebuild" in res.stderr
    else:
        assert res.returncode == 0, res.stderr
