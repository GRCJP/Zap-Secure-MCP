"""Round 6g2 (2026-12-09): approved SECURITY.md values and MIT licence (documentation only)."""
import ipaddress
import re
import sys
from pathlib import Path

import pytest
import tomllib

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import public_terms  # noqa: E402

SEC = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
LINK = "https://github.com/GRCJP/Zap-Secure-MCP/security/advisories/new"


def test_security_reporting_is_github_private_reporting_only():
    assert LINK in SEC
    assert "only reporting channel" in SEC
    assert "Other contact" not in SEC
    assert not re.search(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+\.[A-Za-z.]{2,}", SEC)  # no address
    assert "mailto:" not in SEC.lower() and "email" not in SEC.lower()


def test_security_response_times():
    assert "- **Acknowledgement:** within 5 business days." in SEC
    assert "- **First assessment:** within 10 business days." in SEC


def test_security_has_no_open_markers_or_maintainer_checklist():
    for word in ("TO CONFIRM", "placeholder", "TODO", "TBD", "MAINTAINER CHECKLIST", "<!--"):
        assert word.lower() not in SEC.lower(), word


def test_security_makes_no_branch_or_tag_protection_claim():
    low = SEC.lower()
    assert "repository protections" not in low
    for claim in ("is protected", "are protected", "branch protection", "tags are signed"):
        assert claim not in low, claim


def test_readme_security_item_mentions_no_markers():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    item = next(ln for ln in readme.splitlines() if ln.startswith("- `SECURITY.md`:"))
    assert "TO CONFIRM" not in item and "placeholder" not in item.lower()
    assert "5 business days" in item and "10 business days" in item


def test_licence_is_mit_with_licence_file():
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert data["project"]["license"] == "MIT"
    lic = (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert lic.startswith("MIT License\n") and "Copyright (c) 2026 Jonathan Perez" in lic
    assert "Permission is hereby granted, free of charge" in lic


def _shipped_files():
    """Round 6g4 (Sentinel I-6g3-2): the files the public tree carries, from the same list
    tools/public_terms.py uses: generated folders (build/, dist/, venvs, .tox,
    node_modules, egg-info) are skipped at the repository ROOT only, so a nested folder
    with one of those names is still checked, and internal-only paths are left out."""
    return public_terms.public_files(ROOT)


def test_no_proprietary_statement_in_shipped_files():
    needle = "Propri" + "etary - State of"   # split so this file does not match itself
    for p in _shipped_files():
        if p.suffix in (".pyc", ".zip"):
            continue
        text = p.read_bytes().decode("utf-8", errors="replace")
        assert needle not in text, p
        assert "internal use" + " only" not in text.lower(), p


def test_round6g2_text_has_no_em_dash():
    for doc in ("SECURITY.md", "README.md", "CHANGELOG.md"):
        p = ROOT / doc
        if p.exists():
            assert "\u2014" not in p.read_text(encoding="utf-8"), doc


# ============================================================================================
# Round 6g2 code fixes (Sentinel's round-6g report): R6g-L1, R6g-L2, I-6g-1.
import os  # noqa: E402
import random  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402

from zap_mcp.policy import MAX_BODY_SCAN, zap_indicator_regex  # noqa: E402
from zap_mcp.regexlint import regex_problem  # noqa: E402

KINDS = ("url", "exclusion", "body")
_JAVA = os.environ.get("ZAP_MCP_JAVA") or shutil.which("java")
_T = "cdefghijklmnopqrstuvwxyz0123456789CDEFGHIJ"


def _alt_lookaheads(n, w):
    return "(?:" + "|".join(f"(?=[ab]{{{w}}}{_T[i]})" for i in range(n)) + ")"


_ALT8 = "(?:" + "|".join(f"(?=(?:[{x}]{{100}}){{100}}{c})"
                         for c in "!#%&" for x in ("ab", "ba")) + ")"

# ---------------------------------------- R6g-L1: lookaround widths count towards the cap
R6G_L1_REFUSED = [
    r"(?=(?:[ab]{100}){100}!)",                    # Sentinel: 2 s per 64 KB indicator
    r"(?<=(?:[ab]{100}){100})!",
    r"(?!(?:[ab]{100}){100}!)x",
    r"(?=(?:[ab]{100}){10})(?=(?:[ab]{100}){10})x",  # two lookarounds add up
    _ALT8,                                         # Sentinel: 12 s (8) / 56 s (40 alternatives)
]


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("pattern", R6G_L1_REFUSED)
def test_r6g_l1_lookaround_width_counts(pattern, kind):
    problem = regex_problem(pattern, kind)
    assert problem is not None and "1024 characters" in problem, (pattern, kind, problem)


def test_r6g_l1_login_indicator_alternatives_add_up():
    wide = _alt_lookaheads(40, 25)                 # 40 x 26 characters > 1,024
    assert "1024 characters" in (regex_problem(wide, "body") or "")
    assert regex_problem(wide, "url") is None      # URLs: 2 KB cap, alternatives take the max
    assert regex_problem(_alt_lookaheads(38, 25), "body") is None
    assert regex_problem("(?:Sign out|Log out|Logout|My account)", "body") is None


R6G_L1_ACCEPTED = [r"(?=(?:[ab]{100}){10})x", r"(?<=(?:[ab]{100}){10})!",
                   r"(?=(?:[ab]{100}){5})(?=(?:[ab]{100}){5})x", _alt_lookaheads(10, 100),
                   _alt_lookaheads(38, 25)]


@pytest.mark.skipif(not _JAVA, reason="needs a JDK (ZAP_MCP_JAVA)")
def test_r6g_l1_accepted_lookaround_indicators_are_fast_in_java(tmp_path):
    """Every accepted lookaround form runs as a login indicator on a 64 KB body in under
    1.5 s (best of three) with java.util.regex on a 512 KB thread stack, no overflow."""
    for p in R6G_L1_ACCEPTED:
        assert regex_problem(p, "body") is None, p
    rnd = random.Random(62)
    body = "".join(rnd.choice("ab") for _ in range(MAX_BODY_SCAN))
    (tmp_path / "pats.txt").write_text(
        "\n".join(zap_indicator_regex(p) for p in R6G_L1_ACCEPTED) + "\n", encoding="utf-8")
    (tmp_path / "in.txt").write_text(body + "\n", encoding="utf-8")
    out = subprocess.run(  # noqa: S603  # nosec B603 - fixed argv
        [_JAVA, "-Xmx512m", str(ROOT / "tests" / "java" / "Stack6g.java"),
         str(tmp_path / "pats.txt"), str(tmp_path / "in.txt"), "512"],
        capture_output=True, timeout=600, check=True).stdout.decode()
    times = [float(x.split("\t")[1]) for x in out.splitlines() if x.startswith("T\t")]
    assert "SO\t" not in out and len(times) == len(R6G_L1_ACCEPTED), out
    assert max(times) < 1.5, times


# ---------------------------------------- R6g-L2: the dead-pattern check looks past x?
R6G_L2_DEAD = [
    (r"(?i)/api/.*+x?delete", "/api/users/1/delete"),        # Sentinel's deny_paths form
    (r"(?i)/api/.*+x?regenerate", "/api/keys/regenerate"),
    (r"(?i)/api/.*+(?:x)?regenerate", "/api/keys/regenerate"),
    (r"(?i)/api/.*+x{0,1}delete", "/api/users/1/delete"),
    (r"(?i)/api/.{0,99}+x?delete", "/api/users/1/delete"),
    (r"(?i)/admin/.*+x?logout", "/admin/x/logout"),          # Sentinel's exclusion form
    (r"(?i)/api/.*+x?y?delete", "/api/users/1/delete"),
]


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize(("pattern", "sample"), R6G_L2_DEAD)
def test_r6g_l2_dead_after_optional_item_refused(pattern, sample, kind):
    assert re.search(pattern, sample) is None             # really never matches
    problem = regex_problem(pattern, kind)
    assert problem is not None and ("never matches" in problem or "possessive" in problem), \
        (pattern, kind, problem)


@pytest.mark.parametrize("pattern", [r"a++b?c", r"(?i)/api/.*+x?$", r"(?i)/api/[a-z]++-?/delete",
                                     r"^/api/(?>[0-9]+)x?/delete"])
def test_r6g_l2_possessive_then_optional_that_can_match_still_accepted(pattern):
    assert regex_problem(pattern, "url") is None, pattern


def test_r6g_l2_dead_optional_item_is_refused_like_a_dead_alternative():
    # x? after [a-z]++ can never match an x, the same as (?:x|), which round 6g refuses.
    assert regex_problem(r"(?i)/api/[a-z]++(?:x|)/delete", "url") is not None
    assert regex_problem(r"(?i)/api/[a-z]++x?/delete", "url") is not None


# ---------------------------------------- I-6g-1: venv allow-list anchored to the root
def test_i6g1_gitleaks_venv_allowlist_is_anchored_to_the_root():
    gl = tomllib.loads((ROOT / ".gitleaks.toml").read_text(encoding="utf-8"))
    paths = gl["allowlist"]["paths"]
    venv_rx = [rx for rx in paths if "venv" in rx]
    assert venv_rx and all(rx.startswith("^") for rx in venv_rx), venv_rx
    for p in (".venv/bin/activate", "venv/lib/a.py", ".venv-semgrep/lib/x.py", "./.venv/x"):
        assert any(re.search(rx, p) for rx in venv_rx), p
    for p in ("src/venv_helpers/conf.py", "src/.venv-x/a.py", "zap_mcp/venv.py", "venv.py"):
        assert not any(re.search(rx, p) for rx in paths), p


@pytest.mark.skipif(not shutil.which("gitleaks"), reason="needs gitleaks on PATH")
def test_i6g1_gitleaks_scans_src_venv_helpers(tmp_path):
    shutil.copy(ROOT / ".gitleaks.toml", tmp_path / ".gitleaks.toml")
    # assembled at run time (no folded constant in the .pyc): a made-up key, not a real one
    fake = "aws_access_key_id = " + "".join(["AKIA", "Q3EGRIZHN6FBTX7Y"])
    (tmp_path / "src" / "venv_helpers").mkdir(parents=True)
    (tmp_path / "src" / "venv_helpers" / "conf.py").write_text(fake + "\n")
    report = tmp_path / "r.json"
    res = subprocess.run(  # noqa: S603  # nosec B603 - fixed argv
        [shutil.which("gitleaks") or "gitleaks", "dir", ".", "--no-banner", "--redact",
         "--config", ".gitleaks.toml", "--report-format", "json", "--report-path", str(report)],
        capture_output=True, timeout=120, check=False, cwd=tmp_path)
    assert res.returncode != 0
    assert "src/venv_helpers/conf.py" in report.read_text(encoding="utf-8")


# ---------------------------------------- I-6f-7: attestation in its own least-privilege job
def _jobs(text):
    body = text.split("\njobs:\n", 1)[1]
    parts = re.split(r"\n  (\w[\w-]*):\n", "\n" + body)
    return dict(zip(parts[1::2], parts[2::2], strict=True))


def test_i6f7_attestation_runs_in_its_own_job_with_least_privilege():
    text = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert "permissions: {}" in text
    jobs = _jobs(text)
    # Round 6g3 (I-6g2-3): a read-only verify job sits between build and attest.
    assert list(jobs) == ["build", "verify", "attest", "publish"], list(jobs)
    build, attest, publish = jobs["build"], jobs["attest"], jobs["publish"]
    # build: read-only, runs the tests, uploads the files
    assert "contents: read" in build
    for perm in ("id-token", "attestations", "contents: write", "write"):
        assert perm not in build.split("steps:")[0], perm
    assert "actions/upload-artifact@" in build and "attest-build-provenance" not in build
    # attest: only id-token and attestations write, no checkout, re-checks the sums
    perms = attest.split("permissions:")[1].split("steps:")[0]
    granted = re.findall(r"^\s+([\w-]+):\s*(\w+)", perms, re.M)
    assert sorted(granted) == [("attestations", "write"), ("id-token", "write")], granted
    assert "needs: [build, verify]" in attest and "actions/checkout" not in attest
    assert "actions/download-artifact@" in attest and "sha256sum -c SHA256SUMS" in attest
    assert "actions/attest-build-provenance@" in attest
    # publish: contents write only, after the attestation
    assert "needs: [build, verify, attest]" in publish
    assert "contents: write" in publish and "id-token" not in publish
    assert "attestations" not in publish
    for ref in re.findall(r"uses:\s*(\S+)", text):
        assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", ref), ref


# ---------------------------------------- Sample-URL check: no real target in samples
_URL_HOST = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://(?:[^/\s@\"'`<>]*@)?([A-Za-z0-9\u0400-\u04ff._-]+)")
# Round 6g3 (Sentinel I-6g2-2): bare names also count after "*." or "." and with the
# private-use endings local/internal/lan/corp/intranet; a name followed by another label
# (config.local.json) is a file name, not a host. Round 6g4 (I-6g3-2): common country and
# generic endings too (ca, uk, au, de, fr, nz, ie, biz, dev, cloud, ai, co; not
# info or app, which are Python attribute names such as logging.info and self.app).
_BARE_HOST = re.compile(r"(?<![\w@-])((?:[A-Za-z0-9-]+\.)+"
                        r"(?:gov|us|com|net|org|io|edu|mil|local|internal|lan|corp|intranet"
                        r"|ca|uk|au|de|fr|nz|ie|biz|dev|cloud|ai|co))"
                        r"(?![\w-]|\.[A-Za-z0-9])", re.I)
# Round 6g4 (I-6g3-2): IPv4 literals anywhere on a line; a globally routable one fails.
_IPV4 = re.compile(r"(?<![\w.])((?:[0-9]{1,3}\.){3}[0-9]{1,3})(?![\w.])")
# RFC 2606 / 6761 only. Round 6g3 (I-6g2-2): ".local" is gone (mDNS, and real AD domains).
_RESERVED_TLDS = (".example", ".invalid", ".test", ".localhost")
_RESERVED_DOMAINS = ("example.com", "example.net", "example.org")
# Links and XML namespaces that are never scan targets (documentation, schema, IdP issuer).
_REFERENCE_HOSTS = {"github.com", "raw.githubusercontent.com", "www.zaproxy.org", "owasp.org",
                    "login.microsoftonline.com", "www.w3.org", "schemas.xmlsoap.org",
                    "tempuri.org"}
_NOT_HOSTS = {"asp.net", "java.net", "sun.net"}   # framework and Java property names in prose
# Round 6g4 (I-6g3-2): the ONLY names and addresses a listed line may carry: each is a fixture
# a test feeds to a refusal (or a documented example of one), named literally here. A host
# that is not in this set cannot be allow-listed, however it is spelled.
_FIXTURE_HOSTS = {
    "127.0.0.1.nip.io",                 # a public wildcard-DNS name for loopback (refused)
    "h.gov",                            # an invalid denied-suffix input ("md h.gov")
    "corp.local", "fs.corp.local", "file01.corp.local", "staging.corpnet.local",
    "proxy.corp", "tproxy.corp",        # test_round6c: a proxy that is not ZAP ("\tproxy")
    "8.8.8.0", "224.0.0.0",             # public and multicast ranges a lab range must refuse
}
_LINE_ALLOW = [
    ('DEPLOYMENT.md',
     '"lab_denied_suffixes": ["court',
     ('corp.local',)),
    ('README.md',
     '- **System policy (both profil',
     ('corp.local',)),
    ('tests/test_round5c_sentinel5b.py',
     '@pytest.mark.parametrize("host", ["127.0',
     ('127.0.0.1.nip.io',)),
    ('tests/test_round5c_sentinel5b.py',
     'assert not config_mod.is_loopb',
     ('127.0.0.1.nip.io',)),
    ('tests/test_round5d_sentinel5c.py',
     '({"lab_test_ranges": ["8.8.8.0',
     ('8.8.8.0',)),
    ('tests/test_round5e_sentinel5d.py',
     '"staging.corpnet.local", "myco',
     ('staging.corpnet.local',)),
    ('tests/test_round5e_sentinel5d.py',
     '"100.64.0.0/24", "224.0.0.0/24',
     ('224.0.0.0', '8.8.8.0')),
    ('tests/test_round5f_sentinel5e.py',
     '("file01.corp.local", True), (',
     ('file01.corp.local',)),
    ('tests/test_round5f_sentinel5e.py',
     'rec = ["courts.example", "lott',
     ('corp.local',)),
    ('tests/test_round5g_sentinel5f.py',
     '@pytest.mark.parametrize("entry", ["*.co',
     ('corp.local',)),
    ('tests/test_round5g_sentinel5f.py',
     '"   ", "corp..local", "*.", ".',
     ('h.gov',)),
    ('tests/test_round5g_sentinel5f.py',
     '"*.corp.local.*"])',
     ('corp.local',)),
    ('tests/test_round5g_sentinel5f.py',
     'install_system_policy(tmp_path, monkeypatch, [STAGING], lab_denied_suffixes="cor',
     ('corp.local',)),
    ('tests/test_round5g_sentinel5f.py',
     '(["courts.example"], "app.cour',
     ('corp.local', 'fs.corp.local')),
    ('tests/test_round5g_sentinel5f.py',
     '(["corp.local."], "corp.local"',
     ('corp.local',)),
    ('tests/test_round5g_sentinel5f.py',
     'rec = ["courts.example", "lott',
     ('corp.local',)),
    ('tests/test_round6c.py',
     '("proxy.corp\\t8080\\tproxy.corp',
     ('proxy.corp', 'tproxy.corp')),
    ('zap_mcp/config.py',
     'suffix (``courts.example``, ``',
     ('corp.local',)),
    ('zap_mcp/config.py',
     'one label anywhere (``*.corp.*',
     ('corp.local',)),
    ('zap_mcp/config.py',
     '"suffix such as \\"courts.examp',
     ('corp.local',)),
    ('zap_mcp/config.py',
     '``corp.local``), or (round 5f)',
     ('corp.local',)),
]
# Public intentionally vulnerable demo sites: never a recommended target (assembled so this
# file does not list them literally).
_BANNED = ["testphp." + "vulnweb.com", "demo." + "testfire.net",
           "juice-shop." + "herokuapp.com", "zero." + "webappsecurity.com",
           "www." + "hackthissite.org", "google-gruyere." + "appspot.com"]


def _scan_files():
    """(path, text) of every shipped text file. Round 6g4 (I-6g3-2): a file that is not
    UTF-8 fails the check instead of being skipped (a UTF-16 sample could hide a host)."""
    for p in _shipped_files():
        if p.suffix in (".lock", ".zip"):
            continue
        rel = p.relative_to(ROOT).as_posix()
        try:
            yield rel, p.read_bytes().decode("utf-8")
        except UnicodeDecodeError:
            raise AssertionError(
                f"{rel} is not UTF-8 text; the sample check cannot read it") from None


def _ip_ok(text):
    try:
        ip = ipaddress.ip_address(text.strip("[]"))
    except ValueError:
        return True                                   # not an address (a version number)
    return not ip.is_global


def _host_ok(host):
    h = host.lower().rstrip(".")
    if re.fullmatch(r"[0-9.]+|\[?[0-9a-f:]+\]?", h):
        return _ip_ok(h)                              # IP literal: only non-global ones
    if "." not in h or re.fullmatch(r"0x[0-9a-f.]+", h):
        return True                                   # single label or hex loopback spelling
    if h.endswith(_RESERVED_TLDS) or h == "localhost":
        return True
    if any(h == d or h.endswith("." + d) for d in _RESERVED_DOMAINS):
        return True
    return h in _REFERENCE_HOSTS or h in _NOT_HOSTS


def _line_hosts(line):
    hosts = {m.group(1) for m in _URL_HOST.finditer(line)}
    hosts |= {m.group(1) for m in _BARE_HOST.finditer(line)}
    hosts |= {m.group(1) for m in _IPV4.finditer(line)}
    return {h.lower().rstrip(".") for h in hosts if not _host_ok(h)}


def _check(files):
    allow = {}
    for rel, start, hosts in _LINE_ALLOW:
        allow.setdefault(rel, []).append((start, set(hosts)))
    bad, used = [], set()
    for rel, text in files:
        if rel == "tests/test_round6g2.py":             # this file lists the fixtures above
            continue
        for n, line in enumerate(text.splitlines(), 1):
            found = _line_hosts(line)
            if not found:
                continue
            entry = next(((st, hs) for st, hs in allow.get(rel, []) if line.strip().startswith(st)),
                         None)
            if entry is None or found - entry[1]:
                bad.append((f"{rel}:{n}", sorted(found - (entry[1] if entry else set()))))
                continue
            used.add((rel, entry[0]))
            assert entry[1] <= found, (f"{rel}:{n}", "stale hosts", sorted(entry[1] - found))
    return bad, used


def test_sample_urls_use_only_loopback_or_reserved_names():
    bad, used = _check(_scan_files())
    assert not bad, bad[:20]
    stale = [(rel, st) for rel, st, _ in _LINE_ALLOW if (rel, st) not in used]
    assert not stale, stale


def test_line_allowlist_is_strict():
    seen = set()
    for rel, start, hosts in _LINE_ALLOW:
        assert (rel, start) not in seen, (rel, start)
        seen.add((rel, start))
        assert hosts and set(hosts) <= _FIXTURE_HOSTS, (rel, start, hosts)
        lines = [ln for ln in (ROOT / rel).read_text(encoding="utf-8").splitlines()
                 if ln.strip().startswith(start)]
        assert len(lines) == 1, (rel, start, len(lines))
    used = {h for _, _, hosts in _LINE_ALLOW for h in hosts}
    assert used == _FIXTURE_HOSTS, sorted(_FIXTURE_HOSTS - used)    # no unused fixture
    # a host under a refused suffix that is not a listed fixture still fails
    assert _line_hosts('"allowed_hosts": ["staging.' + 'agency.gov"]') == {"staging.agency.gov"}
    assert _line_hosts("fs.agency" + ".local and dc01.corp" + ".local") == {
        "fs.agency.local", "dc01.corp.local"}
    assert _line_hosts("`config.local.json`") == set()


def test_checker_flags_global_ips_other_endings_and_nested_generated_folders(tmp_path):
    """Round 6g4 (Sentinel I-6g3-2): Sherlock's injections are caught now."""
    assert _line_hosts('"zap_url": "https://' + '8.8.4.4:8080"') == {"8.8.4.4"}
    assert _line_hosts("portal.agency" + ".ca and staging.agency.co" + ".uk") == {
        "portal.agency.ca", "staging.agency.co.uk"}
    assert _line_hosts("http://127.0.0.1:8080 and 10.0.0.5 and 192.168.1.1") == set()
    # a nested build/ or venv folder is scanned; only the root one is generated output
    for sub in ("deploy/build", "zap_mcp/venvtools", "src/.tox"):
        (tmp_path / sub).mkdir(parents=True)
        (tmp_path / sub / "x.md").write_text("see https://staging.agency" + ".gov/\n")
    (tmp_path / "build").mkdir()
    (tmp_path / "build" / "x.md").write_text("see https://staging.agency" + ".gov/\n")
    rels = sorted(p.relative_to(tmp_path).as_posix() for p in public_terms.public_files(tmp_path))
    assert rels == ["deploy/build/x.md", "src/.tox/x.md", "zap_mcp/venvtools/x.md"], rels


def test_checker_fails_on_a_file_that_is_not_utf8(tmp_path, monkeypatch):
    (tmp_path / "README.md").write_bytes("see https://staging.agency.gov/".encode("utf-16"))
    monkeypatch.setattr(sys.modules[__name__], "ROOT", tmp_path)
    with pytest.raises(AssertionError, match="not UTF-8"):
        list(_scan_files())


def test_no_public_vulnerable_demo_site_anywhere():
    for rel, text in _scan_files():
        if rel == "tests/test_round6g2.py":
            continue
        low = text.lower()
        for host in _BANNED:
            assert host not in low, (rel, host)


def test_sample_configs_and_setup_defaults_name_only_reserved_hosts():
    import json

    from zap_mcp import setup as setup_mod
    assert _host_ok(setup_mod.DEFAULT_HOST), setup_mod.DEFAULT_HOST
    for name in ("config.example.json", "config.local.example.json", "config.server.example.json"):
        p = ROOT / name
        if not p.exists():
            continue
        cfg = json.loads(p.read_text(encoding="utf-8"))
        for h in cfg.get("allowed_hosts", []):
            assert _host_ok(h), (name, h)
        for m in _URL_HOST.finditer(p.read_text(encoding="utf-8")):
            assert _host_ok(m.group(1)), (name, m.group(1))


# The negative cases are assembled ("agency" + ".gov") so this file never names a real
# government host literally.
@pytest.mark.parametrize(("host", "ok"), [
    ("127.0.0.1", True), ("localhost", True), ("staging.example.com", True), ("x.invalid", True),
    ("juice.lab.test", True), ("idp.localhost", True), ("10.1.2.3", True), ("[::1]", True),
    ("testphp." + "vulnweb.com", False), ("staging.agency" + ".gov", False),
    ("zap.internal", False), ("scanme.nmap.org", False), ("8.8.4.4", False),
    ("fs.agency" + ".local", False), ("dc01.corp" + ".local", False), ("files.lan", False),
    ("portal.agency" + ".ca", False),
])
def test_sample_url_check_itself(host, ok):
    assert _host_ok(host) is ok
