"""Docs-vs-code gate (F-5): fail if the documents drift from the tree.

Round 6g4: the public documents (README.md, DEPLOYMENT.md, THREAT-MODEL.md, SECURITY.md,
CHANGELOG.md) are checked here. An internal review package adds its own review and approval
documents and checks them in internal/check_internal_docs.py, which this script runs when it
is present (the public tree has no internal/ folder). The numbered list below is the
history of the gates; items on internal documents now live in that file.

Checks:
1. The test count pytest collects equals every "<!-- test-count: N -->" marker in
   README.md (and the internal documents).
2. Every top-level key in config.example.json / config.local.example.json /
   config.server.example.json is documented in README.md.
3. Every tool registered by the server appears in README.md and THREAT-MODEL.md.
4. REVIEW.md has "Round 5g" to "Round 5b", "Round 5" and "Round 4" sections
   and no stale "91 passed" claim at the top.
5. Required documents exist.
6. No document claims scans are "GET only" (Sentinel H-1): the accurate claim is
   "only GET/HEAD/OPTIONS leave ZAP, enforced by the request guard".
7. The pyproject version appears in SUBMISSION-CHECKLIST.md.
8. Round 5b: every doc explains the evidence mode (`evidence_mode` / "summary").
9. Round 5c: README.md and DEPLOYMENT.md document the admin lab test-host keys
   (`lab_test_hosts`, `lab_test_ranges`; Sentinel R5b-H1) and SUBMISSION-CHECKLIST.md
   lists the decoder-specific encodings for the C-8 sign-off (R5b-L6).
10. Round 5d: README.md documents `dev_no_system_policy` and SUBMISSION-CHECKLIST.md and
    DEPLOYMENT.md state the mandatory-policy condition for managed devices (R5c-M1/L1).
11. Round 5e: README.md and DEPLOYMENT.md document `lab_denied_suffixes` (R5d-L1) and the
    Windows Known Folder API path (R5d-M1); README.md states the POSIX ACL limit (info).
12. Round 5f: README.md and DEPLOYMENT.md document `allow_behind_tls_proxy` (R5e-L1) and no
    document still offers the round-5e OAuth no-policy exception as current.
13. Round 5g: README.md documents the numeric `bind_address` (R5f-L1).
14. Round 6: the round-6 tools are documented, the internal write-scanning document names
    the four approval items (owner sign-off, test account, maintenance window, backups),
    and CHANGELOG.md exists.
15. Round 6b: REVIEW.md has a "Round 6b" section; README.md documents the login metering
    keys (`max_login_rps`, `max_logins`) and that API definitions with external references
    are refused; the internal write-scanning document carries conditions N1 to N9.
16. Round 6c: REVIEW.md has a "Round 6c" section; README.md describes the structural URI
    deny; the internal write-scanning document and DEPLOYMENT.md make the JVM proxy
    properties mandatory
    (N10, N1b); no document still claims that "any external reference" is refused (the
    round-6b overclaim Sentinel falsified) outside the Round 6b history.
17. Round 6d: REVIEW.md has a "Round 6d" section; README.md documents the ReDoS lint
    and the bounded definition check; DEPLOYMENT.md tells operators that ZAP writes its
    API key to its own logs (Sentinel I-6c-8) and carries N11 and N12.
18. Round 6e: REVIEW.md has a "Round 6e" section and its current state names 0.6.4;
    README.md documents the guard swap (R6d-M1) and the URL length cap (`url_length`,
    R6d-L1/L2); DEPLOYMENT.md carries the I-6d-1 MAX_URIS note and the Dockerfile build
    lock; deploy/Dockerfile installs requirements-build.lock with --require-hashes.
19. Round 6f: SECURITY.md names the current version and GitHub private vulnerability
    reporting; the GitHub workflows live in .github/workflows/ (security.yml, release.yml
    with attest-build-provenance); both Dockerfile FROM lines are pinned by digest;
    README.md says zap-mcp is not on PyPI, states the tool count, and no longer recommends
    .{0,200}; THREAT-MODEL.md states the residual-risk count; REVIEW.md names 0.6.5.
20. Round 6g: REVIEW.md names 0.6.6; the security workflows create no tool venv inside the
    checkout (R6f-L3); README.md installs the build tools from requirements-build.lock and
    zap-mcp with --no-build-isolation (I-6f-3).
"""
from __future__ import annotations

import json
import re

# Bandit B404/B603: subprocess runs only this repo's pytest with a fixed argv, no shell.
import subprocess  # nosec B404
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCS = ["README.md", "DEPLOYMENT.md", "THREAT-MODEL.md"]
INTERNAL = ROOT / "internal" / "check_internal_docs.py"     # internal package only
TOOLS = ["zap_status", "setup_context", "start_spider", "scan_status", "start_active_scan",
         "stop_active_scan", "get_alerts", "export_report",
         # round 6
         "scan_capabilities", "setup_auth", "import_api_definition", "queue_scan",
         "job_status", "list_jobs", "cancel_job", "save_baseline", "diff_baseline"]


def main() -> int:
    errors: list[str] = []
    for d in DOCS:
        if not (ROOT / d).exists():
            errors.append(f"missing {d}")
    out = subprocess.run(  # nosec B603
        [sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider"],
        cwd=ROOT, capture_output=True, text=True, check=False)
    m = re.search(r"(\d+) tests? collected", out.stdout)
    collected = int(m.group(1)) if m else -1
    for d in ("README.md",):
        p = ROOT / d
        text = p.read_text(encoding="utf-8")
        marks = [int(x) for x in re.findall(r"<!-- test-count: (\d+) -->", text)]
        if not marks:
            errors.append(f"{d}: no <!-- test-count: N --> marker")
        for n in marks:
            if n != collected:
                errors.append(f"{d}: says {n} tests, pytest collects {collected}")
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    for cfg in ("config.example.json", "config.local.example.json",
                "config.server.example.json"):
        for key in json.loads((ROOT / cfg).read_text()).keys():
            if key.startswith("_"):
                continue
            if f"`{key}`" not in readme:
                errors.append(f"README.md does not document config key `{key}` ({cfg})")
    tm = (ROOT / "THREAT-MODEL.md").read_text(encoding="utf-8") if (
        ROOT / "THREAT-MODEL.md").exists() else ""
    for t in TOOLS:
        if f"`{t}`" not in readme:
            errors.append(f"README.md does not mention tool `{t}`")
        if t not in tm:
            errors.append(f"THREAT-MODEL.md does not mention tool {t}")
    # A quoted "GET only" (citing the old claim) is allowed; "only GET/HEAD/OPTIONS" is the
    # accurate claim and is allowed too.
    get_only = re.compile(r'(?<!")\bGET[- ]only\b|\bonly (sends? )?GET\b(?!/)|'
                          r"\bsends? only GET\b(?!/)")
    for d in DOCS:
        p = ROOT / d
        if p.exists():
            for i, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
                if get_only.search(line):
                    errors.append(f"{d}:{i}: unqualified 'GET only' claim (H-1)")
    for d in DOCS:
        p = ROOT / d
        if p.exists():
            t = p.read_text(encoding="utf-8")
            if "summary" not in t.lower() or ("evidence_mode" not in t and
                                              "evidence mode" not in t.lower()):
                errors.append(f"{d}: does not describe the evidence mode (round 5b)")
    for d in ("README.md", "DEPLOYMENT.md"):
        p = ROOT / d
        t = p.read_text(encoding="utf-8") if p.exists() else ""
        for key in ("lab_test_hosts", "lab_test_ranges"):
            if f"`{key}`" not in t:
                errors.append(f"{d} does not document system-policy key `{key}` (R5b-H1)")
    if "`dev_no_system_policy`" not in readme:
        errors.append("README.md does not document `dev_no_system_policy` (R5c-L1)")
    dep = (ROOT / "DEPLOYMENT.md").read_text(encoding="utf-8") if (
        ROOT / "DEPLOYMENT.md").exists() else ""
    for d, t in (("DEPLOYMENT.md", dep),):
        if "mandatory on" not in t or "managed device" not in t:
            errors.append(f"{d} does not state the mandatory system policy condition (R5c-L1)")
    for d, t in (("README.md", readme), ("DEPLOYMENT.md", dep)):
        if "`lab_denied_suffixes`" not in t:
            errors.append(f"{d} does not document `lab_denied_suffixes` (R5d-L1)")
        if "Known Folder" not in t:
            errors.append(f"{d} does not name the Windows Known Folder API path (R5d-M1)")
    for d, t in (("README.md", readme), ("DEPLOYMENT.md", dep)):
        if "`allow_behind_tls_proxy`" not in t and '"allow_behind_tls_proxy"' not in t:
            errors.append(f"{d} does not document `allow_behind_tls_proxy` (R5e-L1)")
    stale = re.compile(r"(server profile may run without it|Exceptions: the server profile "
                       r"with OAuth)", re.I)
    for d in ("README.md", "DEPLOYMENT.md", "THREAT-MODEL.md"):
        p = ROOT / d
        if p.exists() and stale.search(p.read_text(encoding="utf-8")):
            errors.append(f"{d} still offers the OAuth no-policy exception (R5e-L1)")
    if "`bind_address`" not in readme:
        errors.append("README.md does not document the numeric `bind_address` (R5f-L1)")
    if "POSIX ACL" not in readme:
        errors.append("README.md does not state the POSIX ACL limit (round 5d info)")
    if not (ROOT / "CHANGELOG.md").exists():
        errors.append("missing CHANGELOG.md (round 6)")
    for key in ("lab_write_scanning", "lab_auth_profiles", "allow_lab_capabilities"):
        if f"`{key}`" not in readme:
            errors.append(f"README.md does not document round-6 key `{key}`")
    for key in ("max_login_rps", "max_logins"):
        if f"`{key}`" not in readme:
            errors.append(f"README.md does not document round-6b key `{key}`")
    if "external reference" not in readme:
        errors.append("README.md does not say definitions with external references are "
                      "refused (round 6b, R6-M1)")
    if "structural" not in readme.lower():
        errors.append("README.md does not describe the structural URI deny (round 6c)")
    dep = (ROOT / "DEPLOYMENT.md").read_text(encoding="utf-8") if (
        ROOT / "DEPLOYMENT.md").exists() else ""
    for doc, text in (("DEPLOYMENT.md", dep),):
        if "N10" not in text or "-Dhttp.proxyHost" not in text:
            errors.append(f"{doc} does not make the JVM proxy properties mandatory (N10)")
    for name in ("README.md", "DEPLOYMENT.md", "THREAT-MODEL.md"):
        f = ROOT / name
        if f.exists() and re.search(r"(?i)refuses? any definition with an external reference",
                                    f.read_text(encoding="utf-8")):
            errors.append(f"{name} still claims every external reference is refused (round "
                          "6b overclaim; the round 6c structural deny replaces it)")
    if "ReDoS" not in readme or "time budget" not in readme:
        errors.append("README.md does not document the ReDoS lint and the bounded "
                      "definition check (round 6d)")
    if "api.key" not in dep or "log" not in dep or "N11" not in dep or "N12" not in dep:
        errors.append("DEPLOYMENT.md does not carry the ZAP-log API key guidance (I-6c-8) "
                      "and N11/N12 (round 6d)")
    # Round 6e (gate 18)
    if "R6d-M1" not in readme or "url_length" not in readme or ".next" not in readme:
        errors.append("README.md does not document the guard swap (R6d-M1) and the URL "
                      "length cap (round 6e)")
    if "I-6d-1" not in dep or "requirements-build.lock" not in dep:
        errors.append("DEPLOYMENT.md does not carry the I-6d-1 note and the build lock "
                      "(round 6e)")
    dockerfile = ROOT / "deploy" / "Dockerfile"
    dtext = dockerfile.read_text(encoding="utf-8") if dockerfile.exists() else ""
    if "--require-hashes --no-deps -r requirements-build.lock" not in dtext:
        errors.append("deploy/Dockerfile does not install the hash-pinned build backend "
                      "(round 6e)")
    # Round 6g (gate 20)
    for wfname in (".github/workflows/security.yml", "ci/gitlab-ci-security.yml"):
        wft = (ROOT / wfname).read_text(encoding="utf-8") if (ROOT / wfname).exists() else ""
        if "venv .venv" in wft or ".venv-semgrep/bin" in wft:
            errors.append(f"{wfname} creates a tool venv inside the checkout (round 6g, R6f-L3)")
    if "-r requirements-build.lock" not in readme or "--no-build-isolation -e ." not in readme:
        errors.append("README.md install is not fully hash-checked (round 6g, I-6f-3)")
    ver = re.search(r'^version = "([^"]+)"', (ROOT / "pyproject.toml").read_text(), re.M)
    # Round 6f (gate 19)
    sec = ROOT / "SECURITY.md"
    stext = sec.read_text(encoding="utf-8") if sec.exists() else ""
    if ver and (f"| {ver.group(1)} | Yes |" not in stext
                or "private vulnerability reporting" not in stext.lower()):
        errors.append("SECURITY.md is missing or does not name the supported version and "
                      "GitHub private vulnerability reporting (round 6f)")
    wf = ROOT / ".github" / "workflows"
    rel = (wf / "release.yml").read_text(encoding="utf-8") if (wf / "release.yml").exists() else ""
    if not (wf / "security.yml").exists() or "actions/attest-build-provenance@" not in rel \
            or (ROOT / "ci" / "github-actions-security.yml").exists():
        errors.append("GitHub workflows are not in .github/workflows/ with build provenance "
                      "(round 6f)")
    froms = re.findall(r"^FROM\s+(\S+)", dtext, re.M)
    if len(froms) != 2 or not all("@sha256:" in f for f in froms):
        errors.append("deploy/Dockerfile FROM lines are not pinned by digest (round 6f)")
    if "not published on PyPI" not in readme or ".{0,200}" in readme or \
            f"exactly **{len(TOOLS)} MCP tools**" not in readme:
        errors.append("README.md: PyPI statement, tool count or regex advice is wrong "
                      "(round 6f)")
    tm = (ROOT / "THREAT-MODEL.md").read_text(encoding="utf-8")
    nres = len(re.findall(r"^\d+\. \*\*", tm, re.M))
    if f"**{nres} numbered residual risks**" not in tm:
        errors.append(f"THREAT-MODEL.md does not state its {nres} numbered residual risks "
                      "(round 6f)")
    if INTERNAL.is_file():
        # Round 6g4: the internal package checks its own review and approval documents.
        import importlib.util
        spec = importlib.util.spec_from_file_location("check_internal_docs", INTERNAL)
        if spec is None or spec.loader is None:
            errors.append("internal/check_internal_docs.py cannot be loaded")
        else:
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            mod.check(ROOT, collected, ver.group(1) if ver else "", get_only, errors)
    for e in errors:
        print(f"DOCS: {e}")
    print(f"docs check: {collected} tests collected, {len(errors)} problem(s)")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
