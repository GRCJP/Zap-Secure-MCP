# Changelog

## 0.6.6 (round 6g, 2026-12-08)

Round 6g4 (2026-12-09, same version; fixes for Sentinel's round-6g3 report, READY WITH CONDITIONS, one Low and Infos; zap-mcp is now published as a general product):

- **R6g3-L1** lint: the "never matches" check is rewritten as one recursive pass over the tree Python's own `re` parser builds (the tree `re.compile` uses). Every node type is handled explicitly and anything else (back-references, conditional groups, unknown class members) is refused, as is a pattern Python cannot parse. The pass carries what may follow each node down the tree, so a repeat with any count (`{1}`, `{1,1}`, `{2}`, `{1,3}`, `?`, `{0,1}`, `??`, `?+`, `{1}+`, `{1}?`) is looked into; atomic groups and possessive repeats seal what follows, and a possessive repeat never backtracks into an earlier iteration. `(?i)/api/(?:.*+){1}delete`, `(?:.*+x?)?delete`, `(?>.*){1}delete`, `(?:.{0,99}+){1}delete` and Sentinel's other forms are refused; `(?:[0-9]*+){2}/delete` still passes. A seeded differential fuzz test (`test_r6g4_fuzz_every_accepted_pattern_has_a_witness`, 3000 patterns) checks that every pattern the lint accepts matches a witness string; it found further dead shapes the first rewrite missed (listed in `R6G4_FUZZ_DEAD`), now refused too.
- **I-6g3-1** release workflow: `publish` uploads the three named files only; `verify` and `publish` check that `release/` holds exactly those three; `build` and `verify` check the SBOM against `requirements.lock` with `tools/sbom_lock_check.py` (standard library only). The verify step's name is quoted (the 6g3 file did not parse as YAML). If GitHub's `git archive` ever produced a different zip for the same commit, `verify` fails and nothing is signed or published.
- **I-6g3-2** sample-URL check: generated folders are skipped at the repository root only, global IP literals fail, a file that is not UTF-8 fails, more endings are found, and an exempt line may only carry hosts from one fixed fixture list.
- **I-6g3-3** a root-anchored `.semgrepignore` replaces semgrep's built-in skip list (tested with a real semgrep run); the security check passes no exclude arguments.
- **I-6g3-4** the licence holder name and the release attest step are owner-approved (2026-12-09).
- **Generic product:** the names a deployment protects (domains, labels, record-number keywords) are no longer hard-coded; they come from an optional protected-names profile shipped with an organisation's own package (`zap_mcp/protected.py`). The public package ships none. Nothing a user config or an MCP tool call contains can change or empty it. Docs, comments, tests and fixtures use generic terms and reserved names; `tools/public_terms.py` (a test and a step in `security.yml` and the security check) fails the build if a customer name appears. `scripts/check_docs.py` checks the public documents.
- New `tests/test_round6g4.py`, `tests/_fuzz_regex.py`, `tools/sbom_lock_check.py`, `tools/public_terms.py`, `.semgrepignore`.

Round 6g3 (2026-12-09, same version; fixes for Sentinel's round-6g2 report, READY WITH CONDITIONS, one Low and Infos):

- **R6g2-L1** lint: the end of a group is worked out by walking back over items that can match nothing (`x?`, `(?:x|)`, nested optional groups), the mirror of the round-6g2 first-character fix, so `(?i)/api/(?:.*+x?)delete`, `(?:.*+x?y?)`, `(?:(?:.*+)x?)`, `(?:.*+(?:x|))`, `(?:.*+x?|zz)` and `(?:a|.*+x?)` followed by characters the possessive repeat also takes are refused, as URL patterns, lab `deny_paths` and context exclusions.
- **I-6g2-1** `scripts/security-check.sh` and `.ps1` anchor the semgrep excludes to the repository root (`--exclude '/venv*' --exclude '/.venv*' --exclude '/.tox' --exclude '/node_modules'`, semgrep 1.188.0), so a source folder such as `src/venv_helpers/` is scanned.
- **I-6g2-8** the gitleaks `.tox/` and `node_modules/` allow-list entries are anchored to the root like the venv entry. gitleaks' own built-in allow-list (kept by `useDefault = true`) still skips `node_modules/` at any depth.
- **I-6g2-3** `.github/workflows/release.yml`: a new `verify` job (`contents: read`, git only, no installs, no tests) rebuilds the source zip from the tag with `git archive` and compares its hash with the build job's zip before `attest` signs; `publish` re-checks `SHA256SUMS` before it uploads. All actions stay pinned by SHA.
- **I-6g2-2** the sample-URL test no longer treats `.local` as reserved, also finds names after `*.` and with local/internal/lan/corp/intranet endings, and exempts refusal fixtures line by line (each entry names its file, the start of the one line and the exact hosts on it; stale entries fail) instead of by whole file.
- **I-6g2-4** `tests/test_round6f.py` again asserts that the release `build` job has `contents: read` and nothing else.
- **I-6g2-6** the live smoke test was re-run on ZAP 2.17.1 (the version in `ZAP_VERSION` and the SBOM), with image digests recorded.
- New `tests/test_round6g3.py`.

Round 6g2 (2026-12-09, same version; the SECURITY.md values and the MIT licence approved by the owner; the licence holder name and the release attest step owner-approved on 2026-12-09 (round 6g4); fixes for Sentinel's round-6g report):

- **R6g-L1** lint: the match-width cap (1,024 characters) counts the bodies of lookarounds, and in login indicators the widths of alternatives add up (`(?=(?:[ab]{100}){100}!)` and 40 lookaheads in an alternation, up to 56 s per 64 KB response before, are refused).
- **R6g-L2** lint: the never-matches check looks past optional items, so `(?i)/api/.*+x?delete` is refused; a dead optional item after a possessive or atomic repeat is refused like a dead alternative.
- **I-6f-7** (the attest step owner-approved on 2026-12-09) `.github/workflows/release.yml` runs the build provenance attestation in its own `attest` job, the only job with `id-token: write` and `attestations: write`; the `build` job (tests and release files) has `contents: read` only; files pass between jobs as an artifact (upload-artifact / download-artifact, pinned by SHA) and `attest` re-checks `SHA256SUMS` before signing; `publish` (`contents: write`) runs after `attest`.
- **Sample URLs** every sample host in the docs, the example configs, the setup default, the tests and the tool descriptions is loopback or a reserved name (`example.com`, `.example`, `.invalid`, `.test`, `.localhost`); the real staging host and the old public demo test host are gone, and State-domain names stay only where the denylist must refuse them; `test_sample_urls_*` greps for this.
- **I-6g-1** the gitleaks venv allow-list is anchored to the repository root (`^(\./)?\.?venv[^/]*/`), so a source folder such as `src/venv_helpers/` is scanned.

- `SECURITY.md`: the maintainer checklist comment is removed; GitHub private vulnerability reporting is the only reporting channel; acknowledgement within 5 business days and first assessment within 10 business days; the repository protections statement is removed (branch and tag protection is not approved).
- Licence: `pyproject.toml` now says `license = "MIT"` and the tree carries the MIT `LICENSE` file (Copyright (c) 2026 Jonathan Perez; the holder name owner-approved on 2026-12-09), the same as the public copy.
- `README.md`: the `SECURITY.md` audit item no longer mentions open markers.
- New `tests/test_round6g2.py`; the round-6g gitleaks test runs `gitleaks dir .` from the tree root, as the security check does.

Fixes for Sentinel's round-6f vetting of 0.6.5 (READY WITH CONDITIONS, Tier 3; three Lows, Infos):

- **R6f-L3** `.github/workflows/security.yml` and the GitLab template create the semgrep venv and download gitleaks outside the checkout (`$RUNNER_TEMP`, `/tmp`); `scripts/security-check.sh` and `.ps1` exclude venv folders from semgrep; `.gitleaks.toml` allow-lists them; new `.gitignore`.
- **R6f-L1** lint: repeated-group iterations (summed along the pattern, multiplied through nesting) at most 100; longest match through repeat counts at most 1,024 characters; `(?m)^` no longer counts as a start anchor; login indicators may hold no unbounded repeat, possessive ones included (quadratic on long responses).
- **R6f-L2** dead possessive or atomic repeats are refused across group boundaries (`(?:.*+)x`, `.*+(?:)x`, `(?:x|.*+)y`, `(?>.*)y`).
- **I-6f-3** "Quick start" and SECURITY.md install pip and setuptools from `requirements-build.lock` and zap-mcp with `--no-deps --no-build-isolation` (nothing fetched without a hash check).
- **I-6f-6** overclaiming Java test renamed; nested forms timed on a 512 KB stack (`tests/java/Stack6g.java`). **I-6f-11** unlabelled evidence path in a `guard.py` comment labelled.
- Tests: `tests/test_round6g.py`, `tests/java/Stack6g.java`; check_docs gate 20.

## 0.6.5 (round 6f, 2026-12-08)

Fixes for an external audit of 0.6.3 (repository-side items, as cross-checked by Sentinel) and Sentinel's round-6e findings (two Lows, Infos):

- **R6e-L1** lint folds case exactly as Java 25 does (U+0130 and five Unicode 16 pairs) and refuses non-ASCII first characters in a repeated alternation; unanchored allow/deny patterns may not combine an unbounded repeat with bounded spans; ZAP's context exclusions are capped at 2,048 characters (longer URLs count as excluded); login indicators sent to ZAP match only from the first 65,536 characters, with a span limit of 250.
- **R6e-L2** lint messages and README recommend only bounded repeats with counts of at most 100 (such as `.{0,99}`) and no possessive form; a possessive repeat that can never match is refused.
- **I-6e-3** unbounded repeats of multi-character groups refused (Java stack overflow); flaky Java timing test fixed (best of three, stack overflow reported as a result).
- **I-6e-7 / MHE-04** both Dockerfile stages pin `python:3.13-slim` by digest; pip 26.3 hash-pinned in `requirements-build.lock` and installed first.
- **MAU-05** default `max_lifetime_minutes` 60 (was 90); example configs and docs updated.
- **MPV-03** `SECURITY.md` (supported versions, GitHub private vulnerability reporting, install safety). **R8** README: never installed from PyPI, only from a pinned commit with `--require-hashes`.
- **MSC-02** CI workflow moved to `.github/workflows/security.yml`; new `.github/workflows/release.yml` (SBOM, SHA256SUMS, GitHub artifact attestations, SHA-pinned actions, least-privilege permissions). Optional: `.github/CODEOWNERS`.
- Docs state the tool count (17) and the residual-risk count (21) explicitly.
- Tests: `tests/test_round6f.py`, `tests/java/CaseFold6f.java`; check_docs gate 19.

## 0.6.4 (round 6e, 2026-12-08)

Fixes for Sentinel's round-6d vetting (READY WITH CONDITIONS; one Medium, two Lows, Infos) and the publish scan:

- **R6d-M1 / N13** gap-free guard swap (`zap-mcp-request-guard.next` enabled before the old copy is removed; interrupted swaps recovered; a failed new copy keeps the old guard); `setup_context` refuses to reinstall while ZAP reports running scans unless a working guard is loaded, with a CRITICAL `guard_reinstall_refused` audit record (`siem_rule: ZAPMCP-GUARD-ABSENT`); every write gate closed before the swap; `ZapClient.sending_now()`.
- **I-6d-2** self-test verdicts in their own ZAP variable `zmg.st`.
- **R6d-L1 / N14** guard blocks any URL longer than 2,048 characters (`url_length`) for every method before any regex (JS, Python mirror, Graal parity); `Policy.is_excluded` treats longer URLs as excluded. `regexlint.py` rewritten with a Java-syntax parser and Java case folding; refuses Sentinel's seven bypasses; at most one unbounded repeat in allow/deny paths and none in custom exclusions and login indicators (`kind` argument).
- **R6d-L2** the `?action=`, `/admin/` and `/status/` default exclusions rewritten as linear possessive forms that match the same URLs; example configs updated.
- **I-6d-1** MAX_URIS double count documented. **I-6d-3** meaningful explicit example plus a dedicated test. **I-6d-4** stale doc claims fixed. **I-6d-6** r6 lane re-run on 0.6.4: AJAX spider "Exausted" is Crawljax's normal end of crawl; no change needed.
- **I-P2** `requirements-build.lock` (setuptools 84.2.1, hash-pinned) for the Dockerfile's `--no-build-isolation` build; README.md copied into the build stage; build requires `setuptools>=77`.
- Tests: `tests/test_round6e.py`, `tests/java/ReTime6e.java`; check_docs gate 18.

## 0.6.3 (round 6d, 2026-12-06)

Fixes for Sentinel's round-6c vetting (all three profiles READY WITH CONDITIONS; three Lows, Infos):

- **R6c-L1 / N11** `apidef.uri_problem` is linear (per-token check, token found once, at most 4096 characters, never copied past it); `_Budget` bounds each definition check (100,000 URI-like matches, 20,000 references, 10 s wall clock; with the existing 5 MB, 64 levels, 200,000 nodes); any excess refuses. `import_api_definition` reads, fetches and checks outside the server lock (`import_lock` serialises imports; context, guard and N10 re-checked just before ZAP sees the file); `stop_active_scan` is never blocked.
- **R6c-L2** `servers` lists are collected wherever they sit (the `parent != "properties"` exclusion is gone); corpus cases added.
- **R6c-L3** new `zap_mcp/regexlint.py`: ReDoS and dialect lint for write allow/deny paths, exclusions and login indicators; guard refuses unsafe requests whose path+query exceeds 2048 characters (`MAX_WRITE_PQ`, JS and Python mirror, Graal parity cases).
- **I-6c-3** deep nesting refused with a clear message (RecursionError caught). **I-6c-4** `(?#` refused at config load. **I-6c-5** N10 re-read from ZAP at every import. **I-6c-7** `test_round2_redaction` benign-pairs property test derandomized with the counterexample as an explicit example. **I-6c-1** corpus has the `properties` cases.
- Docs: ZAP API key in ZAP's own logs (I-6c-8) operator guidance; N11, N12.

## 0.6.2 (round 6c, 2026-12-06)

Fixes for Sentinel's round-6b vetting (verdict NOT READY with `api_import_dir` for non-test hosts; READY WITH CONDITIONS for `write_scanning` and `auth_profiles` on the staging target):

- **R6b-M1 / N1b** `zap_mcp/apidef.py` rewritten as a structural URI deny: every key and string value of OpenAPI/Swagger 2 JSON, WSDL (elements, attributes, text) and GraphQL SDL is checked (percent-decoded up to 4 times, NFKC, zero-width stripped) and any absolute URI, scheme-relative `//host` / `\\host` or known-scheme URI (`file:`, `jar:`, `data:`, `urn:`, ...) that is not a plain in-scope `http(s)` URL refuses the import. Reference keys local only (`$ref`, `$dynamicRef`, `$recursiveRef`, `operationRef`, `$id`, `$anchor`, `$dynamicAnchor`, `discriminator.mapping`; `externalValue` refused). Documentation and OAuth URLs (`externalDocs`, `$schema`, `jsonSchemaDialect`, `info.termsOfService/contact/license`, security-scheme URLs) stripped and counted (`doc_fields_removed`). Duplicate JSON keys refused. WSDL: no `wsdl:import` (1.1/2.0), no processing instructions other than the XML declaration, `href`/`URI`/`PolicyURIs` local only. Same check for URL imports.
- **I-6b-2** `servers` at path and operation level (with variables expanded from `default`/`enum`, max 64) pre-checked against scope.
- **N10** the guard reports the JVM proxy properties (`zmg.jvp`); `install_guard` / `scan_capabilities` show `jvm_proxy`; API import refused for non-test hosts unless the JVM proxy points at ZAP itself. `deploy/zap-start.sh` reference launcher.
- **R6b-L1** allow-path entries parsed with Python's regex parser; every alternative of every alternation must be `^/` + 2 literal characters ... `$`, and none may match the broad probe set.
- **I-6b-3** `session_headers`: exactly one `{%json:...%}` or `{%header:...%}` template with an optional scheme word; other template shapes refused.
- **I-6b-4** lab auth-profile and lab write `window` honoured (max 12 h).
- **I-6b-5** write-log gap: `zmg.gap` latch in ZAP blocks writes and login POSTs (`write_gap`) until ZAP restarts; gates closed; CRITICAL `write_gap` audit with `siem_rule: ZAPMCP-WRITE-GAP`; write plans and login windows refused while latched.
- **I-6b-6** `tools/reconcile_writes.py` per-path bound (each method/path at most wire factor x its own records), precedence fix.
- **I-6b-1** round-6b lane tree reproducible: `evidence/r6b-lane-tree/` (fixture patch and rebuild script).
- Docs: "any external reference" claims replaced by the structural deny; JVM proxy MANDATORY (N10) in DEPLOYMENT.md and the write-scanning approval checklist (internal review package); N1b; SIEM alert rules.

## 0.6.1 (round 6b, 2026-12-06)

Fixes for Sentinel's round-6 vetting (verdict NOT READY with write scanning / auth profiles / API import enabled for the staging target):
- **R6-M1** API definitions are checked before ZAP parses them (`zap_mcp/apidef.py`): any external `$ref` (`$dynamicRef`, `$recursiveRef`), WSDL/XSD `import`/`include`/`redefine`/`override` with a location, `schemaLocation`, or DOCTYPE refuses the definition; OpenAPI `externalDocs` are stripped; WSDL service addresses are scope-checked. ZAP imports a checked copy staged under `report_dir/.zap-mcp-guard/imports` (no TOCTOU). URL imports are fetched by zap-mcp through ZAP's HttpSender (guard applies, no redirects, 5 MB cap); ZAP's `importUrl` actions are no longer called.
- **R6-M2** ZAP's logins are metered in the guard: per-host budget `max_logins`, interval `max_login_rps`, window (auth profile window ∩ write window). The login-page GET ZAP sends before each attempt is metered too (found in the 0.6.1 lab run). Non-test auth profiles need `logged_out_regex`, a `window` (≤ 12 h) and an `approval` block; unknown profile keys are refused; `setup_auth` and authenticated scans are refused outside the window. New block reasons `login_window`, `login_cap`, `login_rate`.
- **R6-M3** no acknowledgement jump at guard (re)install: pending records are audited strictly and the install is refused (`write_backlog`) if any is left; a read error or audit failure in the pump closes every write gate; sequence gaps are audited as `missing`. The test double now keeps ZAP global variables across a script reload (as real ZAP does) and has per-instance state.
- **R6-L1** the write gate holds the ZAP initiator of the scan it was opened for (2 active, 3 spider); other initiators get `write_initiator`; one write scan per host; write records carry the initiator and `write_request` audit records name the scan kind, id, user and owner.
- **R6-L2** allow-paths match the path only; entries must be anchored `^/`; real hosts need a literal prefix, an end anchor and must not match random probe paths; BADPATH also refuses `%3b`, `%00`, `%25`, control characters and overlong UTF-8.
- **R6-L3** queued jobs re-check the principal at each stage (stdio user/role and legacy roles from the current settings, OAuth token expiry), resumable jobs are re-queued after at most one restart, and both are audited.
- **N6** the watchdog closes write gates while `require_forwarding` reports blocking.
- **R6-I1** the Python guard mirror normalises the URL like ZAP (fragment and empty query dropped); parity cases added. **R6-I4** login session values are added to the redaction list. **R6-I5** `session_headers` must be templates; credential files must be regular files owned by the service account (no symlinks, `O_NOFOLLOW`). **R6-I6** `tools/reconcile_writes.py`; tree hash in the evidence.
- Tests: `tests/test_round6b.py`; Graal parity harness extended (login budget, initiator columns).


## 0.6.0 (round 6, 2026-12-06)

Added (all off unless the admin system policy enables them; fail closed):
- **Policy-controlled write scanning**: per-host `write_scanning` in the system policy (methods, specific allow paths, denylist, rate, cap, dry run default, mandatory dedicated test account, ≤ 12 h maintenance window, approval items incl. owner sign-off and verified backups). Enforced in the ZAP request guard: per-host write gate opened only during an approved scan, path-trick refusal, decoded denylist, allow-list, window, cap, rate, audit backlog. One HMAC-chained `write_request` audit record per write; writes stop if the audit log fails. Lab variant `lab_write_scanning` for test hosts (needs `allow_lab_capabilities` when a policy exists).
- **Authenticated scanning**: `auth_profiles` (form/JSON login, cookie/header session, logged-in/out indicators), credentials by env/file reference only, `setup_auth` verifies the session; `authenticated=true` on `start_spider`, `start_active_scan`, `queue_scan`.
- **API import**: `import_api_definition` for OpenAPI (JSON), GraphQL and SOAP from the admin import folder or in-scope URLs, with an endpoint scope re-check.
- **Scale and operations**: persistent sqlite job queue (`queue_scan`, `job_status`, `list_jobs`, `cancel_job`) with global and per-user limits and restart handling; `save_baseline` / `diff_baseline`; `scan_capabilities`; `/healthz` and token-protected `/metrics` in http mode; `deploy/Dockerfile` (non-root).
- `safe_only=true` narrows any scan back to GET/HEAD/OPTIONS.
- Third guard self-test (an unsafe method must be blocked) at `setup_context`.
- Found by the r6 head-to-head run and fixed before release: the login-POST exemption now applies only to ZAP's authentication initiators (5, 14), not to scanner/spider/proxy POSTs to the login URL; the write cap and rate are charged per wire request (`wire_factor` 4 with an auth profile, else 2) because ZAP re-sends approved requests below the listener layer (re-login resend, 401 challenge retry); `max_requests` ≥ 4.
- Tests: `tests/test_round6.py` incl. GraalJS parity of the generated guard on ZAP's own classes (`tests/java/GuardGraalParity.java`).

Changed:
- Watchdog interval 30 s → 10 s (it also dispatches jobs and closes write gates); a 2 s write-audit pump runs when write or auth capabilities are configured.
- `build_app` wraps the app in `OpsEdge` (health/metrics); MCP traffic is unchanged.

Not changed: summary-only evidence for non-test hosts, OAuth rules and the system policy chain, HMAC audit chain and forwarding gate, rate limits and per-user ownership, DNS and bind rules. With no round-6 keys in the policy, 0.6.0 sends only GET/HEAD/OPTIONS like 0.5.6.

## 0.5.6 (round 5g)
Round 5g fixes; the detailed review history for 0.5.x is internal and not published.
