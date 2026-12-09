# zap-mcp threat model (round 5b, extended for round 6 / 0.6.0, round 6b / 0.6.1, round 6c / 0.6.2, round 6d / 0.6.3, round 6e / 0.6.4, round 6f / 0.6.5 and round 6g / 0.6.6)

Scope: both profiles of one package. `zap-mcp-local` (stdio, single user on a laptop or scanner host) and `zap-mcp-server` (streamable HTTP + OAuth on an internal VM). Method: data-flow diagram with trust boundaries, STRIDE per boundary, MITRE ATLAS for the LLM-driven risks, mapping to the OWASP MCP Top 10 (2025). Each mitigation links to the code and the test that proves it. Residual risks are listed at the end. MITRE ATLAS and OWASP IDs were current when written; recheck them at submission.

## Assets

| Asset | Why it matters |
|---|---|
| Staging target application and its data | Active scans send attack payloads; a wrong target, rule or path can change data or take it down. |
| ZAP API key | Grants the whole ZAP API (including raw requests, scripts and Replacer rules). |
| ZAP session state | If an operator logged ZAP into the staging target, any scan reuses that session (authenticated scanning). |
| Findings and reports | Vulnerability data for a State system; may contain personal data from responses. |
| Audit trail | Evidence of who scanned what; must be complete and tamper-evident. |
| OAuth tokens (server) | Bearer credentials for the MCP endpoint. |

## Data flow and trust boundaries

```mermaid
flowchart LR
  U((Analyst)) --> C
  subgraph TB1["TB1 - MCP client / LLM (untrusted reasoning)"]
    C["MCP client + LLM\n(Claude / Grok)"]
  end
  subgraph TB2["TB2 - zap-mcp process"]
    S["zap-mcp\npolicy, roles, redaction,\naudit, watchdog"]
    ST[("state_file")]
  end
  subgraph TB3["TB3 - ZAP (loopback)"]
    Z["ZAP 2.17.x\nAPI on 127.0.0.1"]
  end
  subgraph TB4["TB4 - target"]
    T["staging target (or test host)"]
  end
  subgraph TB5["TB5 - report store"]
    R[("reports 0600\naudit log 0600")]
  end
  subgraph TB6["TB6 - IdP (server only)"]
    I["Entra ID\nauthorize/token, JWKS"]
  end
  subgraph TB7["TB7 - log sink"]
    L[("SIEM\nwrite-once")]
  end
  C -- "local: stdio pipe\nserver: HTTPS + JWT" --> S
  C -- "server: auth code + PKCE" --> I
  S -- "JWKS fetch (https)" --> I
  S -- "X-ZAP-API-Key, fixed endpoints" --> Z
  Z -- "spider / active scan traffic" --> T
  T -- "responses (attacker-controllable text)" --> Z
  Z -- "alerts, report files (staging)" --> S
  S -- "redacted results" --> C
  S --> R
  S -- "RFC 5424 over TLS / HTTPS JSON" --> L
  S --- ST
```

Boundary crossings: TB1→TB2 (tool calls), TB2→TB3 (ZAP API), TB3→TB4 (scan traffic), TB4→TB3→TB2→TB1 (scan results flowing back to the model), TB2→TB5 (files), TB1/TB2→TB6 (OAuth), TB2→TB7 (audit).

## STRIDE per boundary

Legend: L = applies to local profile, S = server profile. Tests are in `tests/`.

### TB1 → TB2: MCP client/LLM to zap-mcp (tools `zap_status`, `setup_context`, `start_spider`, `scan_status`, `start_active_scan`, `stop_active_scan`, `get_alerts`, `export_report`)

| STRIDE | Threat | Profiles | Mitigation (code) | Proof (test) |
|---|---|---|---|---|
| S | Caller impersonates another user | S | OAuth JWT validation: JWKS signature, iss, aud, exp, nbf, iat, tid, scope, role (`oauth.py` `JwtTokenVerifier`) | `test_round4_oauth.py::test_rejections`, `test_wrong_signing_key_is_rejected`, `test_symmetric_and_none_algorithms_refused` |
| S | Someone else on the laptop drives the server | L | No listener; only the parent process holds the stdio pipe. OS account is the identity (`config.py` `stdio_user`) | `test_round4_config.py::test_stdio_mode_needs_no_auth_and_uses_os_user` |
| S | Static token theft / reuse | S | Static tokens off by default, refused off loopback (`config.py` `legacy_static_tokens`) | `test_round4_config.py::test_legacy_tokens_default_off_and_loopback_only` |
| T | Model asks for an out-of-scope host, port, scheme or excluded path | L,S | `Policy.check_target` on every call; URL rebuilt before ZAP sees it (`policy.py`) | `test_policy.py`, `test_review_fixes.py`, `test_round3_http_test_hosts.py`, `test_round4_config.py::test_test_host_with_port` |
| T | Tool argument injection into ZAP (raw API, scripts, Replacer) | L,S | Fixed 8-tool surface, no passthrough (`server.py`, `zap_client.py`) | `test_server.py::test_tool_surface_is_narrow`, `test_round4_server.py::test_every_tool_has_annotations` |
| R | User denies starting a scan | L,S | Hash-chained audit with user, role, client, transport, args, outcome; elicitation answers logged (`audit.py`, `server.py` `tool()`) | `test_round4_audit.py`, `test_round4_server.py::test_audit_records_have_transport_and_client` |
| I | Results leak credentials or personal data to the model | L,S | **Primary: summary-only evidence mode** (`evidence.py`): results are built from an allow-list (rule title only if it equals ZAP's static scanner name (round 5d), fixed-word risk/confidence, digit-only ids, static rule docs URL, path template keeping only dictionary words (round 5d), parameter location class, salted references for parameter and attack, counts; round 5c R5b-M1: no parameter names, attacks or per-instance rule text; ZAP API error text only in the audit log, R5b-L4); no evidence, otherinfo, headers, bodies or values; forced for non-test hosts; second check refuses any result with an evidence key; reports return path and counts only. **Second layer:** redaction of credentials, form fields, split pairs, e-mail, SSN, cards (`redaction.py`), off the event loop | `tests/test_round5b_evidence.py::test_summary_mode_leaks_no_planted_pii_through_any_tool_result`, `tests/test_round5c_sentinel5b.py::test_r5bm1_sentinel_b3_and_every_field_leak_zero`, `tests/test_round5b_evidence.py::test_report_file_keeps_full_evidence_but_result_has_only_path_and_counts`, `tests/test_round5b_evidence.py::test_full_mode_refused_for_real_targets`, `tests/test_round5b_evidence.py::test_summary_result_with_an_evidence_key_is_refused_and_audited`, `test_round2_redaction.py`, `test_round4_redaction.py` |
| D | Huge report stalls the server | L,S | 50 MB cap; redaction in worker thread (F-10) | `test_round4_server.py::test_tools_and_redaction_run_off_the_event_loop` |
| E | Viewer starts scans | S | Role per tool (`server.py` `TOOL_ROLES`) | `test_round4_oauth.py::test_http_oauth_end_to_end`, `test_round4_server.py::test_viewer_role_in_stdio_profile_is_read_only` |
| E | Stop or read someone else's scan (confused deputy) | L,S | Per-user ownership: owner = `oid@tid` (server) / `os:<user>` (local), checked by `scan_status`, `stop_active_scan`, `get_alerts(scan_id)`; session-wide reads only for admins or a sole owner (`server.py` `check_owner`, `check_session_reader`); locked shared `state_file` (`state.py`) | `tests/test_round5_sentinel.py::test_h2_other_scanner_cannot_read_or_stop_my_scan_admin_can`, `tests/test_round5_sentinel.py::test_h2_same_display_name_different_oid_is_a_different_owner`, `tests/test_round5_sentinel.py::test_m7_two_processes_share_the_state_file_without_lost_updates` |
| S | Identity spoofed through a mutable claim (display name, e-mail) | S | Identity = `oid@tid`; `email` refused as a claim; `tenant_id`, `required_scopes` mandatory; `idtyp=app` refused; 60-min lifetime default (`oauth.py`, 0.6.5) | `tests/test_round5_sentinel.py::test_m3_app_only_and_oidless_tokens_are_rejected`, `tests/test_round5_sentinel.py::test_m3_email_is_not_an_identity_claim` |
| D | Token spraying / tool-call flooding hides events | S | Per-client 429 for auth failures and requests, aggregated `auth_denied` records; per-user tool-call limit (`server.py` `AuditEdge`, `rate_limited`) | `tests/test_round5_sentinel.py::test_m5_auth_failures_get_429_and_one_aggregate_record`, `tests/test_round5_sentinel.py::test_m5_per_user_tool_call_limit` |
| E | Model starts a scan of the staging target without a human | L,S | `confirm_scans: required`: non-test scans need elicitation; clients that cannot elicit are refused; message hash audited | `tests/test_round5_sentinel.py::test_m1_required_refuses_scan_when_client_cannot_elicit` |
| S/T | DNS rebinding from a browser to the local HTTP port | S | SDK transport security (421 on bad Host) | `test_http_attribution.py` |

### TB2 → TB3: zap-mcp to ZAP

| STRIDE | Threat | Mitigation | Proof |
|---|---|---|---|
| S | Requests (and the key) go to a fake ZAP or proxy | `zap_url` plain http only to loopback; `trust_env=False`; no redirects (`zap_client.py`, `config.py`) | `test_review_fixes.py` (key/redirect/proxy tests) |
| I | API key disclosed in URLs, logs, errors | Header only; key text redacted everywhere | `test_round2_zap.py`, `test_server.py::test_report_export_redacts_and_refuses_overwrite` |
| T | ZAP context differs from what the server thinks | Rules read back from ZAP and compared (`setup_context`) | `test_round4_server.py::test_context_is_verified_in_zap_and_reused_after_restart` |
| T | Extra active rules enabled in the policy | Disable all, enable allow-list, read back, refuse on difference (`ensure_scan_policy`); deny-listed rules refused for non-test hosts (`rules.DENY`, `config.check_real_target_guardrails`) | `test_round4_server.py::test_client_rule_allow_list`, `tests/test_round5_sentinel.py::test_m2_real_target_settings_cannot_be_relaxed` |
| T | ZAP guard script missing, disabled or erroring | `setup_context` loads the guard and requires two self-test blocks; every scan re-checks the script; the watchdog stops running scans if ZAP disabled it; the script never throws (fail closed) | `tests/test_round5_sentinel.py::test_h1_no_scan_when_guard_self_test_is_not_blocked`, `tests/test_round5_sentinel.py::test_scan_refused_when_zap_disabled_the_guard_after_setup`, `tests/test_round5_sentinel.py::test_watchdog_stops_running_scans_when_guard_breaks`; live: `evidence/server-attempt1-guard-disabled/` |
| T | Local user edits the config to scan another host or relax limits | Admin-owned system policy required for non-test hosts in the local profile; safety settings cannot be relaxed for non-test hosts | `tests/test_round5_sentinel.py::test_m2_stdio_needs_admin_owned_policy_pinning_hosts`, `tests/test_round5_sentinel.py::test_m2_user_writable_policy_file_is_refused` |
| E | User declares a real host (the staging target, an internal IP) a "test host" to unlock `full` rules, evidence and relaxed safeguards (Sentinel R5b-H1) | Round 5c: test hosts may only be loopback or admin-named lab hosts/ranges (`lab_test_hosts`, `lab_test_ranges` in the system policy); with a policy, loopback must be listed by the admin; a test-host entry never extends the policy host list; start-up refuses otherwise | `tests/test_round5c_sentinel5b.py::test_r5bh1_sentinel_b1_probe_cases_all_refused`, `tests/test_round5c_sentinel5b.py::test_r5bh1_loopback_with_policy_needs_the_admin` |
| E | User picks their own "system policy" (`ZAP_MCP_POLICY` to a file owned by a second account) or runs without one, so loopback or a wide lab range becomes a "test host" (Sentinel R5c-M1, R5c-L1, R5c-L3) | Round 5d: `ZAP_MCP_POLICY` honoured only as root/Administrator (else ignored, audited); POSIX policy file and every parent root-owned and not group/world-writable; local profile refuses to start without a policy except a loopback-only dev config with `dev_no_system_policy` (loud warning, audited); lab ranges ≤ /24 or /64, private, no real targets; lab names not real targets or `*.examplestate.example`; condition: policy mandatory on managed devices | `tests/test_round5d_sentinel5c.py::test_r5cm1_sentinel_c2_substitution_probe`, `tests/test_round5d_sentinel5c.py::test_r5cl1_stdio_without_policy_needs_dev_flag`, `tests/test_round5d_sentinel5c.py::test_r5cl3_lab_entries_sanity_limited` |
| E | Run with **no** policy where IT installed one: Windows `ProgramData` env var redirected to an empty folder, or the server profile / legacy tokens on loopback (Sentinel R5d-M1); lab entries naming other State domains, reserved / documentation ranges, or a range holding a real target's resolved address (R5d-L1) | Round 5e: Windows path from `SHGetKnownFolderPath(FOLDERID_ProgramData)` only (refuse on failure); policy required for every start in every mode, except OAuth on a non-loopback TLS bind (audited) and the loopback dev flag; legacy tokens refused without a policy; lab ranges only RFC 1918 / ULA; real targets resolved at start-up (failure audited); State and `lab_denied_suffixes` names refused; Linux POSIX ACLs refused (macOS not detected) | `tests/test_round5e_sentinel5d.py::test_r5dm1_d1a_programdata_env_redirect_ignored`, `tests/test_round5e_sentinel5d.py::test_r5dm1_d1b_http_legacy_tokens_refused_without_policy`, `tests/test_round5e_sentinel5d.py::test_r5dl1_reserved_and_documentation_ranges_refused`, `tests/test_round5e_sentinel5d.py::test_r5dl1_range_containing_resolved_real_target_refused` |
| E | Start the server profile with **no** policy through the round-5e OAuth exception: a loopback bind spelled `127.1` / `2130706433` / `0x7f.1` / `localhost.` / an `/etc/hosts` name, a LAN bind with a `behind_tls_proxy` claim, a self-hosted loopback/http issuer (Sentinel R5e-L1) | Round 5f: server profile requires the policy (no exception); loopback binds decided by resolved address; `behind_tls_proxy` only if the policy sets `allow_behind_tls_proxy`; issuer and JWKS must be https and non-loopback outside test-only configs; tests and probes never resolve real names (R5e-I1) | `tests/test_round5f_sentinel5e.py::test_r5el1_e1_loopback_spellings_refused_without_policy`, `tests/test_round5f_sentinel5e.py::test_r5el1_e1b_bind_is_loopback_by_address`, `tests/test_round5f_sentinel5e.py::test_r5el1_loopback_or_http_issuer_refused_for_real_targets`, `tests/test_round5f_sentinel5e.py::test_r5el1_behind_tls_proxy_needs_policy_permission` |
| E | Bind TOCTOU: a bind name answers loopback while the config is checked and a LAN address when uvicorn binds, so tokens cross the LAN without TLS (Sentinel R5f-L1) | Round 5g: the bind name is resolved once; `Settings.bind_address` (numeric) is checked and passed to uvicorn; unresolvable names refused | `tests/test_round5g_sentinel5f.py::test_r5fl1_checked_address_is_what_uvicorn_binds` |
| E | Key holder uses the full ZAP API | Key in secrets manager / user env, rotation procedure (README) | needs org (secrets manager) |

### TB3 → TB4: ZAP to the staging target

| STRIDE | Threat | Mitigation | Proof |
|---|---|---|---|
| T | Destructive payloads change staging-target data | `conservative` rule profile; `full` refused unless all hosts are test hosts; deny-list for non-test hosts (`rules.py`); request guard limits every request ZAP sends to GET/HEAD/OPTIONS (`guard.py`) | `test_round4_config.py::test_rule_profiles`, `test_dangerous_rules_never_in_named_profiles`, `tests/test_round5_sentinel.py::test_h1_guard_script_written_private_and_only_safe_methods`; live: target-side request log, 0 non-GET/HEAD/OPTIONS |
| T | Spider submits HTML forms | Spider `ProcessForm`/`PostForm` false, read back before every spider run | `tests/test_round5_sentinel.py::test_h1_spider_form_options_are_off_and_read_back_before_every_spider`, `tests/test_round5_sentinel.py::test_h1_spider_refused_when_zap_does_not_hold_form_settings` |
| T | Spider/AJAX/rules request destructive URLs (incl. `?action=delete`, `/%6cogout`, guessed paths) | Exclusions in code, as ZAP context exclusions (path only) and in the request guard on the full URL, raw and decoded, case-insensitive | `tests/test_round5_sentinel.py::test_h3_guard_and_python_agree_on_sentinel_bypass_list`, `tests/test_round5_sentinel.py::test_h3_context_exclusions_are_documented_path_only_but_guard_sees_query`; live: `evidence/server/guard-parity.json` |
| D | Runaway scan overloads the staging target | ZAP-side MaxScanDuration, MaxRuleDuration, ThreadPerHost, DelayInMs, spider limits; server timers; restart-proof watchdog | `test_round4_server.py::test_zap_side_limits_and_rules_are_applied_before_scans`, `test_state_survives_restart_and_watchdog_stops_overdue_scan`; live read-back in evidence |
| E | Authenticated scan as an operator by any scanner | Dedicated staging-target scanner account; session set by an operator in ZAP only; scanner role required | residual / needs org |

### TB4 → TB1: scan results back to the model

| STRIDE | Threat | Mitigation | Proof |
|---|---|---|---|
| T | Prompt injection in alert text steers the model | Results are data; fixed tools; allow-listed targets; elicitation before active scans; user guidance (README F-11) | `test_round4_elicitation.py` |
| I | Personal data from staging-target responses reaches the LLM vendor | Summary-only evidence mode is forced for the staging target: no response evidence, otherinfo, headers, bodies or parameter values in any tool result (including errors and `export_report`); names, addresses and record numbers that no pattern can catch never leave the report folder. Redaction is the second layer | `tests/test_round5b_evidence.py::test_summary_mode_leaks_no_planted_pii_through_any_tool_result` (synthetic name, address, MRN, SSN, e-mail, card, DOB, cookie, bare number planted in every ZAP evidence field) |
| R | Which evidence mode was in force is disputed | `evidence_mode` on every audit record | `tests/test_round5b_evidence.py::test_every_audit_record_names_the_evidence_mode` |

### TB2 → TB5: report store

| STRIDE | Threat | Mitigation | Proof |
|---|---|---|---|
| I | Reports readable by other users / stolen laptop | 0700 dir, 0600 files; BitLocker/EFS documented | `test_round4_server.py::test_report_folder_and_file_permissions` |
| T | Overwrite or path escape | Name allow-list, O_EXCL, resolved-parent check, staging folder | `test_server.py`, `test_round2_zap.py` |

### TB1/TB2 → TB6: IdP (server)

| STRIDE | Threat | Mitigation | Proof |
|---|---|---|---|
| S | Forged tokens via alg confusion or unknown key | Asymmetric algs only; kid must be in JWKS; JWKS over https | `test_round4_oauth.py` |
| S | Token for another API replayed here | Audience check against configured list | `test_round4_oauth.py::test_audience_is_checked_even_with_audience_list` |
| E | Long-lived token | exp required, `max_lifetime_minutes`, Entra lifetime | `test_round4_oauth.py::test_rejections[lifetime_too_long]` |
| S | Redirect/code interception | Client does PKCE with exact redirect URIs at the IdP; server handles no redirects | needs org (app registration) |

### TB2 → TB7: log sink

| STRIDE | Threat | Mitigation | Proof |
|---|---|---|---|
| T | Local log edited, lines inserted or deleted, chain recomputed | Anchored chain (GENESIS, seq), HMAC-SHA256 per record with a key held outside the log host, external head file / SIEM head; verifier fails on un-chained lines; start-up refuses a log behind its head (`audit.py`, `tools/verify_audit_chain.py`) | `test_round4_audit.py::test_chain_verifies_and_detects_tampering`, `tests/test_round5_sentinel.py::test_h4_deleting_first_last_or_middle_line_is_detected`, `tests/test_round5_sentinel.py::test_h4_inserted_line_and_unchained_line_fail`, `tests/test_round5_sentinel.py::test_h4_full_recompute_without_the_key_fails_mac_check`, `tests/test_round5_sentinel.py::test_h4_startup_refuses_a_log_truncated_behind_the_head_file` |
| R | Action happens but is not recorded | Scanner tools refused if the audit write fails; scan stopped if its success record fails; success records carry scan id, target, rules, limits (`server.py`, `audit._StrictFileHandler`) | `tests/test_round5_sentinel.py::test_m8_audit_write_failure_refuses_the_action`, `tests/test_round5_sentinel.py::test_m8_scan_is_stopped_if_its_success_record_cannot_be_written`, `tests/test_round5_sentinel.py::test_m8_success_record_names_what_was_done` |
| R | Gaps during a collector outage | Local file always complete; forwarder queue, retry, drop count on stderr; seq gaps visible; round 5b (R5-L5): forwarder health in `zap_status`, `audit_forwarding` records on each change, scanner tools refused after 60 s of failed delivery for non-test hosts (`audit.require_forwarding`) | `test_round4_audit.py` |
| I | Audit in clear on the network | TLS syslog (plain TCP only to loopback relay); HTTPS sink | `test_round4_audit.py::test_plain_tcp_syslog_only_to_loopback` |
| T | Collector-side deletion | Write-once retention at the SIEM | needs org |

## MITRE ATLAS mapping (LLM-driven risks)

| ATLAS technique | How it shows up here | Mitigations | Residual |
|---|---|---|---|
| AML.T0051.001 LLM Prompt Injection: Indirect | A scanned page puts instructions in titles, parameters or error text that come back in `get_alerts` / reports | Fixed tools; allow-listed hosts and paths enforced in code; roles; elicitation before active scan / AJAX spider; README user note | The model can still be misled about the meaning of findings |
| AML.T0051.000 LLM Prompt Injection: Direct | User or pasted text tells the model to scan another host or all rules | Policy checks in code ignore the prompt; `full` profile refused for real hosts | none for scope; social engineering of a scanner-role user remains |
| AML.T0053 AI Agent Tool Invocation (formerly LLM Plugin Compromise) | Model calls `start_active_scan` repeatedly or at the wrong time (tool misuse) | One active scan at a time; ZAP-side and watchdog caps; human confirmation via elicitation; scanner role | Clients without elicitation start scans on model request alone |
| AML.T0054 LLM Jailbreak | Model persuaded to bypass "rules" | The rules are not in the prompt; they are in code | none for enforced controls |
| AML.T0057 LLM Data Leakage | Findings with personal data or secrets reach the model provider | Redaction (credentials, form fields, PII), no evidence in `get_alerts`, `*-plus` report templates not offered | Pattern-based redaction misses unlabeled secrets |
| AML.T0048 External Harms (excessive agency) | Autonomous scanning damages the staging target or triggers SOC response | Conservative rules, rate/thread limits, exclusions, owner sign-off, audit | Needs owner sign-off and SOC notification procedure |

## OWASP MCP Top 10 (2025) mapping

| ID | Risk | Status here | Where |
|---|---|---|---|
| MCP01:2025 | Token Mismanagement and Secret Exposure | Mitigated: no static tokens (server uses short-lived JWTs; local has none); raw token not retained; ZAP key via env/secret file, header only, redacted; gitleaks in CI | `oauth.py`, `config.py`, `zap_client.py`, `scripts/security-check.*` |
| MCP02:2025 | Privilege Escalation via Scope Creep | Mitigated: viewer/scanner roles; fixed tool set; host/path/rule allow-lists | `server.py` `TOOL_ROLES`, `policy.py`, `rules.py` |
| MCP03:2025 | Tool Poisoning | Mitigated for this server: tool names, schemas and annotations are static code in a signed release; no dynamic tool registration | `server.py`, `scripts/release.sh` |
| MCP04:2025 | Software Supply Chain Attacks and Dependency Tampering | Mitigated: hash-pinned lock (`--require-hashes`), pip-audit, SBOM, signed releases (key = org) | `requirements.lock`, `scripts/release.sh` |
| MCP05:2025 | Command Injection and Execution | Mitigated: no shell, no subprocess in the server; ZAP script/Replacer APIs not exposed | Bandit/Semgrep clean |
| MCP06:2025 | Prompt Injection via Contextual Payloads | Partially mitigated (see ATLAS AML.T0051.001) | README F-11 note, elicitation |
| MCP07:2025 | Insufficient Authentication and Authorization | Mitigated: OAuth resource server, RFC 9728 metadata, roles, ownership; legacy tokens loopback-only | `oauth.py`, `server.py` |
| MCP08:2025 | Lack of Audit and Telemetry | Mitigated: hash-chained audit with client address, rotation, syslog/HTTPS forwarding; write-once retention = org | `audit.py` |
| MCP09:2025 | Shadow MCP Servers | Org control: two named, vetted profiles; upload manifest prevents mixed copies; register endpoints in the MCP inventory | `scripts/build-upload-package.py` |
| MCP10:2025 | Context Injection and Over-Sharing | Mitigated: results scoped to approved hosts; reports scoped by context; PII redaction; no request/response bodies | `server.py` `get_alerts`, `export_report` |

## Round 6 additions (0.6.0): write scanning, authenticated scanning, API import, jobs

New tools (9; with the 8 tools named under TB1 → TB2 that makes the 17 tools zap-mcp registers): `scan_capabilities`, `setup_auth`, `import_api_definition`, `queue_scan`, `job_status`, `list_jobs`, `cancel_job`, `save_baseline`, `diff_baseline`; `start_spider` / `start_active_scan` gain `authenticated` and `safe_only`. New assets: **test-account credentials** (references in the system policy; values in env or 0600 files), the **job database** (sqlite, 0600; jobs, keyed baseline fingerprints, install key), the **write gate** state in ZAP (`zmg.wo.<n>`), and the **write log** (`zmg.wlog`, pending audit). Data-flow additions: TB2 reads credential files (TB5-like local store); ZAP sends unsafe methods to TB4 only through the gate; TB2 reads definition files from the admin import folder; `/healthz` and `/metrics` on the server edge.

| Threat (STRIDE) | Boundary | Mitigation | Test |
|---|---|---|---|
| E: model or user config turns on writes / widens paths, rate, window | TB1→TB2, config | Write policy for real hosts only from the admin system policy; user config may only set `lab_*` for test hosts and only with `allow_lab_capabilities`; no tool takes methods, paths, rates or credentials | `test_user_config_cannot_set_policy_capabilities`, `test_lab_*`, `test_no_tool_accepts_credentials_methods_or_paths`, `test_load_settings_refuses_write_scanning_in_user_config` |
| T: write outside approved scope (path tricks, encoding, other method) | TB3→TB4 | In-ZAP guard: method set, `_BAD_WRITE_PATH` (traversal, encoded slash/backslash/dot, `//`, `;`), decoded denylist, allow-list, 0.5.x exclusions first | `test_write_verdicts`, `test_guard_parity_real_js_in_graal` (GraalJS on ZAP classes, 0 divergences) |
| T/E: writes by other ZAP components (proxy, manual request, other add-ons) or after the scan | TB3→TB4 | Write gate opened only by an approved scan zap-mcp started, closed on end/stop/guard-unhealthy/setup; reason `write_closed` | `test_write_needs_open_gate`, `test_write_scan_opens_gate_only_while_running` |
| D: write flood / runaway scan | TB3→TB4 | `max_rps` (ZAP delay + guard interval under a JVM-wide lock), `max_requests` cap, 12 h window, per-scan time caps. Cap and interval are charged per **wire** request: ZAP re-sends an approved request below the listener layer (re-login and resend on a logged-out response; HTTP 401 challenge retry), so each approved write costs `wire_factor` (4 with an auth profile on the host, else 2); `max_requests` ≥ 4 | `test_cap_rate_window_and_backlog`, `test_wire_factor_and_minimum_cap` |
| E: scanner attacks the login URL outside the write gate | TB3→TB4 | The login-POST exemption applies only to ZAP's own login requests (HttpSender initiators 5 and 14); a scanner, spider, proxy or AJAX POST to the login path is an ordinary write (gate, allow/deny lists, cap) | `test_login_post_allowed_only_to_exact_login_path`, Graal parity cases with initiators |
| R: unaudited writes | TB2→TB7 | One HMAC-chained `write_request` per guard record; ack only after the write; 500-entry backlog blocks writes; write scans refused at half backlog; gate opening is a strict audit record | `test_write_records_are_audited_and_acked_and_audit_failure_blocks` |
| I: credentials leak to model, logs, audit, reports | TB2→TB1/TB5/TB7 | References only (literal keys refused); values added to the redaction set; `authenticate_as_user` returns status facts only and drops the raw message; credential POST bodies, error texts keep only ZAP's code word | `test_setup_auth_never_leaks_credentials`, `test_credential_echo_in_zap_error_is_redacted`, `test_auth_profile_refusals` |
| S: scanning as a real user | TB3→TB4 | `dedicated_test_account: true` mandatory for non-test profiles; write policy must name such a profile on the same host; login verified before writes | `test_real_write_profile_must_be_dedicated_test_account`, `test_write_scan_refused_without_verified_test_account` |
| T: API definition points ZAP at other hosts or local files | TB2→TB3 | File names only from the admin folder (no `..`, no symlink, 5 MB cap); OpenAPI must be JSON and every endpoint is scope-checked before import; URL sources must be in scope; post-import out-of-scope URLs counted and blocked by the guard | `test_import_api_definition_scope_rechecked`, `test_import_disabled_without_policy_dir` |
| E: other users' jobs | TB1→TB2 | Job ownership = immutable owner id (same as scans); admins only for others; per-user and global running limits, per-user queued limit | `test_job_queue_*`, `test_jobs_interrupted_on_restart` |
| I: `/metrics` leaks targets or users | edge | Off by default; 32+ char bearer token compared by hash; counts only; rate-limited; failures audited. `/healthz` returns `{"status":"ok"}` only | `test_healthz_and_metrics_token`, `test_metrics_token_needs_32_chars` |

Residual (round 6):
17. **Write scanning changes data by design.** The controls bound where, when, how fast, as whom and how much; they cannot make a destructive endpoint safe. Controls: the approval items in the write-scanning approval checklist (internal review package) (owner sign-off, test account, window, backups), dry run first.
18. **Authenticated sessions are shared inside one zap-mcp/ZAP pair**: after `setup_auth`, any scanner-role user of that instance can scan as the profile. Control: dedicated instance for the scanner group; profiles are test accounts.
19. **Guard state lives in ZAP global variables**; anyone with the ZAP API key can set `zmg.wo.<n>` or clear counters. Same control as residual 12 (dedicated ZAP, key in the secrets manager); the watchdog closes gates of ended scans every 10 s and the write pump audits every 2 s.
20. **GraphQL/SOAP imports are not pre-parsed** (only OpenAPI JSON is); their endpoints are scope-checked after import and the guard blocks out-of-scope requests.
21. **Audit counts approved requests, not wire requests.** ZAP's re-login resend and the HTTP client's 401 challenge retry happen after the guard and repeat the same approved request (same method, URL, body; only the session token differs). They are not separately audited. Found in the round-6 head-to-head (953 POSTs at the target for 581 audit records, pairs visible at the target); bounded by `wire_factor` in the cap and rate, and by the target-side log the owner keeps during the window.

The internal review package maps the controls to an MCP security card, the OWASP MCP Top 10, ASVS 5.0 and the OWASP LLM Top 10 mappings.

## Round 6g4 changes (0.6.6): Sentinel's round-6g3 findings

| Threat (STRIDE) | Finding | Boundary | Mitigation in 0.6.6 (round 6g4) | Test / evidence |
|---|---|---|---|---|
| T: dead deny or exclusion pattern inside a counted or optional group fails open for that rule | R6g3-L1 | config | One recursive pass over Python's parse tree; unknown nodes refused; seeded differential fuzz test | `test_r6g4_r6g3_l1_*`, `test_r6g4_fuzz_every_accepted_pattern_has_a_witness` |
| T: a file the build job adds, or a swapped SBOM, is published | I-6g3-1 | supply chain | Exactly three files, uploaded by name; SBOM checked against `requirements.lock` | `test_r6g4_publish_uploads_exactly_the_three_named_files`, `test_r6g4_verify_refuses_*` |
| T: a real host slips into a sample (global IP, other ending, nested build folder, UTF-16 file) | I-6g3-2 | config | Root-only skips, global IPs fail, non-UTF-8 fails, fixed fixture list | `test_checker_*`, `test_line_allowlist_is_strict` |
| I: semgrep skips a nested source folder by its built-in list | I-6g3-3 | supply chain | Root-anchored `.semgrepignore` | `test_semgrepignore_skips_only_root_folders` |
| T: a user or a tool call removes the protected names | generic product | config | Profile read once from the installed package; frozen; policy can only add | `test_r6g4_profile_*`, `test_r6g4_no_tool_input_names_the_profile` |

Not reasoned about by the never-matches check (unchanged in kind, now stated): contradictions between lookarounds or word boundaries and what follows (`(?=a)b`). The check refuses rather than accepts when unsure (a dead branch next to a live one, a bounded possessive run), and the owner still reviews every custom pattern (condition 8). The numbered residual-risk count is unchanged: R6g3-L1 is fixed, not carried.

## Round 6g3 changes (0.6.6): Sentinel's round-6g2 findings

| Threat (STRIDE) | Finding | Boundary | Mitigation in 0.6.6 (round 6g3) | Test / evidence |
|---|---|---|---|---|
| T: dead deny or exclusion pattern with an optional item inside the group fails open for that rule | R6g2-L1 | config | The end of a group walks back over items that can match nothing | `test_r6g2_l1_*` |
| I: a source folder named `venv*`, `.tox` or `node_modules` hidden from semgrep or gitleaks | I-6g2-1, I-6g2-8 | supply chain | Excludes anchored to the repository root (tools' own built-in skip lists not overridden) | `test_i6g2_1_*`, `test_i6g2_8_*` |
| T: a compromised build job writes a bad zip with matching SHA256SUMS and gets it signed | I-6g2-3 | supply chain | Read-only `verify` job rebuilds the source zip from the tag before `attest`; `publish` re-checks the sums | `test_i6g2_3_*` |
| T: a real host slips into a sample because the checker is loose | I-6g2-2 | config | `.local` not reserved; per-line exemptions with exact hosts | `test_sample_urls_*`, `test_line_allowlist_is_strict` |

The numbered residual-risk count is unchanged: R6g2-L1 is fixed, not carried.

## Round 6g2 changes (0.6.6): Sentinel's round-6g findings

| Threat (STRIDE) | Finding | Boundary | Mitigation in 0.6.6 (round 6g2) | Test / evidence |
|---|---|---|---|---|
| D: lint-passing lookaround login indicator costs 2 to 56 s per 64 KB response | R6g-L1 | config, TB3 | Lookaround bodies count towards the 1,024-character width cap; alternatives add up in login indicators | `test_r6g_l1_*` (Java on a 512 KB stack) |
| T: dead deny or exclusion pattern behind an optional item fails open for that rule | R6g-L2 | config | Never-match check looks past optional items | `test_r6g_l2_*` |
| E: the job that runs tests and third-party build code could mint attestations | I-6f-7 | supply chain | Attestation in its own job with `id-token`/`attestations` write; build job read-only | `test_i6f7_*` |
| T: a sample or default names a real host, so a copied config scans it | sample URLs | config | Samples, defaults and tests use loopback or reserved names only | `test_sample_url*` |
| I: a source folder named `venv*` hidden from gitleaks | I-6g-1 | supply chain | Venv allow-list anchored to the repository root | `test_i6g1_*` |

The numbered residual-risk count is unchanged: both Lows are fixed, not carried.

## Round 6g changes (0.6.6): Sentinel's round-6f findings

| Threat (STRIDE) | Finding | Boundary | Mitigation in 0.6.6 | Test / evidence |
|---|---|---|---|---|
| D: lint-passing nested fixed-count group repeats overflow Java's stack or take seconds per response | R6f-L1 | config, TB3 | Repeated-group iterations at most 100; longest match through counts at most 1,024 characters; no unbounded repeat (possessive included) in login indicators | `test_r6f_l1_*`, `test_r6g_possessive_*` (Java on a 512 KB stack) |
| D: `(?m)^` treated as anchored under `find()` | R6f-L1 | TB3 | `(?m)` patterns count as unanchored | `test_r6f_l1_multiline_*` |
| T: grouped or atomic possessive form never matches (dead exclusion or deny) | R6f-L2 | config | Never-match check across groups and atomic groups | `test_r6f_l2_*` |
| R: security gate red on every push (scanner sees its own venv), so real findings drown | R6f-L3 | supply chain | Tool venv and downloads outside the checkout; venv folders excluded from semgrep and gitleaks | `test_r6f_l3_*` |
| T: developer install fetches setuptools without a hash | I-6f-3 | supply chain | Build tools from `requirements-build.lock`; `--no-build-isolation` | `test_i6f3_*` |

## Round 6f changes (0.6.5): Sentinel's round-6e findings and the external audit

| Threat (STRIDE) | Finding | Boundary | Mitigation in 0.6.5 | Test / evidence |
|---|---|---|---|---|
| D: admin regex ties up ZAP sender threads (Java case folding, span x unbounded under `find()`) | R6e-L1 | TB3 | Java 25 fold table plus no non-ASCII alternative in a repeat; unanchored span plus unbounded refused | `test_r6e_l1_*` (Java relation checked for every BMP character) |
| D: exclusions and login indicators on uncapped input in ZAP | R6e-L1 | TB3→TB4 | Context exclusion form caps at 2,048 characters (longer counts as excluded); indicator matches must start in the first 65,536 characters; indicator span limit 250 | `test_r6e_l1_capped_*` |
| D: Java stack overflow on lint-passing group repeats | I-6e-3 | TB3 | Unbounded repeats of multi-character groups refused | `test_i6e3_*` |
| T: documented exclusion advice is refused or silently never matches | R6e-L2 | config | Advice names `.{0,99}` only; dead possessive repeats refused | `test_r6e_l2_*` |
| E: token stays valid after role removal | MAU-05 | TB6 | Default `max_lifetime_minutes` 60 | `test_mau05_*` |
| T: tampered image base, unpinned pip, look-alike package | MHE-04, I-6e-7, R8 | supply chain | Base image pinned by digest in both stages; pip hash-pinned; README and SECURITY.md: never from PyPI | `test_mhe04_*`, `test_r8_*` |
| R: no public build evidence or security contact | MSC-02, MPV-03 | supply chain | `.github/workflows/security.yml`, release workflow with SBOM, SHA256SUMS and artifact attestations; `SECURITY.md` | `test_msc02_*`, `test_mpv03_*` |

## Round 6e changes (0.6.4): Sentinel's round-6d findings

| Threat (STRIDE) | Finding | Boundary | Mitigation in 0.6.4 | Test / evidence |
|---|---|---|---|---|
| T/E: requests leave ZAP unchecked while the guard is reinstalled (restart, second instance) | R6d-M1 | TB2→TB3 | Gap-free swap via `.next`; reinstall refused while ZAP is busy without a working guard, CRITICAL alert; write gates closed first | `test_r6d_m1_*`; `lab/live/` |
| R: self-test verdict overwritten by scan traffic | I-6d-2 | TB3 | Separate `zmg.st` variable | `test_i6d2_*` |
| D: admin regex or default exclusion backtracks for seconds on a crafted or long URL | R6d-L1, R6d-L2 | config, TB3 | 2,048-character URL cap before any guard regex; Java-semantics lint; no unbounded repeats in custom exclusions; linear defaults | `test_r6d_l1_*`, `test_r6d_l2_*`; `evidence/java_defaults_6d_vs_6e.txt` |

## Round 6d changes (0.6.3): Sentinel's round-6c findings

| Threat (STRIDE) | Finding | Boundary | Mitigation in 0.6.3 | Test / evidence |
|---|---|---|---|---|
| D: a large definition holds the server lock for minutes; stop is blocked | R6c-L1 | TB1→TB2 | Linear URI scan; work and time budget failing closed; check outside the lock; one import at a time | `test_r6c_l1_*` |
| I/E: `servers` under a key named `properties` escape the pre-check (guard-backstopped) | R6c-L2 | TB2→TB3 | servers collected at any position | `test_r6c_l2_*`; `evidence/corpus-6d.txt` |
| D: admin regex with catastrophic backtracking ties up ZAP sender threads | R6c-L3 | config, TB3 | ReDoS lint at load; write path+query capped before matching | `test_r6c_l3_*`; `evidence/redos-java-timing.txt` |
| I: ZAP logs its API key when given with `-config` | I-6c-8 | TB3 host | Operator guidance (DEPLOYMENT.md): key in config.xml, logs 0600, mask at collector, rotate | docs |

## Round 6c changes (0.6.2): Sentinel's round-6b findings

| Threat (STRIDE) | Finding | Boundary | Mitigation in 0.6.2 | Test / evidence |
|---|---|---|---|---|
| I/E: a definition field the key list did not cover (`discriminator.mapping` absolute URL) makes ZAP's swagger-parser fetch another host outside the guard | R6b-M1 | TB2→TB3→other hosts | Structural URI deny over every key and string value (decoded, normalised); reference keys local only; documentation/OAuth URLs stripped; only plain in-scope http(s) URLs allowed elsewhere; same for URL imports. Backstop N10: JVM proxy props mandatory, reported by the guard, import refused for non-test hosts without them; condition 9 for Membrane | `test_round6c.py::test_r6b_m1_*`, `test_n10_*`; `evidence/lab/lab_m1c_plain.txt` (Sentinel corpus + 118 fuzz cases, 0 out-of-scope requests), `lab_m1c_proxy.txt` |
| I: path/operation `servers` send import-time requests out of scope (guard-blocked) | I-6b-2 | TB3→other hosts | Servers at every level expanded and scope-checked before import | `test_i6b2_*` |
| T: regex alternation widens a "specific" allow-path (`^/ab$\|^/[b-hjkm-wy]\S*$`) | R6b-L1 | config, TB3→TB4 | Parsed with the regex parser; every alternative literal-prefixed (2+), anchored, probe-checked | `test_r6b_l1_*` |
| I/T: template-shaped literal in `session_headers` | I-6b-3 | config | Exactly one `{%json:%}`/`{%header:%}` template | `test_i6b3_*` |
| R: write-log gap acknowledged after one record | I-6b-5 | TB3→TB2→TB7 | Gap latch in ZAP (writes and login POSTs blocked until ZAP restart), gates closed, CRITICAL `write_gap` alert for the SIEM | `test_i6b5_*` |

## Round 6b changes (0.6.1): Sentinel's round-6 findings

| Threat (STRIDE) | Finding | Boundary | Mitigation in 0.6.1 | Test / evidence |
|---|---|---|---|---|
| I/E: definition content makes ZAP fetch other hosts outside the guard (`$ref`, `xsd:import`), incl. other State hosts (SSRF-style, DNS) | R6-M1 | TB2→TB3→other hosts | zap-mcp parses every definition first and refuses any external reference or DOCTYPE; strips `externalDocs`; ZAP imports a staged checked copy; URL imports fetched through the guard (no redirects); ZAP `importUrl` never used. Backstop: condition 9 egress limit (JVM proxy properties cover swagger-parser only) | `test_m1_*`; `evidence/lab/lab_m1.txt` (0 out-of-scope requests), `lab_e9_*.txt` |
| D/T: unmetered ZAP logins (117 in 10 s) lock or load the test account, outside any window | R6-M2 | TB3→TB4 | Guard meters login POST and login-page GET per host: budget, interval, window (profile ∩ write window); real host needs `logged_out_regex`, window, approval; server refuses `setup_auth` / authenticated scans outside the window | `test_m2_*`, parity cases; `evidence/lab/lab_m2.txt` |
| R: writes made but never audited (ack jumps past records after a reload or a transient read error) | R6-M3 | TB3→TB2→TB7 | Ack only audited records; strict pump at install, refuse with a backlog; pump read/audit failure closes every gate; gaps audited as `missing`; test double keeps ZAP globals | `test_m3_*`; Sentinel p4 re-run `evidence/lab/lab_p4.txt` |
| E/R: other ZAP components write while a gate is open; audit attributes them to the scan | R6-L1 | TB3→TB4 | Gate value = scan initiator (2/3), `write_initiator` otherwise; one write scan per host; `write_request` carries initiator, scan id, user, owner | `test_l1_*`; `lab_m1.txt` E2a |
| T: weak allow-path entry widens writes (`^/.*?`, unanchored, query match, `%3b`, `%00`, overlong) | R6-L2 | config, TB3→TB4 | Anchored entries, path-only match, literal prefix + `$` + random-path probe for real hosts; BADPATH extended | `test_l2_*`, parity cases |
| E: queued job runs on stale authorisation | R6-L3 | TB2 | Role/owner re-check per stage, OAuth token expiry, one resume, audited | `test_l3_*` |
| R: writes continue while the SIEM link is down | N6 | TB2→TB7 | Watchdog closes write gates while `require_forwarding` is blocking | `test_n6_*` |
| I: session tokens in results; literal header credentials; credential file via symlink | R6-I4/I5 | TB4→TB1, config | Login session values registered as redaction secrets; template-only `session_headers`; credential files: regular, owner, 0600, `O_NOFOLLOW` | `test_i4_*`, `test_i5_*` |

## Residual risks

There are **21 numbered residual risks**. Items 1 to 16 are listed below. Items 17 to 21 were added in round 6 and are listed under "Round 6 additions" above: 17 write scanning changes data by design, 18 shared authenticated sessions, 19 guard state in ZAP global variables, 20 GraphQL/SOAP imports not pre-parsed, 21 audit counts approved requests, not wire requests. The bullets after item 16 are notes from later rounds, not further numbered risks.

1. **Authenticated scanning** reuses whatever session an operator configured in ZAP. Any scanner-role user of that ZAP instance gets it. Control: dedicated staging-target scanner account with least privilege, separate ZAP instance for authenticated scans, operator procedure. (Org.)
2. **Clients without elicitation** are refused for non-test hosts (`confirm_scans: required`). A client that auto-accepts elicitation defeats the control; use clients that show the prompt to the user.
3. **Pattern-based redaction** cannot find unlabeled secrets or every PII shape (names, street addresses, bare 9-digit numbers without a keyword, custom header names). Since round 5b this matters only for the report files (read by people) and for test hosts in `full` mode: summary mode does not send evidence to the model at all. Residual in summary mode: allow-listed fields come from ZAP rule text and the URL path; a path segment that itself holds personal data (`/member/jane.doe/…`) or an attack string built from a POST value is passed through redaction only.
4. **ZAP API key** grants the full ZAP API to whoever holds it on the host. Control: secrets manager, rotation, host hardening. (Org.)
5. **ZAP-side limits are instance-wide**; a shared ZAP inherits them. Control: dedicated instance.
6. **Write-once log retention** and SOC alerting depend on the central platform. (Org.)
7. **Data classification** of findings, reports and logs is not set. (Org, C-7.)
8. **Exclusion list completeness** depends on the staging target owner's sign-off. (Org, C-8.)
9. **Scan id reuse after a ZAP restart.** Fixed in round 5b (Sentinel R5-L7): records are keyed by a ZAP instance id kept in a ZAP global variable; after a restart old open records are ended as `zap_instance_changed`. Residual: anyone with the ZAP API key can overwrite that variable, which only makes zap-mcp end its own records (fail-safe).
10. **Local profile on a laptop**: theft or malware on the laptop exposes reports and the ZAP key. Controls: BitLocker, EFS, agency endpoint protection.
11. **Rule-generated probe URLs.** Round 4 found that guessed paths bypass ZAP context exclusions. Since round 5 the request guard checks every request against the exclusions on the full URL, so they are rewritten to the `.invalid` sink. Residual: **state change on GET** of a URL that no exclusion names cannot be prevented by any scanner control; the staging target's owner confirms that GET and query-verb URLs are non-destructive (C-8).
12. **Guard is a ZAP-instance-wide script.** Anyone with the ZAP API key or UI can remove it. Every scan re-checks it and the watchdog stops scans when it is gone, but between checks (30 s) a removed guard is not enforced. Control: dedicated ZAP, API key in the secrets manager.
13. **SOC pre-notification and incident response** are procedures, not code.
14. **Audit anchors in the local profile** (Sentinel R5-L5). Start-up refuses a head file or key file in the log's folder for non-test hosts, but on a laptop the HMAC key still comes from the user's environment, so the audited user could recompute a valid local chain. Control: the SIEM copy (forwarding is mandatory and its failure blocks new scans) is the anchor. (Org, C-2.)
15. **Windows system-policy check** (Sentinel R5-M1) parses the owner and DACL and fails closed, but has only been tested with mocks, not on a real Windows host. Control: IT verifies once on a managed laptop that a user-writable policy file is refused.
16. **AJAX spider** (Sentinel R5-L4) has not been exercised live through the guard; WebSocket frames after the handshake are not HttpSender traffic. Control: keep it unused for the staging target or run it once on Juice Shop with the target log first.

- Round 6b/6c: ZAP's own API, for whoever holds the ZAP API key, can still import definitions with external references (ZAP's parsers fetch them outside HttpSender). zap-mcp never does (round 6c structural deny). With the mandatory N10 JVM proxy properties the OpenAPI parser's fetches go through the guard; the SOAP parser (Membrane) ignores them, so keep the key with zap-mcp and ZAP's host egress-limited (condition 9).
- Round 6b: the write gate is bound to the scan's ZAP initiator, not to a scan id (HttpSender has no scan id); a second scan of the same kind in the same ZAP would share it. zap-mcp runs one active scan and one spider at a time; N4 keeps other users off that ZAP during a write window.
- Round 6b: the write cap and login budget live in ZAP global variables for the ZAP process lifetime (R6-I2); a ZAP restart resets them. Restart ZAP per window.
