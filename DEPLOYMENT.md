# Deploying zap-mcp: two options, one package

zap-mcp ships as one Python package with two named profiles. They differ only in how an MCP client reaches the server and how the caller is identified. Scope policy, rule allow-list, ZAP-side limits, redaction, scan ownership and the hash-chained audit trail are identical. Your approving authority can vet each profile separately; this document gives each its own section.

| | Option A: `zap-mcp-local` | Option B: `zap-mcp-server` |
|---|---|---|
| Transport | stdio: the MCP client starts `python -m zap_mcp` as a child process | streamable HTTP at `https://<host>/mcp` |
| Network listener | none | 127.0.0.1:8765 behind a TLS reverse proxy (or native TLS) |
| Identity | the OS account running the client (`stdio_user`) | Entra ID user from the OAuth access token |
| Authorisation | `stdio_role` (default scanner) | app roles `ZapMcp.Scanner` / `ZapMcp.Viewer` |
| Tokens | none | Entra-issued JWTs, at most 60 min accepted by default (set the Entra access token lifetime to 60 min or less), PKCE flow run by the client |
| Audit | local hash-chained file (+ optional syslog/HTTPS forwarding) | hash-chained file + RFC 5424 syslog over TLS to the SIEM |
| Example config | `config.local.example.json` | `config.server.example.json` |
| Users | one | a team |

Tier: your approving authority decides. A tiering rule that treats servers making outbound calls as higher risk applies to both profiles, because ZAP sends scan traffic to the staging target in both, so even the local profile most likely stays in the highest tier for active scanning. What the local profile removes is the network attack surface (no listener, no bearer tokens, no shared identity), which closes F-1 (static tokens), F-7 and the multi-user parts of F-2/F-13 by construction.

## Deployment diagram (for your approving authority)

```mermaid
flowchart LR
  subgraph Laptop["Option A - zap-mcp-local (one Windows laptop / scanner host)"]
    CA["MCP client\n(Claude Desktop / Grok)"] -- "stdio (child process)" --> ZL["zap-mcp\nmode=stdio"]
    ZL -- "ZAP API, X-ZAP-API-Key\nhttp://127.0.0.1:8080" --> ZAPL["ZAP 2.17.x\n(loopback only)"]
    ZL -- "0700 dir / 0600 files\nBitLocker or EFS" --> RL[("Reports +\naudit log")]
  end
  subgraph DC["Option B - zap-mcp-server (internal VM)"]
    PX["TLS reverse proxy\n:443"] -- "http 127.0.0.1:8765" --> ZS["zap-mcp\nmode=http\nOAuth resource server"]
    ZS -- "ZAP API, loopback" --> ZAPS["ZAP 2.17.x daemon\n(dedicated)"]
    ZS --> RS[("Report store\nencrypted volume")]
    SM["Secrets manager"] -. "ZAP_API_KEY env" .-> ZS
  end
  CB["MCP client\n(remote)"] -- "HTTPS + Bearer JWT" --> PX
  CB -- "OAuth 2.1 auth code + PKCE" --> IDP["Entra ID"]
  ZS -. "JWKS (signing keys)" .-> IDP
  ZS -- "RFC 5424 syslog over TLS :6514" --> SIEM[("Central log platform\nwrite-once retention")]
  ZAPL -- "scan traffic (allow-listed host only)" --> STAGE["staging target"]
  ZAPS -- "scan traffic (allow-listed host only)" --> STAGE
```

---

## Option A: zap-mcp-local (laptop, stdio)

1. Install ZAP 2.17.x. Keep the API on 127.0.0.1 (Tools > Options > API). Use a ZAP instance dedicated to these scans, because zap-mcp sets ZAP-wide duration and thread limits.
2. Install zap-mcp (see README Quick start) and run `python -m zap_mcp setup --profile local`. It writes `config.local.json` and prints the client entry below.
3. Set the ZAP key for your user only: `setx ZAP_API_KEY <key>` (or a file readable only by you via `zap_api_key_source`). Never in the client config.
4. Put the report folder on BitLocker or EFS; zap-mcp restricts it to your account plus SYSTEM and Administrators with a protected DACL through pywin32 (round 5c/5d; README, Report store). Keep the audit log in a separate folder (setup uses `<report_dir>-audit`).
   Test hosts (Sentinel R5b-H1): only loopback, or lab hosts/ranges IT names in the system policy (`lab_test_hosts`, `lab_test_ranges`; ranges at most /24 or /64, private, no real targets, no `*.examplestate.example`, `*.stategov.example`, `*.state.region.test`, `*.corpnet.*`, `*.mycorpnet.*` or `examplestate` lab names, nor names ending in the policy's `lab_denied_suffixes` (list your internal suffixes there); ranges only inside RFC 1918 / fc00::/7, never TEST-NET, 198.18/15 or other reserved space; a range that contains the DNS answer for a real target is refused, and a failed lookup is audited; R5c-L3, R5d-L1); with a policy installed, loopback must be listed there too.
   **Condition (Sentinel R5c-M1/L1): the system policy is mandatory on every managed device.** Since round 5e (R5d-M1) **every** start refuses without it, in both profiles and every mode; `legacy_static_tokens` is always refused without it; since round 5f (R5e-L1) the server profile has no exception either: install the policy on the server host too, with `"allow_behind_tls_proxy": true` if TLS ends at a proxy (only a developer machine running the local profile may use `dev_no_system_policy` with loopback test hosts). Deploy it at the default path, root/Administrators-owned with every parent folder root-owned and not group/world-writable; `ZAP_MCP_POLICY` is ignored unless zap-mcp runs as root/Administrator. Never list `localhost` in a production device policy.
5. **IT deploys the system policy** (required before any non-test host can be scanned from a laptop; Sentinel M-2): `<ProgramData>\zap-mcp\policy.json` on Windows (zap-mcp finds ProgramData with the Known Folder API, `SHGetKnownFolderPath(FOLDERID_ProgramData)`, not the environment variable, and refuses to start if it cannot), `/etc/zap-mcp/policy.json` on Linux/macOS, pushed by MDM/GPO, owned by Administrators/root and read-only for users. On Linux do not add extended POSIX ACLs to the file or its folders (zap-mcp refuses them); on macOS zap-mcp cannot see ACLs, so confirm with `ls -le`. On Windows zap-mcp reads the file's and folder's owner and DACL (pywin32 only; no PowerShell fallback since round 5c) and refuses unless the owner is SYSTEM/Administrators/TrustedInstaller and no other account has a write-type right (Sentinel R5-M1; tested with mocks only, so IT should confirm once on a managed laptop that a user-writable copy is refused). Caps the policy leaves out default to the built-in values, not unlimited (R5-L6):
   ```json
   {"allowed_hosts": ["staging.example.com"],
    "allowed_rule_profiles": ["conservative"],
    "max": {"max_active_scan_minutes": 120, "scan_thread_per_host": 2},
    "lab_denied_suffixes": ["courts.example", "lottery.example", "region.test", "*.corp.*", "corp.local"],
    "allow_behind_tls_proxy": false}
   ```
   `lab_denied_suffixes` above is the recommended starting denylist (round 5f): add your agency's internal suffixes and AD `.local` domains; `*.label.*` matches a label anywhere; any other wildcard form or an empty entry is refused at start-up (round 5g). Built in already: `*.examplestate.example`, `*.stategov.example`, `*.state.region.test`, `*.corpnet.*`, `*.mycorpnet.*`, any `examplestate` label. Set `allow_behind_tls_proxy` to true only on a server whose TLS ends at a proxy you control (round 5f, R5e-L1). Prefer an IP literal for `bind_host`; a name is resolved once at start-up and the server binds that numeric address (round 5g, R5f-L1).
   zap-mcp refuses to start if the file is missing (every mode and profile; only the local-profile developer exception remains) or writable by the user, including through a Linux POSIX access ACL or a default ACL on a folder (round 5f).
6. Set `ZAP_MCP_AUDIT_KEY` (32+ random characters, from the vault, rotated with the ZAP key) and configure `audit.syslog` to the agency collector: both are required for non-test hosts.
7. Use the local profile only on an **agency-managed device** (no BYOD), ideally inside a VM or container that holds ZAP, zap-mcp and the report folder.

Claude Desktop (`%APPDATA%\Claude\claude_desktop_config.json`) or any stdio MCP client such as Grok:

```json
{
  "mcpServers": {
    "zap-mcp-local": {
      "command": "C:\\Users\\<you>\\zap-mcp\\.venv\\Scripts\\python.exe",
      "args": ["-m", "zap_mcp", "--mode", "stdio",
               "--config", "C:\\Users\\<you>\\zap-mcp\\config.local.json"]
    }
  }
}
```

`--mode stdio` is explicit because the client is not a terminal: zap-mcp never prompts there and exits with an error if the mode is missing. The process inherits `ZAP_API_KEY` from your user environment. Logs go to the audit file, never to stdout (stdout carries the MCP protocol).

Proven on the box: an MCP SDK stdio client ran zap_status, setup_context, four spiders, an elicitation-confirmed active scan, get_alerts and export_report (html, sarif, json) against ZAP 2.17.1 and Juice Shop (evidence/laptop/).

## Option B: zap-mcp-server (HTTP + OAuth)

1. **Entra ID app registration (IdP admins).**
   - Register an API app "zap-mcp". Set `accessTokenAcceptedVersion: 2` in the manifest so tokens carry the v2 issuer.
   - Expose an API: Application ID URI `api://<api-client-id>`, delegated scope `Scan.Access`.
   - App roles: `ZapMcp.Scanner` and `ZapMcp.Viewer`; assign groups. Set "Assignment required" on the enterprise app so unassigned users get no token.
   - Register the MCP client as a public client (no secret) with exact redirect URIs, authorization code + PKCE only (no implicit grant). These are the OAuth 2.1 baseline items from C-1; they live in the IdP, not in this server.
2. **Host.** An internal VM. ZAP daemon on 127.0.0.1:8080 started by a service wrapper that reads the API key from the secrets manager. zap-mcp as a service user, `bind_host: 127.0.0.1`, behind the TLS proxy (or native TLS with `tls_cert_file`/`tls_key_file`). `0.0.0.0` and `::` are refused.
3. **Config.** Start from `config.server.example.json` (or `python -m zap_mcp setup --profile server`): tenant id, audience (`<api-client-id>` and `api://<api-client-id>`), `resource_server_url` = the public `https://…/mcp`, syslog collector with its CA file. Python 3.13 checks certificates strictly (RFC 5280): the collector's CA certificate must carry a keyUsage extension, and the server certificate needs the collector's DNS name or IP in subjectAltName. Agency PKI certificates normally do; a hand-made test CA without keyUsage is refused (seen in the first live run).
4. **Run.** `ZAP_API_KEY` from the vault, then `python -m zap_mcp --mode http --config /etc/zap-mcp/config.server.json`. Example systemd unit:

```ini
[Service]
User=zapmcp
EnvironmentFile=/run/zap-mcp/zap.env        # written by the secrets-manager agent, 0600
ExecStart=/opt/zap-mcp/.venv/bin/python -m zap_mcp --mode http --config /etc/zap-mcp/config.server.json
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/srv/zap-mcp /var/log/zap-mcp /var/lib/zap-mcp
```

Remote MCP client entry (clients that support remote servers with OAuth discover the IdP from `/.well-known/oauth-protected-resource` and run PKCE themselves):

```json
{
  "mcpServers": {
    "zap-mcp-server": {
      "type": "http",
      "url": "https://zap-mcp.example.com/mcp",
      "oauth": {
        "clientId": "<public client app id>",
        "scopes": ["api://<api-client-id>/Scan.Access"]
      }
    }
  }
}
```

(Claude Desktop: Settings > Connectors > Add custom connector with the URL; Claude Code: `claude mcp add --transport http zap-mcp-server https://zap-mcp.example.com/mcp`. Field names in JSON configs differ between clients; the URL and scope are what matter.)

What the server checks on every request: signature against Entra's JWKS, issuer, audience, `exp`/`nbf`/`iat`, lifetime ≤ 60 min (`max_lifetime_minutes`, default 60 since 0.6.5), tenant (mandatory), scope `Scan.Access` (mandatory), `oid` present, not an app-only token, and an app role (`ZapMcp.Viewer`, `ZapMcp.Scanner`, `ZapMcp.Admin`). Missing scope or role: 403. Viewers get read-only tools for their own scans; scanners can scan; admins can also read and stop other users' scans. Per-client rate limits (429) and per-user tool-call limits apply. Create the `ZapMcp.Admin` app role for the team lead only. Proven on the box against a local stand-in IdP (RSA key, JWKS, minted tokens): no token, expired token, wrong audience, forged signature, missing role and missing scope were each rejected with 401 and audited; a viewer was refused scans; a scanner ran the full flow; audit records reached a local syslog-over-TLS collector with an intact hash chain (evidence/server/). A real Entra tenant was not available for the test.

## Both options

- ZAP API key rotation: README "ZAP API key rotation" (every 30 days or sooner).
- Evidence mode: leave `evidence_mode` at `summary` (it is forced for the staging target). The AI model gets findings without evidence; analysts open the exported report in the report folder for the evidence. Use `full` only on a local test target such as Juice Shop.
- Dedicated ZAP per deployment: zap-mcp loads a request guard script and changes spider/scan options ZAP-wide. Restrict ZAP's API to loopback (`api.addrs` = 127.0.0.1) and don't use that ZAP for anything else.
- Audit: HMAC key (`audit.hmac_key_source`) from the vault, `audit.head_file` on another host or share (start-up refuses it, or a key file, anywhere under the log folder's parent (the log folder, its subfolders, the parent and siblings) for non-test hosts; Sentinel R5-L5 / R5b-L5), SIEM forwarding live before first use (`audit.require_forwarding` is forced on for non-test hosts: new scans are refused while forwarding has failed for 60 s; `zap_status` shows forwarder health). Verify with `tools/verify_audit_chain.py --require-mac --head …`.
- Exclusions: the shipped list is a starting point; the staging target's application owner signs off the final list (C-8).
- Data classification of findings, reports and audit logs: a decision for your approving authority (C-7). Under summary mode the model-facing data is rule metadata and URL paths; the report files carry the evidence and get the report-store classification.
- Authenticated scanning: dedicated staging-target test account, defined by the admin as an `auth_profiles` entry in the system policy with credential references (env var or 0600 file filled by the secrets manager), verified with `setup_auth`; never typed into an MCP client (round 6).
- **JVM proxy properties: MANDATORY for the staging target's ZAP (round 6c, Sentinel N10).** Start ZAP's JVM with `-Dhttp.proxyHost=127.0.0.1 -Dhttp.proxyPort=<ZAP port> -Dhttps.proxyHost=127.0.0.1 -Dhttps.proxyPort=<ZAP port> -Dhttp.nonProxyHosts=` (empty). ZAP's OpenAPI parser fetches referenced documents with its own HTTP client, outside ZAP's HttpSender; with these properties those fetches come back through ZAP's own proxy and the request guard blocks anything out of scope, including fetches triggered through ZAP's API by a key holder (lab `evidence/lab/lab_m1c_proxy.txt`). Use the reference launcher `deploy/zap-start.sh` (runs `java -D... -jar zap-<version>.jar` directly; no API key on the command line), or the equivalent in a container entrypoint. Do **not** rely on `zap.sh` plus `~/.ZAP/.ZAP_JVM.properties` alone: `zap.sh` reads only that file's first line, and any `-Xmx` argument on the `zap.sh` command line replaces it entirely, silently dropping the proxy properties. Self-test: the guard reports the JVM's proxy settings when zap-mcp installs it; `install_guard` and `scan_capabilities` show `jvm_proxy` (`ok` and why), and zap-mcp **refuses API imports** while any allowed host is not a test host and the check fails (proxy host not loopback, port not ZAP's, `nonProxyHosts` unset or not empty). After every ZAP upgrade, confirm `jvm_proxy.ok` is true. **Why `nonProxyHosts` must be empty, not a loopback list (verified):** the JDK (`sun.net.spi.DefaultProxySelector`, JDK 21/25) uses `localhost|127.*|[::1]|0.0.0.0|[::0]` when the property is unset and **appends that list to any non-empty value**; only the empty string turns it off. `127.*` is a glob on the host *name*, not on the resolved address, so a DNS name such as `127.x.example` that resolves to any address is fetched directly, outside ZAP and the guard. Lab `evidence/lab/nph/nph-result.txt` (private namespace, `/etc/hosts` maps `127.evil.test` to a non-proxy listener): with `-Dhttp.nonProxyHosts=` every fetch went to the proxy (ZAP); with `localhost|127.*|[::1]`, with `localhost|127.0.0.1|[::1]` and with the property unset, `127.evil.test` and `127.0.0.2` went **direct**. So a loopback exemption can reach a non-loopback host, and zap-mcp's N10 check accepts only an empty value (`jvm_proxy.ok` false otherwise; API import for non-test hosts refused). Cost: the AJAX spider cannot run on an N10 ZAP (Selenium reaches geckodriver on loopback through the same JVM settings and fails to start: round-6c lane `evidence/h2h-r6c/r6-strict`, 850 alerts / 9 types without it vs 1816 / 15 with a loopback list in `evidence/h2h-r6c/r6`). For the staging target keep the AJAX spider unused (THREAT-MODEL residual 16), or run it from a separate ZAP that has no N10 and is never used for API import of non-test hosts.
- API import and condition 9: zap-mcp (since 0.6.2) refuses any definition that contains a URI outside the approved scope anywhere (structural deny, round 6c; README). The SOAP parser (Membrane SOA Model) ignores the JVM proxy properties, so ZAP's API key holder could still make ZAP fetch WSDL/XSD imports directly: keep the ZAP API key with zap-mcp only and limit ZAP's host egress to the staging target at the network layer (condition 9, still required). zap-mcp stages checked definitions under `report_dir/.zap-mcp-guard/imports`; ZAP must be able to read that folder (as it already does for the guard script; `zap_report_dir` maps it for a container).
- SIEM alert rules (condition 4, round 6c): page on `write_gap` (CRITICAL, `alert: true`, `siem_rule: ZAPMCP-WRITE-GAP`: the guard's write log skipped a sequence number; zap-mcp closed every write gate and the guard blocks writes and login POSTs until ZAP is restarted), `write_request` with `kind: missing`, `write_pump` with `ok: false`, `job_principal_refused`, and `api_import` refusals whose reason starts with `jvm_proxy` (N10 missing). Investigate a write gap before restarting ZAP: only a ZAP API key holder can create one.
- **ZAP writes its API key to its own logs (Sentinel I-6c-8).** ZAP 2.17.1 logs `Setting config api.key = <key>` to stdout (`zap.out`) and `<ZAP home>/zap.log` when the key is passed with `-config api.key=...`; the command line is also visible in the process list. Operators: (1) never pass `-config api.key` on the command line; put `api.key` into `config.xml` in the ZAP home from the secrets manager before start (as `deploy/zap-start.sh` expects), and on the staging build confirm once that `zap.log` and the service's stdout carry no key line; (2) keep the ZAP home and its logs readable only by the ZAP service account (0700/0600) and classify them like the audit logs (condition 7); (3) if ZAP logs are shipped to the SIEM, drop or mask `api.key` lines at the collector; (4) if a key ever appears in a log, rotate it (README "ZAP API key rotation") and purge the rotated files (`zap.log.1` ...). zap-mcp itself never logs the key.
- **N11 (round 6d, R6c-L1): bounded definition check.** zap-mcp 0.6.3 checks API definitions in linear time with a work and time budget (10 s; nodes, depth, URI-like values, references, token length) and outside its main lock, so `stop_active_scan` is never blocked by an import; a definition over any bound is refused. Admins with very large definitions split them. ZAP's own import (after the check) can still take time; stopping ZAP remains the kill switch for ZAP itself.
- **N12 (Sentinel, N10 impact): the AJAX spider and N10.** With `-Dhttp.nonProxyHosts=` empty the AJAX spider cannot start (Selenium reaches geckodriver on loopback through the JVM proxy). Either accept reduced single-page-app coverage on the staging target's ZAP, or run API imports on a separate strict-N10 ZAP and keep the AJAX spider off the staging target's write/auth ZAP. Do not relax `nonProxyHosts` to make Selenium work.
- **N13 (round 6e, Sentinel R6d-M1): one zap-mcp per ZAP; the guard swap.** Run exactly one zap-mcp per ZAP instance. zap-mcp 0.6.4 replaces its guard without a gap (the new copy is enabled as `zap-mcp-request-guard.next` before the old copy is removed) and refuses to reinstall while ZAP reports running active scans, spiders or the AJAX spider unless a working guard is loaded (enabled, self-test blocked). SIEM: page on `guard_reinstall_refused` (CRITICAL, `alert: true`, `siem_rule: ZAPMCP-GUARD-ABSENT`): ZAP was sending with no working guard. Then stop the scans in ZAP or restart ZAP (under change control) and run `setup_context` again. ZAP does not report proxied browser traffic or other API clients' requests as scans, so keep ZAP's proxy and API to zap-mcp only (conditions 1 and 7). A failed `setup_context` ("did not block the self-test request") still means: do not scan until it succeeds.
- **N14 (round 6e, Sentinel R6d-L1/L2): regexes and URL length.** The guard blocks any request whose full URL exceeds 2,048 characters (`url_length`) before any regex runs. zap-mcp refuses at load: more than one unbounded repeat in an allow/deny path, any unbounded backtracking repeat in a custom exclusion (ZAP's context check runs exclusions on URLs of any length) or login indicator (whole response bodies), alternation or variable-width repeats inside repeats, and adjacent overlapping repeats, all with Java's case-insensitive matching (README "Round 6e"). The staging target's owner still signs off every pattern (condition 8). The built-in default exclusions are linear in Java (measured in the internal round-6e review).
- **I-6d-1: API import URL budget.** Each URL in a definition is counted twice toward the `MAX_URIS` budget of 100,000 URI-like matches (once by each of the two URI patterns), so a definition with more than about 50,000 in-scope URLs is refused (fails closed). Split very large definitions.
- Admin regexes (round 6d, R6c-L3): write `allow_paths`/`deny_paths`, exclusions and login indicators run in Java inside ZAP; zap-mcp refuses ReDoS-prone patterns at load (`zap_mcp/regexlint.py`; README "Round 6d"). The staging target's owner still reviews every pattern (condition 8).
- ZAP connection-level authentication (round 6b, R6-I3): configure no NTLM/Digest/connection auth in ZAP for the staging target; the write accounting's wire factor (4) assumes there is none.
- Write scanning and authenticated scanning windows (round 6b): the write cap and the login budget are counted per ZAP process; start a fresh ZAP (new session) for each approved window.
- Write scanning (round 6): off unless the system policy has a `write_scanning` entry approved by your approving authority (owner sign-off, test account, window, backups; the write-scanning approval checklist (internal review package)). On a laptop, leave it to the managed system policy; never put write keys in the user config (refused).
- Jobs and baselines (round 6): sqlite database next to the audit log by default (`jobs.db`, 0600). One server process per database. Postgres is not built in: for a multi-instance deployment run one zap-mcp + ZAP pair per scanner group (ZAP itself is single-instance), which is the recommended scale-out unit anyway; a Postgres `JobStore` would be an additional reviewed module, not a config switch.
- Health and metrics (round 6, server profile): `GET /healthz` for liveness probes; `GET /metrics` only with `metrics.token_source` (32+ chars, from the vault) and the scraper's bearer token.

## Container (round 6)

`deploy/Dockerfile` builds a non-root (uid 10001) image of zap-mcp only, installing dependencies from `requirements.lock` and the build backend from `requirements-build.lock` (setuptools, round 6e; pip, round 6f) with `--require-hashes`; the build backend is removed from the image after the build. Both `FROM` lines pin `python:3.13-slim` by digest (`sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7`, the multi-platform index, Python 3.13.18, read from Docker Hub on 2026-12-08; round 6f, MHE-04). Mirror that image into the agency registry under the same digest, and update both lines together when the base image is patched. Mount `/etc/zap-mcp/config.json` and the root-owned system policy read-only, the report and audit folders as volumes, and secrets from the orchestrator's secret store as files (0600) referenced by `*_source` / `*_ref` keys. Run ZAP as its own container on a private network with `api.addrs` limited to the zap-mcp container and the API key from the same secret store. The ZAP container's entrypoint must start the JVM with the mandatory N10 proxy properties (`-Dhttp.proxyHost=127.0.0.1 -Dhttp.proxyPort=<ZAP port> -Dhttps.proxyHost=127.0.0.1 -Dhttps.proxyPort=<ZAP port> -Dhttp.nonProxyHosts=`, as in `deploy/zap-start.sh`), and its network policy allows egress to the staging target only (condition 9). Pin the base image by digest. Helm: not shipped (cost vs. benefit for a single-team deployment); a chart needs a Deployment (replicas 1 per ZAP), a NetworkPolicy that allows egress only to ZAP, the IdP and the SIEM, read-only root filesystem, and the probes above.
- Upgrade from 0.6.5 to 0.6.6 (round 6g): no ZAP context change. Rewrite any custom regex the stricter lint refuses (nested group repeats over 100 iterations, matches longer than 1,024 characters, `(?m)` with spans and an unbounded repeat, unbounded repeats in login indicators, dead possessive or atomic groups); the start-up error names it. Developer installs: install `requirements-build.lock` first and zap-mcp with `--no-deps --no-build-isolation` (README "Quick start").
- Upgrade from 0.6.4 to 0.6.5 (round 6f): remove the `Staging` context in ZAP (or restart ZAP) once, because the exclusion form in the context changed (over-long URLs now count as excluded in ZAP too) and `setup_context` will not reuse the old context. Rewrite any custom regex the stricter lint refuses (the start-up error names it). Tokens issued for more than 60 minutes are refused by default: set the Entra access token lifetime to 60 minutes or less (or use CAE) rather than raising `max_lifetime_minutes`.
- Upgrade from 0.5.0: remove the `Staging` context in ZAP (or restart ZAP) once; the exclusions are now `(?s…)` and `setup_context` will not reuse the old context. A ZAP restart is detected (instance id in a ZAP global variable) and ends the old instance's open scan records.
