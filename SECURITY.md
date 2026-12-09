# Security policy

zap-mcp is an independent open-source project maintained by its author. It is not an official product or service of any government agency.

## Supported versions

Only the latest release gets security fixes.

| Version | Supported |
|---|---|
| 0.6.6 | Yes |
| 0.6.5 and earlier | No. Upgrade to 0.6.6. |

## Reporting a vulnerability

Report suspected vulnerabilities privately. Do not open a public issue, pull request or discussion for them.

- **How to report:** use GitHub private vulnerability reporting. It is the only reporting channel. Open the repository's **Security** tab and choose **Report a vulnerability**, or go to <https://github.com/GRCJP/Zap-Secure-MCP/security/advisories/new>. Only the maintainer and you can see the report.
- **Who reads it:** the repository maintainer (GitHub account `@GRCJP`) receives and monitors these reports.

Please include:

- the zap-mcp version or commit, and the profile (local or server);
- what you did, what happened, and what you expected;
- the impact as you see it.

Do not send real credentials, tokens, ZAP API keys or scan results from systems you are not authorised to test. Test only against your own systems or deliberately vulnerable targets such as a local OWASP Juice Shop.

## What happens next

- **Acknowledgement:** within 5 business days.
- **First assessment:** within 10 business days.
- Fixes ship in a new release with a CHANGELOG entry. With your agreement, the advisory credits you once the fix is out.

## Installing safely

- **zap-mcp is not published on PyPI or any other package index.** A package named `zap-mcp` (or anything similar) on PyPI or a mirror is not this project. Never run `pip install zap-mcp` against an index.
- Install only from a pinned commit of this repository, with hash checking, as described in README.md ("Install only from this repository"): check out the tagged commit, then `python -m pip install --require-hashes --no-deps -r requirements-build.lock`, `pip install --require-hashes -r requirements.lock` and `pip install --no-deps --no-build-isolation .` (no step fetches anything without a hash check).
- Each release carries `SHA256SUMS`, a CycloneDX SBOM (`sbom.cdx.json`) and GitHub artifact attestations (build provenance). Check a downloaded file with `sha256sum -c SHA256SUMS` and `gh attestation verify <file> -R GRCJP/Zap-Secure-MCP`.
