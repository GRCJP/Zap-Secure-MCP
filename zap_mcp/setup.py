"""Interactive setup: pick a profile, write its config, print the MCP client entry.

    python -m zap_mcp setup            # asks Local or Server
    python -m zap_mcp setup --profile local|server

Two named profiles share this one package (your approving authority can vet each on its own):
  zap-mcp-local   stdio, laptop, single user          -> config.local.json
  zap-mcp-server  streamable HTTP + OAuth (Entra ID)   -> config.server.json
No secret is ever written: the ZAP API key stays in an environment variable or a
secrets-manager file, and OAuth needs no client secret on this server.
"""
from __future__ import annotations

import json
import os
import sys
from collections.abc import Callable
from pathlib import Path

PROFILES = {"local": "zap-mcp-local", "server": "zap-mcp-server"}
CONFIG_NAMES = {"local": "config.local.json", "server": "config.server.json"}
DEFAULT_HOST = "staging.example.com"
# Round 5 (Sentinel H-3): matched by zap-mcp in Python AND by the ZAP request guard
# against the full URL (path + query), raw and percent-decoded, case-insensitive.
_VERBS = (r"delete|remove|destroy|purge|deactivate|disable|terminate|revoke|wipe|drop|erase"
          r"|truncate|cancel|close|suspend|lock|ban|reject|approve|submit|confirm|finali[sz]e"
          r"|execute|publish|transfer|import|upload")
_QUERY_VERBS = (_VERBS + r"|reset|logout|logoff|signout|signoff|pay|send|update|save|create"
                r"|insert|edit|put|post|patch|set|add|grant")
# camelCase verb after a lower-case letter or digit (userDelete, doDelete). Case-sensitive
# on purpose ((?-i:...)): "Delete" must start a new word, so "/undeleted" is not hit.
_CAMEL_VERBS = (r"(?-i:[a-z0-9](Delete|Remove|Destroy|Purge|Deactivate|Disable|Terminate|Revoke"
                r"|Wipe|Drop|Erase|Truncate|Cancel|Close|Suspend|Lock|Ban|Reject|Approve|Submit"
                r"|Confirm|Finali[sz]e|Execute|Publish|Transfer|Import|Upload|Logout|Logoff"
                r"|Signout|Signoff))(?=$|[/?#;&=._A-Z-])")
_QUERY_KEYS = (r"(action|op|operation|do|cmd|command|method|_method|mode|task|event|verb|submit"
               r"|function|fn)")
DEFAULT_EXCLUSIONS = [
    r"(?i)/(log|sign)[-_]?(out|off)",                                # logout, log-out, signoff
    r"(?i)/session/(end|destroy|close|terminate|kill|expire)",
    rf"(?i)/({_VERBS})",                                             # /delete..., /cancel
    rf"(?i)[_.-]({_VERBS})(?=$|[/?#;&=._-])",                        # user-delete, user_delete
    # Round 6e (Sentinel R6d-L2): the next three are written so Java's regex engine does
    # linear work. Only the FIRST key=, /admin/ or /status/ of each &- or #-separated run is
    # tried (a possessive *+ skips to it), because its tail contains every later one, so
    # they match exactly the same URLs as the round-6d forms.
    rf"(?i)(?:&|(?:^|[&#])(?:(?![?;]{_QUERY_KEYS}=)[^&#])*+[?;]){_QUERY_KEYS}=[^&#]*"
    rf"({_QUERY_VERBS})",                                            # ?action=delete
    r"(?i)/(reset|forgot|change|update)[-_]?(password|passwd|pwd)|/reset(?=$|[/?#;._-])"
    r"|/unsubscribe",
    r"(?i)^(?:(?!/admin/).)*+/admin/.*(delete|remove|destroy|purge|deactivate|reset|disable"
    r"|cancel|close)",
    r"(?i)/(payment|checkout|pay|transfer|refund|purchase|billing)",
    r"(?i)/(send-email|send-sms|sendmail|notify|email|sms|invite)",
    # Round 5b (Sentinel R5-L2): GET shapes that passed both checks.
    rf"(?i)[?&;]({_VERBS}|logout|logoff|signout|signoff|reset)(?=$|[=&#;])",  # ?delete=1, ?logout
    rf"(?i);({_VERBS})(?=$|[/?#;&=._-])",                            # /users/1;delete
    _CAMEL_VERBS,                                                    # userDelete, doDelete
    r"(?i)/(password|passwd|pwd)[-_/]?(reset|update|change|set)",   # /password/update
    # Round 5c (Sentinel R5b-L6): shapes still passing in 5b.
    r"(?i)/(withdraw|archive|unarchive|assign|reassign|unassign)(?=$|[/?#;&=._-])",
    r"(?i)[?&;](action|op|operation|do|cmd|command|method|mode|task)=(del|rm|rem|archive"
    r"|withdraw|assign)(?=$|[&#;])",                                  # ?op=del
    r"(?i)(?:^|#)(?:(?!/(?:status|state)[/?])[^#])*+/(status|state)[/?][^#]*?"
    r"(set|change|update|close|closed|to)(?=$|[=&#;/])",
    r"(?i)/set[-_]?(status|state)",                                   # /setStatus
    # Round 5d (Sentinel R5b-L6 carried): more GET state-change shapes.
    r"(?i)/(escalate|reopen|merge|sign|unlock|toggle)(?=$|[/?#;&=])",  # not /signin, /sign-in
    r"(?i)[?&;](enabled?|active)=(false|0|off|no)(?=$|[&#;])",       # ?enabled=false
]

Ask = Callable[[str, str], str]

ANCHOR_DEFAULT = (r"\\anchor.example.com\zap-mcp\zap-mcp-audit.head.json"
                  if os.name == "nt" else "/var/lib/zap-mcp-anchor/zap-mcp-audit.head.json")


def tty_ask(question: str, default: str = "") -> str:
    """Prompt on stderr so stdout stays clean."""
    suffix = f" [{default}]" if default else ""
    print(f"{question}{suffix}: ", end="", file=sys.stderr, flush=True)
    answer = sys.stdin.readline().strip()
    return answer or default


def is_interactive() -> bool:
    return sys.stdin.isatty() and sys.stderr.isatty()


def choose_profile(ask: Ask) -> str:
    while True:
        a = ask("Local (laptop, stdio) or Server (HTTP + OAuth)? [l/s]", "l").strip().lower()
        if a in ("l", "local", "1", "stdio"):
            return "local"
        if a in ("s", "server", "2", "http"):
            return "server"
        print("Please answer l (local) or s (server).", file=sys.stderr)


def _base(ask: Ask) -> dict:
    host = ask("Approved target host", DEFAULT_HOST).strip().lower()
    test = ask("Optional test host scanned over http, e.g. localhost:3000 (blank = none)", "")
    report_dir = ask("Report folder (keep it on an encrypted volume)",
                     str(Path.home() / "ZAP-reports"))
    cfg: dict = {
        "zap_url": ask("ZAP API URL (loopback)", "http://127.0.0.1:8080"),
        "zap_api_key_source": {"type": "env", "name": "ZAP_API_KEY"},
        "context_name": "Staging",
        "allowed_hosts": [host],
        "exclusion_regexes": list(DEFAULT_EXCLUSIONS),
        "report_dir": report_dir,
        "zap_report_dir": None,
        # R5b-L3: the audit log lives in a sibling folder, never inside report_dir.
        "audit": {"file": str(Path(str(Path(report_dir)).rstrip("\\/") + "-audit")
                              / "zap-mcp-audit.log"),
                  "max_bytes": 10485760, "backup_count": 20,
                  "hmac_key_source": {"type": "env", "name": "ZAP_MCP_AUDIT_KEY"},
                  # R5-L5: never beside the log. Put it on another host or a share the
                  # scanner account cannot rewrite (edit this path before first use).
                  "head_file": ANCHOR_DEFAULT,
                  "syslog": {"host": "siem.example.com", "port": 6514,
                             "protocol": "tls"}},
        "max_active_scan_minutes": 120,
        "max_spider_minutes": 30,
        "max_rule_minutes": 10,
        "scan_thread_per_host": 2,
        "scan_delay_ms": 0,
        "active_scan_rules": "conservative",
        "confirm_scans": "required",
        "request_guard": "required",
        "allowed_methods": ["GET", "HEAD", "OPTIONS"],
        "spider_forms": False,
        "evidence_mode": "summary",
        "redact_phone": True,
        "scan_policy_name": "zap-mcp-Staging",
    }
    if test.strip():
        test_host = test.strip().lower()
        cfg["allowed_hosts"].append(test_host.split(":")[0])
        cfg["test_hosts_allow_http"] = [test_host]
    return cfg


def build_local(ask: Ask) -> dict:
    cfg = {"mode": "stdio", **_base(ask)}
    user = ask("Name to record in the audit log (blank = your OS login)", "")
    if user.strip():
        cfg["stdio_user"] = user.strip()
    return cfg


def build_server(ask: Ask) -> dict:
    cfg = {"mode": "http", **_base(ask)}
    tenant = ask("Entra tenant id (GUID)", "00000000-0000-0000-0000-000000000000")
    api_id = ask("API app registration client id (GUID)", "11111111-1111-1111-1111-111111111111")
    public_url = ask("Public HTTPS URL of this server's /mcp endpoint",
                     "https://zap-mcp.example.com/mcp")
    cfg.update({
        "bind_host": ask("Bind address (127.0.0.1 behind a TLS proxy)", "127.0.0.1"),
        "bind_port": int(ask("Bind port", "8765")),
        "behind_tls_proxy": True,
        "allowed_http_hosts": [public_url.split("/")[2]],
        "oauth": {
            "issuer": f"https://login.microsoftonline.com/{tenant}/v2.0",
            "jwks_url": f"https://login.microsoftonline.com/{tenant}/discovery/v2.0/keys",
            "tenant_id": tenant,
            "audience": [api_id, f"api://{api_id}"],
            "resource_server_url": public_url,
            "required_scopes": ["Scan.Access"],
            "scopes_supported": [f"api://{api_id}/Scan.Access"],
            "scanner_roles": ["ZapMcp.Scanner"],
            "viewer_roles": ["ZapMcp.Viewer"],
            "admin_roles": ["ZapMcp.Admin"],
            "max_lifetime_minutes": 60,
        },
    })
    return cfg


def client_snippet(profile: str, config_path: Path, cfg: dict) -> dict:
    if profile == "local":
        return {"mcpServers": {PROFILES["local"]: {
            "command": sys.executable,
            "args": ["-m", "zap_mcp", "--mode", "stdio", "--config", str(config_path)],
            "env": {"ZAP_MCP_NOTE": "ZAP_API_KEY comes from your user environment, not here"},
        }}}
    oauth = cfg.get("oauth", {})
    return {"mcpServers": {PROFILES["server"]: {
        "type": "http",
        "url": oauth.get("resource_server_url", "https://zap-mcp.example/mcp"),
        "oauth": {"note": "discovered from /.well-known/oauth-protected-resource; the client "
                          "runs authorization code + PKCE against Entra ID",
                  "scopes": oauth.get("scopes_supported", [])},
    }}}


def write_config(cfg: dict, path: Path, force: bool = False) -> None:
    if path.exists() and not force:
        raise SystemExit(f"{path} already exists. Use --force to replace it.")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump({k: v for k, v in cfg.items() if v is not None}, fh, indent=2)
        fh.write("\n")


def run_setup(profile: str | None = None, out_dir: Path | None = None, force: bool = False,
              ask: Ask | None = None, out=None) -> tuple[Path, dict]:
    out = out or sys.stdout
    if ask is None:
        if not is_interactive():
            raise SystemExit("setup is interactive; run it in a terminal.")
        ask = tty_ask
    profile = profile or choose_profile(ask)
    cfg = build_local(ask) if profile == "local" else build_server(ask)
    path = (out_dir or Path.cwd()) / CONFIG_NAMES[profile]
    write_config(cfg, path, force)
    snippet = client_snippet(profile, path.resolve(), cfg)
    print(f"Wrote {path} (profile {PROFILES[profile]}).", file=out)
    print("Add this to your MCP client configuration:", file=out)
    print(json.dumps(snippet, indent=2), file=out)
    if profile == "local":
        print("Set ZAP_API_KEY and ZAP_MCP_AUDIT_KEY (32+ random characters) in your user "
              "environment (not in any file), then restart the MCP client.", file=out)
        print("Scanning a non-test host from a laptop also needs the admin-owned system "
              "policy (/etc/zap-mcp/policy.json, or %ProgramData%\\zap-mcp\\policy.json) "
              "deployed by IT; see DEPLOYMENT.md.", file=out)
    else:
        print("Register the API app in Entra ID (app roles ZapMcp.Scanner / ZapMcp.Viewer, "
              "scope Scan.Access); see DEPLOYMENT.md.", file=out)
    return path, snippet


def cli() -> None:
    """Entry point for the zap-mcp-setup command."""
    import argparse

    p = argparse.ArgumentParser(prog="zap-mcp-setup")
    p.add_argument("--profile", choices=["local", "server"])
    p.add_argument("--force", action="store_true")
    a = p.parse_args()
    run_setup(profile=a.profile, force=a.force)
