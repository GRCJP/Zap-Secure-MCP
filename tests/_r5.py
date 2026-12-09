"""Round 5 test helpers: the settings a non-test host now requires (Sentinel M-2)."""
import json

from zap_mcp import config as config_mod
from zap_mcp.setup import DEFAULT_EXCLUSIONS

AUDIT_KEY_ENV = "ZAP_MCP_TEST_AUDIT_KEY"
AUDIT_KEY = "test-only-audit-hmac-key-0123456789abcdef"  # test fixture, not a secret


def real_target_extras() -> dict:
    return {"exclusion_regexes": list(DEFAULT_EXCLUSIONS),
            "audit": {"hmac_key_source": {"type": "env", "name": AUDIT_KEY_ENV},
                      "syslog": {"host": "127.0.0.1", "port": 6514, "protocol": "tcp"}}}


def with_real_target(cfg: dict) -> dict:
    """Fill in the M-2 requirements unless the test set them itself."""
    out = dict(cfg)
    for k, v in real_target_extras().items():
        out.setdefault(k, v)
    return out


def install_system_policy(tmp_path, monkeypatch, hosts, **extra):
    """An admin-owned system policy for stdio tests (ownership check stubbed)."""
    p = tmp_path / "system-policy.json"
    p.write_text(json.dumps({"allowed_hosts": list(hosts), **extra}), encoding="utf-8")
    monkeypatch.setenv(config_mod.SYSTEM_POLICY_ENV, str(p))
    monkeypatch.setattr(config_mod, "admin_owned", lambda path: True)
    # R5c-M1: ZAP_MCP_POLICY is honoured only for root / Administrator.
    monkeypatch.setattr(config_mod, "running_as_admin", lambda: True)
    return p

# The real resolver, captured before the autouse no-DNS stub in conftest replaces it.
REAL_RESOLVE_HOST = config_mod.resolve_host
REAL_DEFAULT_POLICY_PATH = config_mod.default_system_policy_path
