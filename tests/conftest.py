import ipaddress
import socket

import pytest
from _r5 import AUDIT_KEY, AUDIT_KEY_ENV

from zap_mcp import config as config_mod
from zap_mcp import protected, redaction

# Round 6g4: the protected-names profile the shared tests run with. It uses only reserved
# names (RFC 2606 / 6761), so the tests behave the same in every package: the public package
# ships no profile, an internal package ships its own (tested by its own tests, which opt
# out of this fixture by module name).
TEST_PROFILE = protected.Profile(
    domains=("examplestate.example", "stategov.example", "state.region.test"),
    labels=("corpnet", "mycorpnet"),
    label_parts=("examplestate",),
    id_keywords=("benefit(?:[ _-]?(?:id|no|number))?", "corpnet[ _-]?id"))
SHIPPED_PROFILE_TESTS = {"test_state_profile"}


@pytest.fixture(autouse=True)
def _r5_isolation(monkeypatch, tmp_path_factory):
    """No test may pick up a real /etc/zap-mcp/policy.json or the user's environment."""
    monkeypatch.setenv(AUDIT_KEY_ENV, AUDIT_KEY)
    monkeypatch.delenv(config_mod.SYSTEM_POLICY_ENV, raising=False)
    missing = tmp_path_factory.mktemp("nopolicy") / "policy.json"
    monkeypatch.setattr(config_mod, "default_system_policy_path", lambda: missing)


@pytest.fixture(autouse=True)
def _test_profile(request, monkeypatch):
    """Round 6g4: every shared test runs with TEST_PROFILE, whatever the package ships."""
    if request.node.module.__name__.rsplit(".", 1)[-1] in SHIPPED_PROFILE_TESTS:
        return
    monkeypatch.setattr(protected, "ACTIVE", TEST_PROFILE)
    monkeypatch.setattr(redaction, "_ID_KEYWORD",
                        redaction._id_keyword_re(TEST_PROFILE.id_keywords))


@pytest.fixture
def no_policy_gate(monkeypatch):
    """Round 5e (R5d-M1): every start now needs the system policy. Tests written before
    that rule, which exercise other config checks (defaults, binds, rule profiles,
    real-target guardrails), opt out of the policy gates with this fixture. The gate itself
    is tested in test_round5e_sentinel5d.py."""
    monkeypatch.setattr(config_mod, "check_policy_required", lambda *a, **k: None)
    # Round 5f (R5e-L1): behind_tls_proxy is decided by the policy; the same tests opt out.
    monkeypatch.setattr(config_mod, "check_server_policy_settings", lambda *a, **k: None)


@pytest.fixture(autouse=True)
def _no_dns(monkeypatch):
    """R5d-L1 resolves real targets when lab ranges exist; tests never hit real DNS.
    Default: resolution fails (warn + audit path). Tests that need an answer patch it."""
    def fail(host, timeout=config_mod.RESOLVE_TIMEOUT_S):
        raise OSError(f"test: no DNS for {host}")
    monkeypatch.setattr(config_mod, "resolve_host", fail)


# ---------------------------------------------------------------- Sentinel R5e-I1
# Session-wide DNS guard: no test may resolve a real name. IP literals (incl. the legacy
# inet_aton spellings 127.1 / 2130706433 / 0x7f.1) are answered by the C library without
# DNS; the loopback names are answered from a stub; every other name is refused and
# recorded, and the autouse fixture below fails the test that tried it, even if the code
# under test caught the error.
_REAL_GETADDRINFO = socket.getaddrinfo
_REAL_GETHOSTBYNAME = socket.gethostbyname
_STUB_LOOPBACK = {"localhost", "localhost.localdomain", "ip6-localhost"}
DNS_ATTEMPTS: list[str] = []


def _loopback_name(h: str) -> bool:
    h = h.lower().rstrip(".")
    return h in _STUB_LOOPBACK or h.endswith(".localhost")


def _guarded_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):  # noqa: A002
    h = host.decode() if isinstance(host, bytes) else (host or "")
    if not h:
        return _REAL_GETADDRINFO(host, port, family, type, proto, flags)
    try:
        return _REAL_GETADDRINFO(host, port, family, type, proto,
                                 flags | socket.AI_NUMERICHOST)
    except socket.gaierror:
        pass
    if _loopback_name(h):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port or 0))]
    DNS_ATTEMPTS.append(h)
    raise socket.gaierror(socket.EAI_NONAME, f"test DNS guard: real lookup of {h!r} refused")


def _guarded_gethostbyname(host):
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    if _loopback_name(host):
        return "127.0.0.1"
    DNS_ATTEMPTS.append(host)
    raise socket.gaierror(socket.EAI_NONAME, f"test DNS guard: real lookup of {host!r} refused")


socket.getaddrinfo = _guarded_getaddrinfo
socket.gethostbyname = _guarded_gethostbyname


@pytest.fixture(autouse=True)
def _dns_guard():
    """Fail any test that tried real DNS for a non-loopback name (Sentinel R5e-I1)."""
    start = len(DNS_ATTEMPTS)
    yield
    tried = DNS_ATTEMPTS[start:]
    if tried:
        pytest.fail(f"test tried real DNS for non-loopback name(s) {sorted(set(tried))} "
                    "(Sentinel R5e-I1: stub DNS in every test)", pytrace=False)
