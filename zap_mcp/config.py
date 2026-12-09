"""Load settings for either transport mode.

mode "stdio" (zap-mcp-local, laptop, single user): no network listener, no tokens; the
  user is the OS account (or stdio_user) for audit attribution.
mode "http" (zap-mcp-server): streamable HTTP with OAuth 2.x access tokens (Entra ID).

The ZAP API key never comes from the config file: it comes from a secret source
(environment variable by default, or a 0600 file a secrets-manager agent writes).
"""
from __future__ import annotations

import getpass
import hashlib
import ipaddress
import json
import os
import re
import socket
import stat
import sys
from dataclasses import dataclass, field
from pathlib import Path, PurePath, PureWindowsPath
from urllib.parse import urlsplit

from . import protected, rules
from .auth import validate_token_hashes
from .capability import Capabilities, CapabilityError, load_capabilities
from .guard import SAFE_METHODS
from .oauth import MAX_LIFETIME_DEFAULT, ROLE_ADMIN, ROLE_SCANNER, ROLE_VIEWER, OAuthSettings
from .policy import Policy, validate_hosts
from .setup import DEFAULT_EXCLUSIONS

_LOOPBACK_NAMES = {"localhost"}
MODES = ("stdio", "http")


def _warn(msg: str) -> None:
    # stderr only: in stdio mode stdout carries the MCP protocol.
    print(f"zap-mcp WARNING: {msg}", file=sys.stderr)


def _is_loopback(host: str) -> bool:
    if host.lower() in _LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


@dataclass(frozen=True)
class Settings:
    zap_url: str
    zap_api_key: str = field(repr=False)
    policy: Policy
    context_name: str
    report_dir: Path
    audit_log: Path
    user_token_hashes: dict[str, str]
    bind_host: str
    bind_port: int
    max_active_scan_minutes: int = 120
    max_spider_minutes: int = 30
    allowed_http_hosts: tuple[str, ...] = field(default=())
    scan_policy_name: str = "zap-mcp-Staging"
    zap_report_dir: str | None = None  # report_dir as ZAP sees it (e.g. /zap/wrk in Docker)
    # --- round 4 ---
    mode: str = "http"
    stdio_user: str = ""
    stdio_role: str = ROLE_SCANNER
    oauth: OAuthSettings | None = None
    legacy_static_tokens: bool = False
    legacy_token_roles: dict[str, str] = field(default_factory=dict)
    tls_cert_file: str | None = None
    tls_key_file: str | None = None
    tls_key_password_env: str | None = None
    behind_tls_proxy: bool = False
    audit_max_bytes: int = 10 * 1024 * 1024
    audit_backup_count: int = 20
    audit_syslog: dict | None = None
    audit_https_sink: dict | None = None
    state_file: Path | None = None
    rule_profile: str = "conservative"
    active_scan_rules: tuple[int, ...] | None = rules.CONSERVATIVE  # None = all rules
    zap_side_limits: bool = True
    scan_thread_per_host: int = 2
    scan_delay_ms: int = 0
    max_rule_minutes: int = 10
    spider_threads: int = 2
    redact_phone: bool = True
    redact_cards: bool = True
    confirm_scans: str = "required"   # "required" | "if_supported" | "off" (test hosts only)
    zap_api_key_source: str = "env:ZAP_API_KEY"
    # --- round 5 (Sentinel review) ---
    request_guard: str = "required"            # "required" | "off" (test hosts only)
    allowed_methods: tuple[str, ...] = SAFE_METHODS
    spider_forms: bool = False                 # H-1: never process/post forms by default
    # --- round 5b: what tool results return to the model (C-7 / F-9) ---
    evidence_mode: str = "summary"             # "summary" | "full" (test hosts only)
    min_zap_version: str = "2.17.0"
    auth_failures_per_minute: int = 20         # M-5, per client address
    requests_per_minute: int = 600             # M-5, per client address
    tool_calls_per_minute: int = 60            # M-5, per user
    audit_hmac_key: bytes | None = field(default=None, repr=False)
    audit_head_file: Path | None = None
    # R5-L5: scanner tools are refused while central forwarding is failing (non-test: true)
    audit_require_forwarding: bool = False
    redaction_timeout_seconds: int = 120       # L-2
    max_text_report_mb: int = 20               # L-2: html/sarif reports redacted as text
    system_policy: str | None = None           # M-2: admin-owned policy file in force
    system_policy_sha256: str | None = None    # R5c-M1: audited at start-up
    startup_warnings: tuple[str, ...] = ()     # R5c-M1/L1: audited at start-up
    # Sentinel R5f-L1: the numeric address resolved and checked at load; uvicorn binds this,
    # never the name (no second resolution at bind time).
    bind_address: str = "127.0.0.1"
    # Round 6: policy-controlled capabilities, job queue, metrics.
    capabilities: Capabilities = field(default_factory=Capabilities)
    jobs_db: Path | None = None
    jobs_max_running_global: int = 1
    jobs_max_running_per_user: int = 1
    jobs_max_queued_per_user: int = 10
    metrics_token_sha256: str | None = field(default=None, repr=False)

    @property
    def all_test_hosts(self) -> bool:
        return self.policy.allowed_hosts <= self.policy.http_hosts


# ZAP's PolicyManager.ILLEGAL_POLICY_NAME_CHRS
_ILLEGAL_POLICY_CHARS = set('/`?*\\<>|":\t\n\r')


def check_scan_policy_name(name: str) -> str:
    if not name or len(name) > 100 or any(c in _ILLEGAL_POLICY_CHARS for c in name):
        raise SystemExit(f"scan_policy_name {name!r} is empty, too long or has characters "
                         "ZAP does not allow in policy names.")
    if name.strip().lower() == "default policy":
        raise SystemExit("scan_policy_name must not be ZAP's shared 'Default Policy'.")
    return name


def check_zap_url(url: str) -> str:
    """The API key travels to this URL, so allow plain http only to loopback."""
    parts = urlsplit(url)
    host = parts.hostname or ""
    if parts.scheme not in ("http", "https") or not host or parts.username or parts.password:
        raise SystemExit(f"zap_url must be http(s)://host:port, got {url!r}.")
    if parts.scheme == "http" and not _is_loopback(host):
        raise SystemExit("zap_url uses plain http to a non-loopback host; the ZAP API key would "
                         "travel unencrypted. Run ZAP on 127.0.0.1 or use https.")
    return url.rstrip("/")


def _int_capped(raw: dict, key: str, lo: int, hi: int) -> int:
    return _int_setting(raw, key, SETTING_DEFAULTS[key], lo, hi)


def _int_setting(raw: dict, key: str, default: int, lo: int, hi: int) -> int:
    value = int(raw.get(key, default))
    if not lo <= value <= hi:
        raise SystemExit(f"{key} must be between {lo} and {hi}.")
    return value


def load_zap_api_key(raw: dict) -> tuple[str, str]:
    """Return (key, description). Sources: env var (default) or a 0600 file.

    A secrets manager feeds either one, e.g. an Azure Key Vault / CyberArk agent that
    exports the variable into the service environment, or a CSI/agent-mounted file.
    """
    src = raw.get("zap_api_key_source") or {"type": "env", "name": "ZAP_API_KEY"}
    kind = src.get("type", "env")
    if kind == "env":
        name = str(src.get("name", "ZAP_API_KEY"))
        key = os.environ.get(name, "")
        if not key:
            raise SystemExit(f"Set the {name} environment variable (do not put it in the "
                             "config).")
        return key, f"env:{name}"
    if kind == "file":
        path = Path(str(src.get("path", "")))
        try:
            st = path.stat()
        except OSError:
            raise SystemExit(f"zap_api_key_source file {path} is missing.") from None
        if os.name == "posix" and st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise SystemExit(f"zap_api_key_source file {path} is readable by other users; "
                             "chmod 600 it.")
        key = path.read_text(encoding="utf-8").strip()
        if not key:
            raise SystemExit(f"zap_api_key_source file {path} is empty.")
        return key, f"file:{path}"
    raise SystemExit("zap_api_key_source.type must be 'env' or 'file'.")


def load_secret(src: dict | None, what: str) -> bytes | None:
    """A secret from {"type": "env", "name": ...} or {"type": "file", "path": ...} (0600)."""
    if not src:
        return None
    kind = src.get("type", "env")
    if kind == "env":
        name = str(src.get("name", ""))
        val = os.environ.get(name, "")
        if not name or not val:
            raise SystemExit(f"{what}: set the {name or '<name>'} environment variable.")
        return val.encode("utf-8")
    if kind == "file":
        path = Path(str(src.get("path", "")))
        try:
            st = path.stat()
        except OSError:
            raise SystemExit(f"{what}: file {path} is missing.") from None
        if os.name == "posix" and st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise SystemExit(f"{what}: file {path} is readable by other users; chmod 600 it.")
        val = path.read_text(encoding="utf-8").strip()
        if not val:
            raise SystemExit(f"{what}: file {path} is empty.")
        return val.encode("utf-8")
    raise SystemExit(f"{what}: type must be 'env' or 'file'.")


_UNSPECIFIED = {ipaddress.ip_address("0.0.0.0"), ipaddress.ip_address("::")}  # noqa: S104 # nosec B104 - the values refused


def _resolves_to_unspecified(host: str) -> bool:
    """Sentinel M-6: "0", "000.000.000.000" and "0x0" are not IP literals to Python's
    ipaddress module but the OS resolver maps them to 0.0.0.0. Ask the resolver."""
    h = host.strip("[]")
    try:
        if ipaddress.ip_address(h).is_unspecified:
            return True
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(h, None, proto=socket.IPPROTO_TCP,
                                   flags=socket.AI_NUMERICHOST)
    except socket.gaierror:
        try:
            infos = socket.getaddrinfo(h, None, proto=socket.IPPROTO_TCP)
        except socket.gaierror:
            return False  # does not resolve: uvicorn will fail to bind
    for info in infos:
        try:
            if ipaddress.ip_address(str(info[4][0]).split("%")[0]) in _UNSPECIFIED:
                return True
        except ValueError:
            continue
    return False


def check_bind(raw: dict) -> tuple[str, str | None, str | None, bool, str, bool]:
    """C-6: refuse wildcard binds; a non-loopback bind needs TLS here or at a proxy.
    Sentinel R5f-L1: ``bind_host`` is resolved exactly once; the first resolved address is
    the one checked and the one uvicorn binds (returned as ``bind_address``), so a name
    whose answer changes between load and bind cannot move the listener."""
    bind_host = str(raw.get("bind_host", "127.0.0.1")).strip()
    if not bind_host or _resolves_to_unspecified(bind_host):
        raise SystemExit("bind_host resolves to 0.0.0.0 / :: (all interfaces) and is refused. "
                         "Bind to 127.0.0.1 behind a TLS proxy, or to one specific interface.")
    addrs = bind_addresses(bind_host)
    if not addrs:
        raise SystemExit(f"bind_host {bind_host!r} does not resolve to an IP address; use an "
                         "IP literal such as 127.0.0.1 (Sentinel R5f-L1).")
    if any(a.is_unspecified for a in addrs):
        raise SystemExit("bind_host resolves to 0.0.0.0 / :: (all interfaces) and is refused.")
    bind_address = str(addrs[0])
    loopback = all(a.is_loopback for a in addrs)
    cert, key = raw.get("tls_cert_file"), raw.get("tls_key_file")
    if bool(cert) != bool(key):
        raise SystemExit("Set both tls_cert_file and tls_key_file, or neither.")
    proxy = raw.get("behind_tls_proxy") is True
    if not loopback:
        if raw.get("allow_non_loopback_bind") is not True:
            raise SystemExit("bind_host is not loopback. Keep it on 127.0.0.1 behind a TLS "
                             "proxy, or set allow_non_loopback_bind: true with TLS.")
        if not cert and not proxy:
            raise SystemExit("A non-loopback bind needs native TLS (tls_cert_file and "
                             "tls_key_file) or behind_tls_proxy: true.")
        if proxy and not cert:
            _warn("behind_tls_proxy is set: tokens reach this port in clear text. Make sure "
                  "only the TLS proxy can connect to it (host firewall / security group).")
    return bind_host, cert, key, proxy, bind_address, loopback


def _http_test_hosts(entries) -> tuple[frozenset[str], tuple[tuple[str, int], ...]]:
    hosts, ports = [], []
    for entry in entries or []:
        host, _, port = str(entry).partition(":")
        hosts.append(host)
        if port:
            if not port.isdigit():
                raise ValueError(f"Invalid port in test_hosts_allow_http entry {entry!r}.")
            ports.append((host.strip().lower().rstrip("."), int(port)))
    return (validate_hosts(hosts) if hosts else frozenset()), tuple(ports)


# ------------------------------------------------------------- Sentinel R5b-H1
# A "test host" relaxes every real-target guardrail, so it may only be the machine itself
# (loopback) or a lab host/range that the ADMIN system policy names. A user config can
# never declare anything else, and never extend the policy's host list.
LOOPBACK_NAMES = frozenset({"localhost"})


def bind_addresses(host: str) -> list:
    """Resolve a bind host once: an IP literal via ``ipaddress``, anything else (``127.1``,
    ``2130706433``, ``0x7f.1``, ``localhost.``, /etc/hosts names) via ``getaddrinfo``.
    Returns ``ipaddress`` objects in resolver order; [] if it does not resolve."""
    h = host.strip().strip("[]")
    try:
        return [ipaddress.ip_address(h)]
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(h, None, proto=socket.IPPROTO_TCP)
    except (OSError, UnicodeError):
        return []
    out: list = []
    for info in infos:
        try:
            a = ipaddress.ip_address(str(info[4][0]).split("%")[0])
        except ValueError:
            return []
        if a not in out:
            out.append(a)
    return out


def bind_is_loopback(host: str) -> bool:
    """Sentinel R5e-L1: loopback only if every resolved address is loopback; an
    unresolvable name is non-loopback (needs more, not less)."""
    addrs = bind_addresses(host)
    return bool(addrs) and all(a.is_loopback for a in addrs)


def url_host_is_loopback(host: str) -> bool:
    """Loopback test for URL hosts (OAuth issuer / JWKS) without DNS: names, IP literals and
    the legacy IPv4 spellings ``inet_aton`` accepts (``127.1``, ``2130706433``, ``0x7f.1``)."""
    h = host.strip().lower().rstrip(".").strip("[]")
    if h in LOOPBACK_NAMES or h.endswith(".localhost") or h == "localhost.localdomain":
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        pass
    if h and all(c in "0123456789abcdefx." for c in h):
        try:
            return ipaddress.ip_address(socket.inet_aton(h)).is_loopback
        except OSError:
            return False
    return False


def is_loopback_host(host: str) -> bool:
    h = host.strip().lower().rstrip(".").strip("[]")
    if h in LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(h).is_loopback   # 127.0.0.0/8 and ::1
    except ValueError:
        return False


def policy_lab_hosts(sp: dict | None) -> tuple[frozenset[str], tuple]:
    """Admin-named lab test hosts (exact names) and ranges (CIDR, IP literals only)."""
    if not sp:
        return frozenset(), ()
    names = frozenset(validate_hosts(sp["lab_test_hosts"])) if sp.get("lab_test_hosts") \
        else frozenset()
    try:
        nets = tuple(ipaddress.ip_network(str(n), strict=True)
                     for n in sp.get("lab_test_ranges", []))
    except ValueError as exc:
        raise SystemExit(f"System policy lab_test_ranges is invalid: {exc}") from None
    return names, nets


# Sentinel R5c-L3: sanity limits on the admin's lab entries (an admin typo, or a substituted
# policy, must not turn a real network or a state host into a "test host").
MAX_LAB_PREFIX = {4: 24, 6: 64}
# Sentinel R5d-L1: names that can never be "lab" hosts. Round 6g4: they are no longer
# hard-coded; they come from the operator's protected-names profile (zap_mcp/protected.py,
# shipped as zap_mcp/protected_names.json by an organisation's internal package; the
# public package ships none) plus the system policy's lab_denied_suffixes.
# Only RFC 1918 (IPv4) and unique-local (IPv6) space may be a lab range: this excludes
# public, CGNAT, loopback, link-local (incl. 169.254.169.254), multicast, reserved and the
# documentation / benchmarking ranges (TEST-NET-1/2/3, 198.18.0.0/15, 2001:db8::/32 ...).
LAB_NETS = tuple(ipaddress.ip_network(n) for n in
                 ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"))
RESOLVE_TIMEOUT_S = 3.0


_SUFFIX_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*"
                        r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def denied_suffixes(raw) -> tuple[str, ...]:
    """Round 5g (Sentinel info): validate ``lab_denied_suffixes``. Accepted forms: a DNS
    suffix (``courts.example``, ``.corp.local``; a leading dot is ignored) or ``*.label.*`` for
    one label anywhere (``*.corp.*``). Anything else (``*.corp.local``, ``*.corp``, ``corp.*``,
    ``*corp*``, ``*.*``, empty) is refused: an ineffective entry must not look effective."""
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise SystemExit("lab_denied_suffixes must be a list of strings.")
    out = []
    for x in raw:
        v = str(x).strip().lower() if isinstance(x, str) else ""
        if v.startswith("*.") and v.endswith(".*") and _SUFFIX_RE.match(v[2:-2] or "-") \
                and "." not in v[2:-2]:
            out.append(v)
            continue
        plain = v.lstrip(".").rstrip(".")
        if plain and "*" not in v and _SUFFIX_RE.match(plain):
            out.append(plain)
            continue
        raise SystemExit(
            f"lab_denied_suffixes entry {x!r} is not valid (round 5g). Accepted forms: a DNS "
            "suffix such as \"courts.example\" or \".corp.local\" (matches the name and every "
            "subdomain), or \"*.label.*\" such as \"*.corp.*\" (matches that label anywhere). "
            "Other wildcards and empty entries are refused.")
    return tuple(out)


def _real_domain(host: str, extra: tuple[str, ...] = ()) -> bool:
    """``extra`` are the policy's ``lab_denied_suffixes``: a DNS suffix (``courts.example``,
    ``corp.local``), or (round 5f) ``*.label.*`` for a label anywhere (``*.corp.*``). Round
    6g4: the protected names themselves come from the shipped profile (protected.active())."""
    return protected.active().protects(host, extra)


def _lab_net_ok(n) -> bool:
    return any(n.version == a.version and n.subnet_of(a) for a in LAB_NETS)


def resolve_host(host: str, timeout: float = RESOLVE_TIMEOUT_S) -> list[str]:
    """Best-effort A/AAAA lookup with a time limit (R5d-L1). Raises OSError on failure."""
    import concurrent.futures
    import socket
    ex = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    try:
        fut = ex.submit(socket.getaddrinfo, host, None)
        infos = fut.result(timeout=timeout)
    except concurrent.futures.TimeoutError:
        raise OSError(f"DNS lookup of {host} timed out") from None
    except (OSError, UnicodeError) as exc:
        raise OSError(f"DNS lookup of {host} failed ({type(exc).__name__})") from None
    finally:
        ex.shutdown(wait=False)
    return sorted({str(i[4][0]) for i in infos})


def lab_policy_problems(sp: dict) -> list[str]:
    names, nets = policy_lab_hosts(sp)
    real = validate_hosts(sp["allowed_hosts"])
    extra = denied_suffixes(sp.get("lab_denied_suffixes"))
    out = []
    for n in nets:
        if n.prefixlen < MAX_LAB_PREFIX[n.version]:
            out.append(f"lab_test_ranges {n} is wider than /{MAX_LAB_PREFIX[n.version]}")
        elif not _lab_net_ok(n):
            out.append(f"lab_test_ranges {n} is not private address space (only RFC 1918 "
                       "10/8, 172.16/12, 192.168/16 or IPv6 fc00::/7; reserved, documentation, "
                       "link-local, loopback and CGNAT ranges are refused)")
        hit = sorted(h for h in real if _in_lab_range(h, (n,)))
        if hit:
            out.append(f"lab_test_ranges {n} contains real target(s) {hit}")
    if nets:
        # R5d-L1: a real target listed by NAME must not resolve into a lab range.
        for h in sorted(real):
            try:
                ipaddress.ip_address(h)
                continue
            except ValueError:
                pass
            try:
                ips = resolve_host(h)
            except OSError as exc:
                _startup_warn(f"R5d-L1: could not resolve real target {h} to check it is "
                              f"outside lab_test_ranges ({exc}); IT must confirm it by hand")
                continue
            for n in nets:
                inside = [ip for ip in ips if _in_lab_range(ip, (n,))]
                if inside:
                    out.append(f"lab_test_ranges {n} contains real target {h} "
                               f"(resolves to {inside})")
    for h in sorted(names):
        if h in real:
            out.append(f"lab_test_hosts {h} is also a real target in allowed_hosts")
        if _real_domain(h, extra):
            out.append(f"lab_test_hosts {h} is a protected or denied internal name "
                       f"(protected-names profile: {protected.active().describe()}; or "
                       "lab_denied_suffixes)")
    return out


def _in_lab_range(host: str, nets: tuple) -> bool:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False   # names are never resolved here (no DNS-based trust)
    return any(ip in n for n in nets)


def test_host_problems(http_hosts: frozenset[str], sp: dict | None) -> list[str]:
    """Why these declared test hosts are not allowed ([] = all allowed)."""
    names, nets = policy_lab_hosts(sp)
    bad = []
    for h in sorted(http_hosts):
        if h in names or _in_lab_range(h, nets):
            continue
        if is_loopback_host(h):
            if sp is None or h in validate_hosts(sp["allowed_hosts"]):
                continue
            bad.append(f"{h} (loopback, but the system policy does not list it)")
            continue
        bad.append(h)
    return bad


# --------------------------------------------------------------------------- M-2
SYSTEM_POLICY_ENV = "ZAP_MCP_POLICY"


FOLDERID_PROGRAM_DATA = "62AB5D82-FDC1-4DC3-A9DD-070D1D495D97"


def _known_folder_guid(guid: str):
    """A ctypes GUID structure for SHGetKnownFolderPath (buildable on any OS)."""
    import ctypes
    import uuid

    class GUID(ctypes.Structure):
        _fields_ = [("Data1", ctypes.c_uint32), ("Data2", ctypes.c_uint16),
                    ("Data3", ctypes.c_uint16), ("Data4", ctypes.c_ubyte * 8)]
    u = uuid.UUID(guid)
    return GUID(u.time_low, u.time_mid, u.time_hi_version,
                (ctypes.c_ubyte * 8).from_buffer_copy(u.bytes[8:]))


def windows_program_data() -> str:  # pragma: no cover - needs a real Windows host
    """Sentinel R5d-M1: ProgramData from the Known Folder API (SHGetKnownFolderPath,
    FOLDERID_ProgramData), never from the user's ProgramData environment variable."""
    import ctypes
    guid = _known_folder_guid(FOLDERID_PROGRAM_DATA)
    out = ctypes.c_wchar_p()
    windll = ctypes.windll  # type: ignore[attr-defined,unused-ignore]
    hr = windll.shell32.SHGetKnownFolderPath(ctypes.byref(guid), 0, None, ctypes.byref(out))
    try:
        if hr != 0 or not out.value:
            raise OSError(f"SHGetKnownFolderPath(FOLDERID_ProgramData) failed ({hr})")
        return str(out.value)
    finally:
        windll.ole32.CoTaskMemFree(out)


def default_system_policy_path() -> Path:
    if os.name == "nt":
        try:
            base = windows_program_data()
        except Exception as exc:  # noqa: BLE001 - no trustworthy path: refuse (fail closed)
            raise SystemExit(f"Cannot find ProgramData with the Known Folder API "
                             f"({type(exc).__name__}); refusing to start (Sentinel R5d-M1).") \
                from None
        return Path(base) / "zap-mcp" / "policy.json"
    return Path("/etc/zap-mcp/policy.json")


def _has_posix_acl(p: Path) -> bool:
    """Sentinel R5d/R5e info: an extended POSIX ACL (Linux ``system.posix_acl_access`` xattr)
    can grant a user write despite the mode bits, and a default ACL on a folder
    (``system.posix_acl_default``) is inherited by files created later; both are refused.
    Linux only; macOS ACLs
    (``chmod +a``) are not detected (documented)."""
    lister = getattr(os, "listxattr", None)
    if lister is None:
        return False
    try:
        names = lister(str(p))
    except OSError:
        return False
    # round 5f: a default ACL on a folder is refused too (files created later inherit it).
    return "system.posix_acl_access" in names or "system.posix_acl_default" in names


def admin_owned(path: Path) -> bool:
    """True if the current user cannot change the file or its folder.

    POSIX (Sentinel R5c-M1): the file and **every** folder up to ``/`` (for the path as
    given and for its resolved target) owned by root (uid 0) and not group- or
    world-writable. Another account's file no longer counts. A sticky world-writable
    folder such as ``/tmp`` is refused too. Windows (Sentinel R5-M1): owner and DACL of the
    file and its folder are read (pywin32 only; R5b-M2) and must be admin-only
    (``windows_admin_owned``); untested on a real Windows host."""
    try:
        if os.name == "posix":
            given = Path(os.path.abspath(path))
            chain = {given, *given.parents, path.resolve(), *path.resolve().parents}
            for p in chain:
                st = p.stat()
                if st.st_uid != 0 or st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                    return False
                if _has_posix_acl(p):
                    return False
            return True
        return windows_admin_owned(path)  # Sentinel R5-M1: real owner/DACL check
    except OSError:
        return False


# ---------------------------------------------------------------- Windows ACL (R5-M1)
# Accounts that may own or write the system policy: SYSTEM, BUILTIN\Administrators,
# TrustedInstaller. Any other account with a write-type right on the file or its folder
# (the user, Users, Authenticated Users, Everyone, CREATOR OWNER on the object, ...) makes
# the policy user-controlled, so it is refused. Deny ACEs are ignored (that can only make
# the check stricter). NOT tested on a real Windows host: the logic is tested with mocked
# pywin32 only (tests/test_round5b_sentinel5.py); pywin32 is required (R5b-M2).
TRUSTED_SIDS = frozenset({
    "S-1-5-18",                                                    # SYSTEM
    "S-1-5-32-544",                                                # Administrators
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",  # TrustedInstaller
})
_SDDL_ALIASES = {"SY": "S-1-5-18", "BA": "S-1-5-32-544", "BU": "S-1-5-32-545",
                 "AU": "S-1-5-11", "WD": "S-1-1-0", "CO": "S-1-3-0", "CG": "S-1-3-1",
                 "IU": "S-1-5-4", "PU": "S-1-5-32-547", "LA": "", "OW": "S-1-3-4"}
# Write-type access bits for files/folders: write data/add file, append/add subdir,
# write EA, delete child, write attributes, DELETE, WRITE_DAC, WRITE_OWNER, GENERIC_ALL,
# GENERIC_WRITE, MAXIMUM_ALLOWED.
_WRITE_MASK = (0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x10000 | 0x40000 | 0x80000
               | 0x10000000 | 0x40000000 | 0x02000000)
_SDDL_RIGHTS = {"GA": 0x10000000, "GR": 0x80000000, "GW": 0x40000000, "GX": 0x20000000,
                "FA": 0x1F01FF, "FR": 0x120089, "FW": 0x120116, "FX": 0x1200A0,
                "RC": 0x20000, "SD": 0x10000, "WD": 0x40000, "WO": 0x80000,
                "CC": 0x1, "DC": 0x2, "LC": 0x4, "SW": 0x8, "RP": 0x10, "WP": 0x20,
                "DT": 0x40, "LO": 0x80, "CR": 0x100,
                "KA": 0xF003F, "KR": 0x20019, "KW": 0x20006, "KX": 0x20019}


class AclError(ValueError):
    """The security descriptor could not be read or parsed (fail closed)."""


def _sid(token: str) -> str:
    if token.upper().startswith("S-1-"):
        return token.upper()
    if token.upper() in _SDDL_ALIASES and _SDDL_ALIASES[token.upper()]:
        return _SDDL_ALIASES[token.upper()]
    raise AclError(f"unknown SID alias {token!r}")


def _rights(text: str) -> int:
    if text.lower().startswith("0x"):
        return int(text, 16)
    if len(text) % 2:
        raise AclError(f"bad rights {text!r}")
    mask = 0
    for i in range(0, len(text), 2):
        code = text[i:i + 2].upper()
        if code not in _SDDL_RIGHTS:
            raise AclError(f"unknown right {code!r}")
        mask |= _SDDL_RIGHTS[code]
    return mask


def sddl_problems(sddl: str) -> list[str]:
    """Why this security descriptor (SDDL) is NOT admin-only; [] = admin-only."""
    m = re.search(r"O:([A-Za-z]{2}|S-1-[0-9-]+)", sddl)
    if not m:
        raise AclError("no owner in security descriptor")
    problems = []
    owner = _sid(m.group(1))
    if owner not in TRUSTED_SIDS:
        problems.append(f"owner {owner} is not SYSTEM/Administrators/TrustedInstaller")
    start = sddl.find("D:")
    if start < 0:
        raise AclError("no DACL in security descriptor")
    end = sddl.find("S:", start)
    dacl = sddl[start + 2:end if end >= 0 else len(sddl)].strip()
    if dacl.startswith("NO_ACCESS_CONTROL"):
        problems.append("NULL DACL (everyone has full access)")
        return problems
    d = re.fullmatch(r"([A-Z]*)((?:\([^()]*\))*)", dacl)
    if not d:
        raise AclError("malformed DACL in security descriptor")  # fail closed
    for ace in re.findall(r"\(([^)]*)\)", d.group(2)):
        parts = ace.split(";")
        if len(parts) < 6:
            raise AclError(f"bad ACE {ace!r}")
        kind, flags, rights, sid = parts[0].upper(), parts[1].upper(), parts[2], parts[5]
        if kind not in ("A", "OA", "D", "OD", "AU", "OU", "AL", "OL", "ML"):
            raise AclError(f"unknown ACE type {kind!r}")
        if kind not in ("A", "OA"):
            continue  # deny / audit / label ACEs never grant access
        if "IO" in flags:
            continue  # inherit-only: does not apply to this object
        who = _sid(sid)
        if who in TRUSTED_SIDS:
            continue
        if _rights(rights) & _WRITE_MASK:
            problems.append(f"{who} has write-type rights ({rights})")
    return problems


def _sddl_pywin32(path: Path) -> str:
    import win32security  # type: ignore[import-untyped,import-not-found,unused-ignore]
    info = (win32security.OWNER_SECURITY_INFORMATION
            | win32security.DACL_SECURITY_INFORMATION)
    sd = win32security.GetFileSecurity(str(path), info)
    return win32security.ConvertSecurityDescriptorToStringSecurityDescriptor(
        sd, win32security.SDDL_REVISION_1, info)


def read_sddl(path: Path) -> str:
    """Owner + DACL as SDDL, through pywin32 only.

    Sentinel R5b-M2: the PowerShell ``Get-Acl`` fallback was removed (a path with a
    U+2018-U+201B quote could inject into the command). pywin32 is pinned in
    requirements.lock for Windows; without it the check fails closed (``AclError``)."""
    try:
        return _sddl_pywin32(path)
    except ImportError:
        raise AclError("pywin32 is required for the Windows system-policy check "
                       "(pip install --require-hashes -r requirements.lock)") from None


def windows_owner_only(path: Path) -> None:
    """Sentinel R5b-L3 / R5c info: restrict a folder to the current account (Windows).

    Replaces the DACL with a protected (no inheritance) one: the current user, SYSTEM and
    Administrators, full control, inherited by files and subfolders; no other account.
    pywin32 is required; any failure raises
    OSError so the caller refuses to write reports (fail closed). Not run on a real Windows
    host by the builder; tested with a mocked pywin32."""
    try:
        import ntsecuritycon  # type: ignore[import-untyped,import-not-found,unused-ignore]
        import win32api  # type: ignore[import-untyped,import-not-found,unused-ignore]
        import win32security  # type: ignore[import-untyped,import-not-found,unused-ignore]
    except ImportError:
        raise OSError("pywin32 is required to restrict the report folder on Windows") from None
    try:
        token = win32security.OpenProcessToken(win32api.GetCurrentProcess(),
                                               win32security.TOKEN_QUERY)
        user = win32security.GetTokenInformation(token, win32security.TokenUser)[0]
        dacl = win32security.ACL()
        # Round 5d (Sentinel R5c info): owner + SYSTEM + Administrators. SYSTEM and
        # Administrators can take any file anyway (backup/restore, take-ownership
        # privileges); listing them keeps backup, AV/EDR and IT recovery working without
        # granting any other user access.
        for sid in (user, win32security.ConvertStringSidToSid("S-1-5-18"),
                    win32security.ConvertStringSidToSid("S-1-5-32-544")):
            dacl.AddAccessAllowedAceEx(win32security.ACL_REVISION,
                                       ntsecuritycon.OBJECT_INHERIT_ACE
                                       | ntsecuritycon.CONTAINER_INHERIT_ACE,
                                       ntsecuritycon.FILE_ALL_ACCESS, sid)
        win32security.SetNamedSecurityInfo(
            str(path), win32security.SE_FILE_OBJECT,
            win32security.DACL_SECURITY_INFORMATION
            | win32security.PROTECTED_DACL_SECURITY_INFORMATION
            | win32security.OWNER_SECURITY_INFORMATION,
            user, None, dacl, None)
    except Exception as exc:  # noqa: BLE001 - pywin32 raises its own types; fail closed
        raise OSError(f"could not restrict {path} to the current user "
                      f"({type(exc).__name__})") from None


def windows_admin_owned(path: Path) -> bool:
    """Fail closed: True only if the file AND its folder are owned by SYSTEM/Administrators/
    TrustedInstaller and no other account has a write-type right on either."""
    try:
        for p in (path, path.parent):
            if sddl_problems(read_sddl(p)):
                return False
        return True
    except (AclError, OSError, ValueError):
        return False
    except Exception:  # noqa: BLE001 - pywin32 raises its own error types; fail closed
        return False


def windows_policy_problems(path: Path) -> list[str]:
    """Human-readable reasons (for the start-up error message)."""
    out = []
    for p in (path, path.parent):
        try:
            out += [f"{p}: {x}" for x in sddl_problems(read_sddl(p))]
        except Exception as exc:  # noqa: BLE001
            out.append(f"{p}: cannot read ACL ({type(exc).__name__})")
    return out


def running_as_admin() -> bool:
    """root (euid 0) on POSIX; an elevated Administrator token on Windows."""
    if os.name == "posix":
        return os.geteuid() == 0
    try:  # pragma: no cover - Windows only
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined,unused-ignore]
    except Exception:  # noqa: BLE001 - unknown means "not admin"
        return False


STARTUP_WARNINGS: list[str] = []   # written to the audit log by server.run (R5c-M1/L1)


def _startup_warn(msg: str) -> None:
    _warn(msg)
    STARTUP_WARNINGS.append(msg)


def load_system_policy() -> tuple[dict | None, str | None]:
    """The admin-owned policy file, if one is installed. Its limits beat the user config.

    Sentinel R5c-M1: ``ZAP_MCP_POLICY`` is honoured only when zap-mcp runs as root /
    Administrator; otherwise it is ignored (warning, audited) and the default path is used,
    so a user cannot pick their own "system policy"."""
    env = os.environ.get(SYSTEM_POLICY_ENV)
    if env and not running_as_admin():
        _startup_warn(f"{SYSTEM_POLICY_ENV} is set but ignored (Sentinel R5c-M1): only root / "
                      f"Administrator may choose the policy path; using "
                      f"{default_system_policy_path()}.")
        env = None
    path = Path(env) if env else default_system_policy_path()
    if not path.exists():
        if env:
            raise SystemExit(f"{SYSTEM_POLICY_ENV} points to {path}, which does not exist.")
        return None, None
    if not admin_owned(path):
        raise SystemExit(f"System policy {path} is writable by the current user. It must be "
                         "owned by an administrator (root / admin ACL) and read-only to users.")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise SystemExit(f"System policy {path} cannot be read: {exc}") from None
    if not isinstance(data, dict) or not data.get("allowed_hosts"):
        raise SystemExit(f"System policy {path} must list allowed_hosts.")
    bad_lab = lab_policy_problems(data)
    if bad_lab:
        raise SystemExit(f"System policy {path} refused (Sentinel R5c-L3/R5d-L1): "
                         + "; ".join(bad_lab) + ".")
    return data, str(path)


# Built-in defaults of the capped settings (also used in load_settings below).
SETTING_DEFAULTS = {"max_active_scan_minutes": 120, "max_spider_minutes": 30,
                    "scan_thread_per_host": 2, "max_rule_minutes": 10, "spider_threads": 2}
# R5-L6: with a system policy, a cap it does not set is the built-in default.
POLICY_DEFAULT_CAPS = dict(SETTING_DEFAULTS)


def apply_system_policy(sp: dict, policy: Policy, rule_profile: str, raw: dict) -> None:
    allowed = validate_hosts(sp["allowed_hosts"])
    names, nets = policy_lab_hosts(sp)
    # R5b-H1: no exemption for declared test hosts; only hosts the admin named count.
    extra = {h for h in policy.allowed_hosts - allowed - names if not _in_lab_range(h, nets)}
    if extra:
        raise SystemExit(f"allowed_hosts {sorted(extra)} are not permitted by the system "
                         "policy.")
    missing = [x for x in sp.get("required_exclusions", []) if x not in policy.exclusion_regexes]
    if missing:
        raise SystemExit(f"The system policy requires these exclusions: {missing}")
    profiles = sp.get("allowed_rule_profiles", ["conservative"])
    if rule_profile not in profiles:
        raise SystemExit(f"Rule profile {rule_profile!r} is not allowed by the system policy "
                         f"(allowed: {profiles}).")
    # Sentinel R5-L6: a cap the policy does not name defaults to the built-in (strict)
    # value, not "unlimited"; a key the user omits is clamped to the cap, so the effective
    # setting is what is compared, never just the raw key.
    extra_caps = set(sp.get("max", {})) - set(POLICY_DEFAULT_CAPS)
    if extra_caps:
        raise SystemExit(f"Unknown system policy cap(s) {sorted(extra_caps)}; known: "
                         f"{sorted(POLICY_DEFAULT_CAPS)}.")
    caps = {**POLICY_DEFAULT_CAPS, **sp.get("max", {})}
    for key, cap in caps.items():
        default = SETTING_DEFAULTS[key]
        if key not in raw:
            if default > int(cap):
                raw[key] = int(cap)
            continue
        if int(raw[key]) > int(cap):
            raise SystemExit(f"{key}={raw[key]} exceeds the system policy cap {cap}.")


def _parent(p: Path) -> str:
    raw = str(p)
    if "\\" in raw or re.match(r"^[A-Za-z]:", raw):
        return str(PureWindowsPath(raw).parent).lower()  # a Windows path, on any host
    try:
        return str(p.resolve().parent)
    except OSError:
        return str(p.parent)


def _same_dir(a: Path, b: Path) -> bool:
    return _parent(a) == _parent(b)


def _norm_dir(p: Path) -> PurePath:
    raw = str(p)
    if "\\" in raw or re.match(r"^[A-Za-z]:", raw):
        return PureWindowsPath(raw.lower())
    try:
        return Path(p).resolve()
    except OSError:
        return Path(p)


def _is_root(p: PurePath) -> bool:
    return p == p.parent or str(p.parent) in ("", ".")


def _under(p: PurePath, top: PurePath) -> bool:
    return p == top or top in p.parents


def anchor_zone(audit_path: Path) -> PurePath:
    """Sentinel R5b-L5: the log writer's zone is everything under the log folder's parent
    (the folder, its subfolders, the parent and the siblings). If that parent is a
    filesystem root, the zone is the log folder itself."""
    folder = _norm_dir(audit_path).parent
    return folder if _is_root(folder.parent) else folder.parent


def audit_anchor_problems(audit_path: Path, audit: dict, mode: str) -> list[str]:
    """Sentinel R5-L5 / R5b-L5: anchors in the log writer's trust zone. The head file and
    a file-held HMAC key must not be anywhere under the audit log folder's parent (same
    folder, subfolders, parent, siblings): whoever can rewrite the log can usually write
    there too."""
    out = []
    zone = anchor_zone(audit_path)
    head = audit.get("head_file")
    if head and _under(_norm_dir(Path(head)), zone):
        out.append(f"audit.head_file ({head}) is in the audit log's zone ({zone}: the log "
                   "folder, its parent, subfolders or siblings); put it on another host or "
                   "a share the scanner account cannot rewrite")
    src = audit.get("hmac_key_source") or {}
    if src.get("type") == "file":
        kp = Path(str(src.get("path", "")))
        if _under(_norm_dir(kp), zone) or (head and _same_dir(kp, Path(head))):
            out.append(f"audit.hmac_key_source file ({kp}) is in the audit log's zone "
                       f"({zone}) or beside the head file; keep the key in the vault / a "
                       "separate protected path")
    if mode == "stdio" and src.get("type", "env") == "env" and src:
        out_msg = ("local profile: the audit HMAC key comes from the user's own environment; "
                   "the audited user could recompute the chain. Rely on the SIEM copy (C-2)")
        _warn(f"AUDIT ANCHOR WARNING: {out_msg}")
    return out


def report_store_problems(report_dir: Path, audit_path: Path) -> list[str]:
    """Sentinel R5b-L3: full-evidence reports and the audit log in separate folders, so
    access to one (an agent's file tools, a log shipper) does not give the other."""
    rep, log_dir = _norm_dir(report_dir), _norm_dir(audit_path).parent
    if _under(log_dir, rep) or _under(rep, log_dir):
        return [f"the audit log ({audit_path}) and report_dir ({report_dir}) share a folder; "
                "put the audit log outside report_dir (e.g. a sibling zap-mcp-audit folder)"]
    return []


def check_real_target_guardrails(raw: dict, policy: Policy, rule_ids, audit: dict,
                                 mode: str, system_policy: dict | None) -> None:
    """Sentinel M-2: for any non-test host (the staging target), the safety settings cannot be
    relaxed."""
    problems = []
    bad_rules = rules.denied(rule_ids)
    if bad_rules:
        problems.append(f"active_scan_rules includes deny-listed rules {bad_rules}")
    missing = [x for x in DEFAULT_EXCLUSIONS if x not in policy.exclusion_regexes]
    if missing:
        problems.append(f"exclusion_regexes must contain every default exclusion "
                        f"(missing {len(missing)}; start from setup.DEFAULT_EXCLUSIONS)")
    if raw.get("zap_side_limits", True) is False:
        problems.append("zap_side_limits: false")
    if raw.get("confirm_scans", "required") != "required":
        problems.append("confirm_scans must be 'required'")
    if raw.get("request_guard", "required") != "required":
        problems.append("request_guard must be 'required'")
    if raw.get("spider_forms", False) is not False:
        problems.append("spider_forms must be false")
    if raw.get("evidence_mode", "summary") != "summary":
        problems.append("evidence_mode must be 'summary' (full evidence only for test hosts)")
    methods = {str(m).upper() for m in raw.get("allowed_methods", SAFE_METHODS)}
    if not methods <= set(SAFE_METHODS):
        problems.append(f"allowed_methods may only contain {list(SAFE_METHODS)}")
    if not audit.get("hmac_key_source"):
        problems.append("audit.hmac_key_source is required (H-4)")
    if not (audit.get("syslog") or audit.get("https_sink")):
        problems.append("audit forwarding (audit.syslog or audit.https_sink) is required")
    if mode == "stdio" and system_policy is None:
        problems.append(f"the local profile needs an admin-owned system policy "
                        f"({default_system_policy_path()} or {SYSTEM_POLICY_ENV}) listing the "
                        "approved hosts")
    if problems:
        raise SystemExit("Refused for a non-test host: " + "; ".join(problems) + ".")


DEV_FLAG = "dev_no_system_policy"


def check_policy_required(raw: dict, policy: Policy, mode: str, system_policy: dict | None,
                          all_test: bool, *, legacy: bool = False) -> None:
    """Sentinel R5c-L1 / R5d-M1 / R5e-L1: every start, in every mode and both profiles, needs
    the admin system policy. The only exception is a developer machine running the local
    (stdio) profile with a test-only config whose hosts are all loopback AND
    ``"dev_no_system_policy": true`` (DEV MODE banner on stderr + audit record). The server
    (http) profile has no exception (round 5f removed the OAuth one), and
    ``legacy_static_tokens`` is refused whenever no policy is in force."""
    flag = raw.get(DEV_FLAG, False)
    if flag not in (True, False):
        raise SystemExit(f"{DEV_FLAG} must be true or false.")
    if system_policy is not None:
        if flag:
            _startup_warn(f"{DEV_FLAG} is ignored: a system policy is in force")
        return
    if legacy:
        raise SystemExit("Refused (Sentinel R5d-M1): legacy_static_tokens needs the admin-owned "
                         f"system policy ({default_system_policy_path()}); none is installed.")
    if mode == "http":
        raise SystemExit("Refused (Sentinel R5e-L1): the server profile needs the admin-owned "
                         f"system policy ({default_system_policy_path()}); it has no exception "
                         "(OAuth or not, any bind).")
    loop_only = all(is_loopback_host(h) for h in policy.allowed_hosts)
    if not (all_test and loop_only and flag):
        raise SystemExit(
            "Refused (Sentinel R5c-L1/R5d-M1/R5e-L1): zap-mcp needs the admin-owned system "
            f"policy ({default_system_policy_path()}) in every mode. The only exception is a "
            "developer machine running the local (stdio) profile with a test-only, loopback-only "
            f"config and \"{DEV_FLAG}\": true. Never on a managed device.")
    _startup_warn("DEV MODE (Sentinel R5c-L1): no system policy; loopback test hosts only, "
                  "with every real-target guardrail off. A local port forward or proxy on "
                  "this machine could make 'localhost' reach a real host. Not for managed "
                  "devices.")
    print("\n" + "!" * 72 + "\n  zap-mcp DEV MODE: no system policy (dev_no_system_policy)\n"
          + "!" * 72, file=sys.stderr)


def check_server_policy_settings(raw: dict, system_policy: dict | None, all_test: bool,
                                 oauth: OAuthSettings | None, proxy: bool) -> None:
    """Sentinel R5e-L1 (defence in depth, server profile): the admin policy, not the user
    config, decides whether ``behind_tls_proxy`` may be used; and outside test-only configs
    the OAuth issuer and JWKS URL must be https and not loopback (no self-hosted issuer)."""
    if proxy and (system_policy or {}).get("allow_behind_tls_proxy") is not True:
        raise SystemExit("Refused (Sentinel R5e-L1): behind_tls_proxy needs "
                         "\"allow_behind_tls_proxy\": true in the admin system policy; "
                         "otherwise use native TLS (tls_cert_file / tls_key_file).")
    if oauth is not None and not all_test:
        for what, url in (("issuer", oauth.issuer), ("jwks_url", oauth.jwks_url)):
            parts = urlsplit(url)
            if parts.scheme != "https" or url_host_is_loopback(parts.hostname or ""):
                raise SystemExit(f"Refused (Sentinel R5e-L1): oauth {what} must be an https, "
                                 f"non-loopback URL unless every host is a test host: {url!r}.")


def load_settings(config_path: str, mode: str | None = None) -> Settings:
    raw = json.loads(Path(config_path).read_text(encoding="utf-8"))
    mode = mode or raw.get("mode") or "http"
    if mode not in MODES:
        raise SystemExit(f"mode must be one of {MODES}, got {mode!r}.")

    api_key, key_source = load_zap_api_key(raw)
    try:
        http_hosts, http_ports = _http_test_hosts(raw.get("test_hosts_allow_http"))
        policy = Policy(
            allowed_hosts=validate_hosts(raw["allowed_hosts"]),
            exclusion_regexes=tuple(raw.get("exclusion_regexes", [])),
            http_hosts=http_hosts,
            http_ports=http_ports,
        )
        rule_spec = raw.get("active_scan_rules", "conservative")
        rule_ids = rules.resolve(rule_spec)
    except ValueError as exc:
        raise SystemExit(f"Invalid config: {exc}") from None
    if rule_ids is None and not policy.allowed_hosts <= policy.http_hosts:
        raise SystemExit("active_scan_rules 'full' is only allowed when every allowed host is a "
                         "declared test host (test_hosts_allow_http).")

    oauth = None
    tokens: dict[str, str] = {}
    legacy = raw.get("legacy_static_tokens") is True
    bind_host, cert, key, proxy = "127.0.0.1", None, None, False
    bind_address, bind_loopback = "127.0.0.1", True
    if mode == "http":
        bind_host, cert, key, proxy, bind_address, bind_loopback = check_bind(raw)
        if raw.get("oauth"):
            try:
                oauth = OAuthSettings.from_config(raw["oauth"])
            except (KeyError, ValueError) as exc:
                raise SystemExit(f"Invalid oauth config: {exc}") from None
        if oauth and legacy:
            raise SystemExit("Use either oauth or legacy_static_tokens, not both.")
        if legacy:
            if not bind_loopback:   # R5f-L1: the same resolution check_bind used
                _warn("legacy_static_tokens refused: static tokens are only allowed on a "
                      "loopback bind (card section 3.1). Configure oauth instead.")
                raise SystemExit("legacy_static_tokens is refused outside localhost.")
            _warn("legacy_static_tokens is on: static bearer tokens do not meet the Tier 3 "
                  "authentication criterion. Use oauth for any shared deployment.")
            tokens = raw.get("user_token_hashes", {})
            if not tokens:
                raise SystemExit("config must list at least one user in user_token_hashes.")
            try:
                tokens = validate_token_hashes(tokens)
            except ValueError as exc:
                raise SystemExit(f"Invalid config: {exc}") from None
        if not oauth and not legacy:
            raise SystemExit("http mode needs an oauth section (or legacy_static_tokens: true "
                             "on a loopback bind for local testing).")
    roles = raw.get("legacy_token_roles", {})
    for r in [*roles.values(), raw.get("stdio_role", ROLE_SCANNER)]:
        if r not in (ROLE_ADMIN, ROLE_SCANNER, ROLE_VIEWER):
            raise SystemExit(f"Roles must be '{ROLE_ADMIN}', '{ROLE_SCANNER}' or "
                             f"'{ROLE_VIEWER}', got {r!r}.")
    if oauth is not None and oauth.max_lifetime_minutes > MAX_LIFETIME_DEFAULT:
        _warn(f"oauth.max_lifetime_minutes is {oauth.max_lifetime_minutes}; tokens should "
              f"live {MAX_LIFETIME_DEFAULT} minutes or less (revocation within one hour).")

    context_name = raw.get("context_name", "Staging")
    zap_report_dir = raw.get("zap_report_dir")
    audit = raw.get("audit") or {}
    audit_path = Path(audit.get("file") or raw.get("audit_log", "zap-mcp-audit.log"))
    confirm = raw.get("confirm_scans", "required")
    if confirm not in ("required", "if_supported", "off"):
        raise SystemExit("confirm_scans must be 'required', 'if_supported' or 'off'.")
    guard = raw.get("request_guard", "required")
    if guard not in ("required", "off"):
        raise SystemExit("request_guard must be 'required' or 'off'.")
    evidence_mode = raw.get("evidence_mode", "summary")
    if evidence_mode not in ("summary", "full"):
        raise SystemExit("evidence_mode must be 'summary' or 'full'.")
    methods = tuple(str(m).upper() for m in raw.get("allowed_methods", SAFE_METHODS))
    if not methods or "GET" not in methods:
        raise SystemExit("allowed_methods must include GET.")
    STARTUP_WARNINGS.clear()
    system_policy, system_policy_path = load_system_policy()
    bad_test = test_host_problems(policy.http_hosts, system_policy)
    if bad_test:
        raise SystemExit(
            "Refused (Sentinel R5b-H1): test_hosts_allow_http may only list loopback hosts "
            "(localhost, 127.0.0.0/8) or lab hosts/ranges named by the admin system policy "
            f"(lab_test_hosts / lab_test_ranges). Not allowed: {bad_test}. A test host turns "
            "off the real-target guardrails, so a user config cannot declare one.")
    rule_profile = rule_spec if isinstance(rule_spec, str) else "custom"
    if system_policy is not None:
        apply_system_policy(system_policy, policy, rule_profile, raw)
    all_test = policy.allowed_hosts <= policy.http_hosts
    check_policy_required(raw, policy, mode, system_policy, all_test,
                          legacy=legacy and mode == "http")
    if mode == "http":
        check_server_policy_settings(raw, system_policy, all_test, oauth, proxy)
    if not all_test:
        check_real_target_guardrails(raw, policy, rule_ids, audit, mode, system_policy)
    hmac_key = load_secret(audit.get("hmac_key_source"), "audit.hmac_key_source")
    if hmac_key is not None and len(hmac_key) < 32:
        raise SystemExit("audit.hmac_key_source must provide at least 32 characters.")
    if hmac_key is None:
        _warn("audit.hmac_key_source is not set: the audit chain is unkeyed, so a full "
              "recompute by someone with write access to the log is not detectable.")
    head_file = audit.get("head_file")
    anchor_problems = audit_anchor_problems(audit_path, audit, mode) + \
        report_store_problems(Path(raw["report_dir"]), audit_path)
    if anchor_problems and not all_test:
        raise SystemExit("Refused for a non-test host (Sentinel R5-L5/R5b-L3/R5b-L5): "
                         + "; ".join(anchor_problems) + ".")
    for msg in anchor_problems:
        _warn(f"AUDIT ANCHOR WARNING: {msg}")
    try:
        caps = load_capabilities(raw, system_policy, policy)
    except CapabilityError as exc:
        raise SystemExit(f"Refused (round 6 capabilities): {exc}") from None
    jobs = raw.get("jobs") or {}
    if jobs.get("backend", "sqlite") != "sqlite":
        raise SystemExit("jobs.backend: only 'sqlite' is built in; Postgres needs the "
                         "optional psycopg build (see DEPLOYMENT.md), refused here.")
    metrics = raw.get("metrics") or {}
    metrics_hash = None
    if metrics:
        tok = load_secret(metrics.get("token_source"), "metrics.token_source")
        if tok is None or len(tok) < 32:
            raise SystemExit("metrics.token_source must provide a token of 32+ characters.")
        metrics_hash = hashlib.sha256(tok).hexdigest()
    require_fwd = audit.get("require_forwarding", not all_test)
    if not all_test and require_fwd is not True:
        raise SystemExit("Refused for a non-test host: audit.require_forwarding must be true.")
    return Settings(
        zap_url=check_zap_url(raw.get("zap_url", "http://127.0.0.1:8080")),
        zap_api_key=api_key,
        policy=policy,
        context_name=context_name,
        report_dir=Path(raw["report_dir"]),
        audit_log=audit_path,
        user_token_hashes=tokens,
        bind_host=bind_host,
        bind_address=bind_address,
        bind_port=int(raw.get("bind_port", 8765)),
        max_active_scan_minutes=_int_capped(raw, "max_active_scan_minutes", 1, 1440),
        max_spider_minutes=_int_capped(raw, "max_spider_minutes", 1, 1440),
        allowed_http_hosts=tuple(raw.get("allowed_http_hosts", [])),
        scan_policy_name=check_scan_policy_name(
            raw.get("scan_policy_name", f"zap-mcp-{context_name}")),
        zap_report_dir=str(zap_report_dir) if zap_report_dir else None,
        mode=mode,
        stdio_user=str(raw.get("stdio_user") or _os_user()),
        stdio_role=raw.get("stdio_role", ROLE_SCANNER),
        oauth=oauth,
        legacy_static_tokens=legacy,
        legacy_token_roles=dict(roles),
        tls_cert_file=cert,
        tls_key_file=key,
        tls_key_password_env=raw.get("tls_key_password_env"),
        behind_tls_proxy=proxy,
        audit_max_bytes=_int_setting(audit, "max_bytes", 10 * 1024 * 1024, 65536, 2**31),
        audit_backup_count=_int_setting(audit, "backup_count", 20, 1, 1000),
        audit_syslog=audit.get("syslog"),
        audit_https_sink=audit.get("https_sink"),
        state_file=Path(raw.get("state_file") or audit_path.with_name("zap-mcp-state.json")),
        rule_profile=rule_profile,
        active_scan_rules=rule_ids,
        zap_side_limits=raw.get("zap_side_limits", True) is not False,
        scan_thread_per_host=_int_capped(raw, "scan_thread_per_host", 1, 20),
        scan_delay_ms=_int_setting(raw, "scan_delay_ms", 0, 0, 60000),
        max_rule_minutes=_int_capped(raw, "max_rule_minutes", 1, 1440),
        spider_threads=_int_capped(raw, "spider_threads", 1, 20),
        redact_phone=raw.get("redact_phone", True) is not False,
        redact_cards=raw.get("redact_cards", True) is not False,
        confirm_scans=confirm,
        zap_api_key_source=key_source,
        request_guard=guard,
        allowed_methods=methods,
        spider_forms=raw.get("spider_forms", False) is True,
        evidence_mode=evidence_mode,
        min_zap_version=str(raw.get("min_zap_version", "2.17.0")),
        auth_failures_per_minute=_int_setting(raw, "auth_failures_per_minute", 20, 1, 10000),
        requests_per_minute=_int_setting(raw, "requests_per_minute", 600, 10, 100000),
        tool_calls_per_minute=_int_setting(raw, "tool_calls_per_minute", 60, 1, 10000),
        audit_hmac_key=hmac_key,
        audit_head_file=Path(head_file) if head_file else None,
        audit_require_forwarding=require_fwd is True,
        redaction_timeout_seconds=_int_setting(raw, "redaction_timeout_seconds", 120, 5, 3600),
        max_text_report_mb=_int_setting(raw, "max_text_report_mb", 20, 1, 50),
        system_policy=system_policy_path,
        system_policy_sha256=(hashlib.sha256(Path(system_policy_path).read_bytes()).hexdigest()
                              if system_policy_path else None),
        startup_warnings=tuple(STARTUP_WARNINGS),
        capabilities=caps,
        jobs_db=Path(jobs["db"]) if jobs.get("db") else audit_path.with_name("zap-mcp-jobs.db"),
        jobs_max_running_global=_int_setting(jobs, "max_running_global", 1, 1, 4),
        jobs_max_running_per_user=_int_setting(jobs, "max_running_per_user", 1, 1, 2),
        jobs_max_queued_per_user=_int_setting(jobs, "max_queued_per_user", 10, 1, 100),
        metrics_token_sha256=metrics_hash,
    )


def _os_user() -> str:
    try:
        return getpass.getuser()
    except Exception:  # noqa: BLE001 - no login name (service account); still attribute
        return f"uid-{os.getuid()}" if hasattr(os, "getuid") else "local-user"
