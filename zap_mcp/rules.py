"""Active-scan rule allow-lists (vetting condition C-8 / finding F-8).

The dedicated scan policy starts with every rule disabled; only the listed rule ids are
switched on. Ids are ZAP's plugin ids (ZAP 2.17.1, ascanrules release add-on), checked
against /JSON/ascan/view/scanners/ on a live ZAP.

conservative (default): read-style checks only. No rule here deliberately sends
  payloads that could write, delete or execute on the target. SQL injection is NOT in
  this profile, because boolean payloads such as OR 1=1 can widen an UPDATE or DELETE.
standard: conservative + classic SQL injection, XPath injection, SSTI detection and
  reflected-only injection checks. Use only with disposable staging-target data and owner sign-off.
full: every rule. Allowed only when every allowed host is a declared test host
  (test_hosts_allow_http), e.g. a local Juice Shop.
"""
from __future__ import annotations

CONSERVATIVE: tuple[int, ...] = (
    0,      # Directory Browsing
    6,      # Path Traversal (read-only file probes)
    10045,  # Source Code Disclosure - /WEB-INF Folder
    10047,  # HTTPS Content Available via HTTP
    10058,  # GET for POST
    10106,  # HTTP Only Site
    20019,  # External Redirect
    40003,  # CRLF Injection (header splitting, reflected)
    40008,  # Parameter Tampering
    40012,  # Cross Site Scripting (Reflected)
    40028,  # ELMAH Information Leak
    40029,  # Trace.axd Information Leak
    40032,  # .htaccess Information Leak
    40034,  # .env Information Leak
    40035,  # Hidden File Finder
    40042,  # Spring Actuator Information Leak
)
STANDARD: tuple[int, ...] = CONSERVATIVE + (
    40018,  # SQL Injection
    90021,  # XPath Injection
    90035,  # Server Side Template Injection
)
PROFILES = {"conservative": CONSERVATIVE, "standard": STANDARD}
# Never in a named profile: persistent XSS (40014/16/17, stores payloads), OS command and
# code injection (90019/90020/90037), RCE checks (10048, 20018, 40045, 40048), Log4Shell
# and other OAST callbacks (40043), XXE / billion laughs (90023, 40044), buffer overflow
# and format string (30001/30002), time-based SQLi (40019-40022, 40027), DOM XSS (40026,
# drives a browser), cloud metadata (90034), scripts (50000).

# Round 5 (Sentinel M-2): the same list, enforced. A custom rule-id list that names any
# of these is refused unless every allowed host is a declared test host.
DENY: frozenset[int] = frozenset({
    40014, 40016, 40017,          # persistent XSS (stores payloads)
    90019, 90020, 90037,          # server-side code / OS command injection
    10048, 20018, 40045, 40048,   # remote code execution checks
    40043,                        # Log4Shell (OAST callback)
    90023, 40044,                 # XXE, exponential entity expansion
    30001, 30002,                 # buffer overflow, format string
    40019, 40020, 40021, 40022, 40024, 40027,  # time-based / DB-specific SQL injection
    40026,                        # DOM XSS (drives a browser)
    90034,                        # cloud metadata
    50000, 50001,                 # scripts
    40046,                        # server-side request forgery (OAST)
    90024, 90025, 90026, 90029,   # padding oracle, expression language, SOAP/XSLT
})


def denied(ids: tuple[int, ...] | None) -> list[int]:
    """Rule ids in ids that are on the deny list ('full' = None counts as all of them)."""
    if ids is None:
        return sorted(DENY)
    return sorted(set(ids) & DENY)


def resolve(spec) -> tuple[int, ...] | None:
    """Config value -> rule ids, or None for 'full' (all rules)."""
    if spec is None or spec == "conservative":
        return CONSERVATIVE
    if isinstance(spec, str):
        if spec == "full":
            return None
        if spec in PROFILES:
            return PROFILES[spec]
        raise ValueError(f"active_scan_rules must be conservative, standard, full or a list "
                         f"of rule ids, got {spec!r}.")
    ids = []
    for item in spec:
        if isinstance(item, bool) or not isinstance(item, int) or not 0 <= item <= 10_000_000:
            raise ValueError(f"active_scan_rules entries must be ZAP rule ids, got {item!r}.")
        ids.append(item)
    if not ids:
        raise ValueError("active_scan_rules list must not be empty.")
    return tuple(sorted(set(ids)))
