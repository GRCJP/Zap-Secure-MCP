"""Server-side scope and redaction rules.

These checks run in code on every tool call. They do not depend on the
prompt, so a confused or manipulated model still cannot scan an unapproved host.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from urllib.parse import unquote, urlsplit

# Re-exported so existing imports (from zap_mcp.policy import redact_text) keep working.
from .redaction import REDACTED, is_sensitive_name, redact, redact_text  # noqa: F401
from .regexlint import regex_problem

_SAFE_REPORT_NAME = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
# Windows device names: CON.json is still the console device on many Windows versions.
_WINDOWS_RESERVED = re.compile(r"^(con|prn|aux|nul|com[0-9]|lpt[0-9])$", re.I)
# Leading inline flags such as (?i) that Java and Python both accept.
_STRAY_PERCENT = re.compile(r"%(?![0-9A-Fa-f]{2})")
_LEADING_FLAGS = re.compile(r"^\(\?([imsux]+)\)")
# Round 6e (Sentinel R6d-L1/L2): the longest URL any exclusion regex is run on, in Python
# here and in the guard inside ZAP (guard.MAX_URL_LEN). A longer URL counts as excluded
# (the guard blocks it with reason url_length), so regex work per URL stays bounded.
MAX_URL_LEN = 2048
# Round 6f (Sentinel R6e-L1): ZAP's authentication runs the login indicators (find()) on
# whole response bodies. The Java form zap-mcp gives ZAP (zap_indicator_regex) only lets a
# match start in the first MAX_BODY_SCAN characters, so the work per response is bounded
# (with the lint's body span limit: about 0.13 s on a 1 MB body in Java 25, was 5.4 s).
MAX_BODY_SCAN = 65536


def _builtin_exclusions() -> frozenset[str]:
    from .setup import DEFAULT_EXCLUSIONS  # late import: setup.py may import config later
    return frozenset(DEFAULT_EXCLUSIONS)


class PolicyError(ValueError):
    """A request falls outside the approved scope or rules."""


@dataclass(frozen=True)
class Policy:
    allowed_hosts: frozenset[str]
    exclusion_regexes: tuple[str, ...] = ()
    # Opt-in test hosts that may be scanned over plain http (default: none). Every other
    # allowed host stays https-only on port 443.
    http_hosts: frozenset[str] = frozenset()
    # Port per http test host, e.g. (("localhost", 3000),) for a local Juice Shop. Default 80.
    http_ports: tuple[tuple[str, int], ...] = ()
    _compiled: tuple[re.Pattern, ...] = field(default=(), init=False, repr=False, compare=False)

    def __post_init__(self):
        stray = set(self.http_hosts) - set(self.allowed_hosts)
        if stray:
            raise ValueError(f"test_hosts_allow_http lists hosts that are not in allowed_hosts: "
                             f"{sorted(stray)}")
        for host, port in self.http_ports:
            if host not in self.http_hosts or not 1 <= int(port) <= 65535:
                raise ValueError(f"Invalid http test host port {host}:{port}.")
        compiled = []
        for pattern in self.exclusion_regexes:
            # Round 6d (R6c-L3, I-6c-4): the same pattern runs in Java inside ZAP. Round 6e
            # (R6d-L1): ZAP's Context runs exclusions on uncapped URLs, so a custom one may
            # hold no unbounded backtracking repeat; the built-in defaults are linear forms
            # (tests/test_round6e.py times them in Java) and keep the URL-pattern limit.
            why = regex_problem(pattern, kind="url" if pattern in _builtin_exclusions()
                                else "exclusion")
            if why:
                raise ValueError(f"Exclusion regex {pattern!r} refused: {why}.")
            try:
                # ZAP compiles context regexes case-insensitively, so do the same here.
                # DOTALL: "." crosses decoded line terminators, as in the guard (R5-L1).
                compiled.append(re.compile(pattern, re.IGNORECASE | re.DOTALL))
            except re.error as exc:
                raise ValueError(f"Invalid exclusion regex {pattern!r}: {exc}") from None
        object.__setattr__(self, "_compiled", tuple(compiled))

    def check_target(self, url: str) -> str:
        """Validate a target and return a normalised URL rebuilt from the parsed parts.

        The rebuilt URL (lower-case host, no port, no userinfo, no fragment) is what goes
        to ZAP, so ZAP's Java URL parser never sees anything Python parsed differently.
        """
        if not isinstance(url, str) or not url or len(url) > MAX_URL_LEN:
            raise PolicyError("Target URL is missing or too long.")
        # Python's urlsplit silently strips tabs/newlines and leading spaces; refuse them.
        if any(not (0x21 <= ord(c) <= 0x7E) for c in url):
            raise PolicyError("Target URL may contain only printable ASCII, no spaces.")
        if "\\" in url:
            raise PolicyError("Backslashes are not allowed in the target URL.")
        try:
            parts = urlsplit(url)
            port = parts.port
        except ValueError:
            raise PolicyError("Target URL could not be parsed.") from None
        if "@" in parts.netloc or parts.username or parts.password:
            raise PolicyError("Credentials in the URL are not allowed.")
        host = (parts.hostname or "").lower()
        if parts.scheme == "http" and host in self.http_hosts:
            if (port or 80) != self.http_port(host):
                raise PolicyError(f"Only port {self.http_port(host)} is allowed for this http "
                                  "test host.")
        elif parts.scheme != "https":
            raise PolicyError("Only https:// targets are allowed.")
        elif port not in (None, 443):
            raise PolicyError("Only the default HTTPS port is allowed.")
        if host not in self.allowed_hosts:
            raise PolicyError(f"Host {host!r} is not on the approved allow-list.")
        path = parts.path or "/"
        if not path.startswith("/"):
            raise PolicyError("Target URL path is malformed.")
        query = f"?{parts.query}" if parts.query else ""
        normalised = f"{self.origin_for(host)}{path}{query}"
        if self.is_excluded(normalised):
            raise PolicyError("Target matches an exclusion pattern.")
        return normalised

    def is_excluded(self, url: str) -> bool:
        """Match exclusions against the URL and its percent-decoded forms (/%6cogout). A URL
        longer than MAX_URL_LEN counts as excluded and no regex runs on it (round 6e)."""
        if len(url) > MAX_URL_LEN:
            return True
        return any(p.search(c) for p in self._compiled for c in decode_candidates(url))

    def scheme_for(self, host: str) -> str:
        return "http" if host in self.http_hosts else "https"

    def http_port(self, host: str) -> int:
        return dict(self.http_ports).get(host, 80)

    def origin_for(self, host: str) -> str:
        """scheme://host[:port] exactly as ZAP records it for this host."""
        if host in self.http_hosts:
            port = self.http_port(host)
            return f"http://{host}" if port == 80 else f"http://{host}:{port}"
        return f"https://{host}"

    def site_urls(self) -> list[str]:
        """Site roots (scheme://host[:port]) for alert queries and report scoping."""
        return [self.origin_for(h) for h in sorted(self.allowed_hosts)]

    def in_scope_url(self, url: str) -> bool:
        """Host, scheme and port check, used to filter results before they are returned."""
        try:
            parts = urlsplit(url)
            host = (parts.hostname or "").lower()
            if host not in self.allowed_hosts or parts.scheme != self.scheme_for(host):
                return False
            default = 80 if parts.scheme == "http" else 443
            expected = self.http_port(host) if host in self.http_hosts else 443
            return (parts.port or default) == expected
        except (ValueError, TypeError, AttributeError):
            return False

    def context_include_regexes(self) -> list[str]:
        out = []
        for h in sorted(self.allowed_hosts):
            if h in self.http_hosts:
                port = self.http_port(h)
                out.append(f"^http://{re.escape(h)}(:80)?/.*" if port == 80
                           else f"^http://{re.escape(h)}:{port}/.*")
            else:
                out.append(f"^https://{re.escape(h)}(:443)?/.*")
        return out

    def context_exclude_regexes(self) -> list[str]:
        """Exclusions rewritten for ZAP.

        ZAP's Context.isExcluded uses Pattern.matcher(url).matches(), i.e. the regex
        must match the WHOLE URL (query string removed). A bare "(?i)/logout" therefore
        never matches anything in ZAP. Wrap each pattern so it behaves like re.search.
        """
        return [zap_exclude_regex(p) for p in self.exclusion_regexes]


def _split_flags(pattern: str, base: str) -> tuple[str, str]:
    m = _LEADING_FLAGS.match(pattern)
    if m:
        return base + "".join(c for c in m.group(1) if c not in base), pattern[m.end():]
    return base, pattern


def zap_exclude_regex(pattern: str) -> str:
    """Java form of an exclusion: ``(?s)`` (DOTALL, R5-L1) + the pattern's leading flags +
    ``.*(?:pattern).*``, so Java ``matches()`` behaves like Python ``search()``.

    Round 6f (Sentinel R6e-L1): ZAP's own Context check runs this on URLs of any length.
    A first alternative matches any URL longer than MAX_URL_LEN in linear time (such a URL
    counts as excluded, as in Policy.is_excluded and the guard), so the admin pattern only
    ever runs on at most MAX_URL_LEN characters."""
    flags, pattern = _split_flags(pattern, "s")
    return f"(?{flags})(?:.{{{MAX_URL_LEN + 1}}}.*+|.*(?:{pattern}).*)"


def zap_indicator_regex(pattern: str) -> str:
    """Java form of a login indicator (round 6f, Sentinel R6e-L1). ZAP runs indicators with
    ``find()`` on whole responses; this form only lets a match start in the first
    MAX_BODY_SCAN characters, so the regex work per response is bounded. The pattern's own
    leading flags stay global; ``^`` and ``$`` keep their meaning. zap-mcp's own login check
    (ZapClient.authenticate_as_user) uses the same form, so both agree."""
    flags, pattern = _split_flags(pattern, "")
    head = f"(?{flags})" if flags else ""
    return f"{head}\\A(?s:.{{0,{MAX_BODY_SCAN}}}?)(?:{pattern})"


def decode_candidates(url: str) -> list[str]:
    """The strings the guard checks (same algorithm as guard.py ``verdict``): up to 4
    rounds; each round checks the current string and its UTF-8 decoding, then decodes
    %XX byte-by-byte (latin-1) for the next round."""
    out = []
    c = url
    for _ in range(4):
        out.append(c)
        # JS decodeURIComponent throws on a stray "%" or invalid UTF-8; mirror that.
        if _STRAY_PERCENT.search(c):
            u = c
        else:
            try:
                u = unquote(c, errors="strict")
            except UnicodeDecodeError:
                u = c
        if u != c:
            out.append(u)
        d = unquote(c, encoding="latin-1")
        if d == c:
            break
        c = d
    return out


def validate_hosts(hosts: list[str]) -> frozenset[str]:
    cleaned = set()
    for h in hosts:
        h = h.strip().lower().rstrip(".") if isinstance(h, str) else ""
        if not h or not re.fullmatch(r"[a-z0-9.-]+", h) or ".." in h:
            raise ValueError(f"Invalid host in allow-list: {h!r}")
        cleaned.add(h)
    if not cleaned:
        raise ValueError("allowed_hosts must not be empty.")
    return frozenset(cleaned)


def check_report_name(name: str) -> str:
    if not isinstance(name, str) or not _SAFE_REPORT_NAME.match(name):
        raise PolicyError("Report name may contain only letters, digits, '-' and '_' (max 64).")
    if _WINDOWS_RESERVED.match(name):
        raise PolicyError("Report name is a reserved Windows device name.")
    return name


def check_scan_id(scan_id: str) -> str:
    if not isinstance(scan_id, str) or not re.fullmatch(r"[0-9]{1,9}", scan_id):
        raise PolicyError("scan_id must be the numeric id returned when the scan started.")
    return scan_id


def redact_json_report(body: str, policy: Policy, secrets: tuple[str, ...] = ()) -> str:
    """Redact a ZAP JSON report structurally and keep only approved sites.

    Regex redaction over raw JSON text can cut through quotes and produce invalid JSON,
    so parse first. Falls back to text redaction if the body is not JSON.
    """
    try:
        data = json.loads(body)
    except ValueError:
        return redact_text(body, secrets)
    if isinstance(data, dict) and isinstance(data.get("site"), list):
        data["site"] = [s for s in data["site"] if isinstance(s, dict)
                        and str(s.get("@host", "")).lower() in policy.allowed_hosts]
    return json.dumps(redact(data, secrets), indent=2)
