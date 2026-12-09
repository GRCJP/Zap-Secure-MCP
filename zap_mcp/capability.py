"""Round 6: policy-controlled scan capabilities (unsafe-method scanning, authenticated
scanning, API-definition import). Risk-neutral by design:

* Nothing here can be switched on by an MCP client, the AI model, an environment variable
  or a user config for a NON-test host. For a non-test host (e.g. the staging target) every
  capability comes only from the admin-owned system policy (the same file, ownership and
  path rules as round 5g), under ``write_scanning``, ``auth_profiles`` and
  ``api_import_dir``.
* For a declared test host (loopback, or a lab host the admin policy names) the user
  config may opt in under ``lab_write_scanning`` / ``lab_auth_profiles`` /
  ``lab_api_import_dir``. Without an opt-in every host stays GET/HEAD/OPTIONS-only.
* Every field is validated at start-up and anything invalid refuses to start (fail
  closed). The request guard inside ZAP enforces the same write rules on every request
  (guard.py; Java/Python parity tested).
* Credentials are only ever *references* (env var or 0600 file named by the policy). They
  are resolved inside this process when a ZAP context user is configured, sent to the
  local ZAP API in a POST body, and never stored, logged, audited or returned.
"""
from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from .policy import Policy, PolicyError
from .regexlint import regex_problem

try:   # Python 3.11+: the regex parser lives in re._parser (sre_parse is deprecated)
    import re._parser as _sre  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - Python 3.10
    import sre_parse as _sre  # type: ignore[no-redef]

UNSAFE_METHODS = ("POST", "PUT", "PATCH", "DELETE")
AUTH_TYPES = ("form", "json")
SESSION_TYPES = ("cookie", "header")
API_KINDS = ("openapi", "graphql", "soap")
# Hard ceilings (a policy cannot go above these).
MAX_WRITE_RPS_REAL = 5.0          # non-test host
MAX_WRITE_RPS_LAB = 100.0
MAX_WRITE_REQUESTS_REAL = 5000
MAX_WRITE_REQUESTS_LAB = 1000000
MAX_WINDOW_HOURS = 12
MAX_IMPORT_BYTES = 5 * 1024 * 1024
# Round 6b (Sentinel R6-M2 / N2): ZAP's own login POSTs are metered per host.
MAX_LOGIN_RPS_REAL = 1.0
MAX_LOGINS_REAL = 500
DEFAULT_LOGIN_RPS_REAL = 0.2      # one login every 5 s
DEFAULT_LOGINS_REAL = 50
DEFAULT_LOGIN_RPS_LAB = 1.0
DEFAULT_LOGINS_LAB = 100000
MAX_LOGIN_RPS_LAB = 20.0
# Path allow-list entries that would allow every path are refused for a non-test host.
_CATCH_ALL = re.compile(r"^\^?(/?(\.\*|\.\+)?|/|\(\?[a-z]+\)(\.\*|/)?)\$?$")


class CapabilityError(ValueError):
    """An invalid or unsafe capability setting (refuses start-up)."""


def _regexes(raw, what: str) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list) or not all(isinstance(x, str) and x for x in raw):
        raise CapabilityError(f"{what} must be a list of non-empty regex strings.")
    for p in raw:
        try:
            re.compile(p)
        except re.error as exc:
            raise CapabilityError(f"{what}: invalid regex {p!r}: {exc}") from None
        # Round 6d (R6c-L3, I-6c-4): these run in Java in ZAP's sender threads.
        why = regex_problem(p)
        if why:
            raise CapabilityError(f"{what}: regex {p!r} refused: {why}.")
    return tuple(raw)


def parse_time(value, what: str) -> int:
    """ISO 8601 with an explicit offset -> epoch milliseconds."""
    if not isinstance(value, str):
        raise CapabilityError(f"{what} must be an ISO 8601 time with offset.")
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise CapabilityError(f"{what} is not an ISO 8601 time: {value!r}") from None
    if dt.tzinfo is None:
        raise CapabilityError(f"{what} needs an explicit UTC offset (e.g. -05:00).")
    return int(dt.timestamp() * 1000)


@dataclass(frozen=True)
class WritePolicy:
    """Unsafe-method scanning for one host."""
    host: str
    methods: tuple[str, ...]
    allow_paths: tuple[str, ...]
    deny_paths: tuple[str, ...] = ()
    max_rps: float = 1.0
    max_requests: int = 500
    dry_run: bool = True
    auth_profile: str | None = None
    window_ms: tuple[int, int] | None = None
    approval: dict = field(default_factory=dict)
    spider_post_forms: bool = False
    test_host: bool = False
    source: str = "system_policy"

    def summary(self) -> dict:
        """Safe description for tool results / audit (no credentials exist here)."""
        return {"host": self.host, "methods": list(self.methods),
                "allow_paths": len(self.allow_paths), "deny_paths": len(self.deny_paths),
                "max_rps": self.max_rps, "max_requests": self.max_requests,
                "dry_run": self.dry_run, "auth_profile": self.auth_profile,
                "window": (None if not self.window_ms else
                           [_iso(self.window_ms[0]), _iso(self.window_ms[1])]),
                "approval_ticket": self.approval.get("ticket"), "source": self.source,
                "spider_post_forms": self.spider_post_forms, "test_host": self.test_host}

    def in_window(self, now_ms: int) -> bool:
        return self.window_ms is None or self.window_ms[0] <= now_ms < self.window_ms[1]


def _iso(ms: int) -> str:
    return datetime.fromtimestamp(ms / 1000, tz=timezone.utc).isoformat()


@dataclass(frozen=True)
class SecretRef:
    """{"type": "env", "name": ...} or {"type": "file", "path": ...}; never the value."""
    kind: str
    name: str

    @staticmethod
    def parse(raw, what: str) -> SecretRef:
        if not isinstance(raw, dict):
            raise CapabilityError(f"{what} must be a reference object "
                                  '({"type": "env", "name": ...} or '
                                  '{"type": "file", "path": ...}); '
                                  "literal credentials are refused.")
        kind = raw.get("type")
        if kind == "env":
            name = str(raw.get("name") or "")
            if not re.fullmatch(r"[A-Z_][A-Z0-9_]{0,63}", name):
                raise CapabilityError(f"{what}: env var name must be UPPER_CASE.")
            return SecretRef("env", name)
        if kind == "file":
            path = str(raw.get("path") or "")
            if not path or not Path(path).is_absolute():
                raise CapabilityError(f"{what}: file path must be absolute.")
            return SecretRef("file", path)
        raise CapabilityError(f"{what}: type must be 'env' or 'file'.")

    def resolve(self) -> str:
        """The secret value. Raises PolicyError (no value text) if unavailable."""
        if self.kind == "env":
            val = os.environ.get(self.name, "")
        else:
            p = Path(self.name)
            try:
                st = p.lstat()
            except OSError:
                raise PolicyError(f"Credential file for {self.describe()} is missing.") from None
            # Round 6b (Sentinel R6-I5): no symlinks, a regular file owned by this account
            # (or root), not readable by group or others.
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                raise PolicyError(f"Credential file {self.describe()} must be a regular file, "
                                  "not a symlink.")
            if os.name == "posix" and st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
                raise PolicyError(f"Credential file {self.describe()} is readable by other "
                                  "users; chmod 600 it.")
            if os.name == "posix" and st.st_uid not in (os.geteuid(), 0):
                raise PolicyError(f"Credential file {self.describe()} must be owned by the "
                                  "account zap-mcp runs as (or root).")
            fd = os.open(p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            with os.fdopen(fd, encoding="utf-8") as fh:
                val = fh.read().strip()
        if not val:
            raise PolicyError(f"Credential {self.describe()} is not set.")
        return val

    def describe(self) -> str:
        return f"{self.kind}:{self.name}"


@dataclass(frozen=True)
class AuthProfile:
    """A ZAP context user for authenticated scanning (dedicated test account)."""
    name: str
    host: str
    kind: str                       # form | json
    login_url: str                  # normalised, in scope
    login_body: str                 # template with {%username%} / {%password%}
    username: SecretRef
    password: SecretRef
    logged_in_regex: str
    logged_out_regex: str = ""
    session: str = "cookie"         # cookie | header
    session_headers: str = ""       # e.g. Authorization:Bearer {%json:authentication.token%}
    dedicated_test_account: bool = False
    test_host: bool = False
    # Round 6b (Sentinel R6-M2): login metering and, for a non-test host, change control.
    max_logins: int = DEFAULT_LOGINS_LAB
    login_min_interval_ms: int = 1000
    window_ms: tuple[int, int] | None = None
    approval: dict = field(default_factory=dict)

    def summary(self) -> dict:
        return {"name": self.name, "host": self.host, "type": self.kind,
                "login_path": urlsplit(self.login_url).path, "session": self.session,
                "username_ref": self.username.describe(),
                "password_ref": self.password.describe(),
                "dedicated_test_account": self.dedicated_test_account,
                "max_logins": self.max_logins,
                "login_min_interval_ms": self.login_min_interval_ms,
                "logged_out_indicator": bool(self.logged_out_regex),
                "window": (None if not self.window_ms else
                           [_iso(self.window_ms[0]), _iso(self.window_ms[1])]),
                "approval_ticket": self.approval.get("ticket")}

    def in_window(self, now_ms: int) -> bool:
        return self.window_ms is None or self.window_ms[0] <= now_ms < self.window_ms[1]

    def login_path(self) -> str:
        return urlsplit(self.login_url).path or "/"


@dataclass(frozen=True)
class Capabilities:
    write: dict = field(default_factory=dict)        # host -> WritePolicy
    auth: dict = field(default_factory=dict)         # name -> AuthProfile
    api_import_dir: Path | None = None
    zap_api_import_dir: str | None = None            # the same folder as ZAP sees it
    api_import_source: str = ""

    def write_for(self, host: str) -> WritePolicy | None:
        return self.write.get(host.lower())

    def summary(self) -> dict:
        return {"write_scanning": {h: w.summary() for h, w in sorted(self.write.items())},
                "auth_profiles": {n: a.summary() for n, a in sorted(self.auth.items())},
                "api_import": bool(self.api_import_dir), "api_import_source":
                self.api_import_source or None}


# ------------------------------------------------------------------------- parsing
_AUTH_PROFILE_KEYS = frozenset({
    "type", "login_url", "login_body", "username_ref", "password_ref", "logged_in_regex",
    "logged_out_regex", "session", "session_headers", "dedicated_test_account",
    "max_logins", "max_login_rps", "window", "approval", "description"})


def _auth_profile(name: str, raw: dict, policy: Policy, test: bool) -> AuthProfile:
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,40}", name):
        raise CapabilityError(f"auth profile name {name!r}: letters, digits, - and _ only.")
    if not isinstance(raw, dict):
        raise CapabilityError(f"auth profile {name}: must be an object.")
    for bad in ("username", "password", "token", "secret", "credentials"):
        if bad in raw:
            raise CapabilityError(f"auth profile {name}: literal '{bad}' is refused; use "
                                  "username_ref / password_ref (env var or 0600 file).")
    extra = set(raw) - _AUTH_PROFILE_KEYS
    if extra:
        raise CapabilityError(f"auth profile {name}: unknown keys {sorted(extra)}.")
    kind = raw.get("type", "form")
    if kind not in AUTH_TYPES:
        raise CapabilityError(f"auth profile {name}: type must be one of {AUTH_TYPES}.")
    try:
        login = policy.check_target(str(raw.get("login_url", "")))
    except PolicyError as exc:
        raise CapabilityError(f"auth profile {name}: login_url refused: {exc}") from None
    if urlsplit(login).query or "?" in login:
        raise CapabilityError(f"auth profile {name}: login_url must not have a query string "
                              "(the guard allows the login POST to the exact path only).")
    host = (urlsplit(login).hostname or "").lower()
    if host not in policy.http_hosts and not test and raw.get("dedicated_test_account") is not True:
        raise CapabilityError(f"auth profile {name}: a non-test host needs "
                              "\"dedicated_test_account\": true (never a real user's account).")
    body = str(raw.get("login_body") or "")
    if "{%username%}" not in body or "{%password%}" not in body:
        raise CapabilityError(f"auth profile {name}: login_body must contain {{%username%}} "
                              "and {%password%} placeholders.")
    li = str(raw.get("logged_in_regex") or "")
    if not li:
        raise CapabilityError(f"auth profile {name}: logged_in_regex is required (session "
                              "verification).")
    for what in ("logged_in_regex", "logged_out_regex"):
        if raw.get(what):
            try:
                re.compile(str(raw[what]))
            except re.error as exc:
                raise CapabilityError(f"auth profile {name}: {what}: {exc}") from None
            # Round 6d: ZAP evaluates it in Java. Round 6e (R6d-L1): on whole response
            # bodies, so no unbounded repeats at all.
            why = regex_problem(str(raw[what]), kind="body")
            if why:
                raise CapabilityError(f"auth profile {name}: {what} refused: {why}.")
    session = raw.get("session", "cookie")
    if session not in SESSION_TYPES:
        raise CapabilityError(f"auth profile {name}: session must be one of {SESSION_TYPES}.")
    headers = str(raw.get("session_headers") or "")
    if session == "header" and not headers:
        raise CapabilityError(f"auth profile {name}: session 'header' needs session_headers.")
    if headers:
        _check_session_headers(name, headers)
    nontest = host not in policy.http_hosts and not test
    lo = str(raw.get("logged_out_regex") or "")
    try:
        lrps = float(raw.get("max_login_rps", DEFAULT_LOGIN_RPS_REAL if nontest
                             else DEFAULT_LOGIN_RPS_LAB))
        lmax = int(raw.get("max_logins", DEFAULT_LOGINS_REAL if nontest else DEFAULT_LOGINS_LAB))
    except (TypeError, ValueError):
        raise CapabilityError(f"auth profile {name}: max_login_rps / max_logins must be "
                              "numbers.") from None
    if not 0 < lrps <= (MAX_LOGIN_RPS_REAL if nontest else MAX_LOGIN_RPS_LAB):
        raise CapabilityError(f"auth profile {name}: max_login_rps must be > 0 and <= "
                              f"{MAX_LOGIN_RPS_REAL if nontest else MAX_LOGIN_RPS_LAB}.")
    if not 1 <= lmax <= (MAX_LOGINS_REAL if nontest else DEFAULT_LOGINS_LAB):
        raise CapabilityError(f"auth profile {name}: max_logins out of range.")
    window = None
    approval = raw.get("approval") or {}
    if not nontest and raw.get("window") is not None:
        # Round 6c (Sentinel I-6b-4): a lab profile's window is honoured, not ignored.
        window = _window(raw.get("window"), f"auth profile {name}")
    if nontest:
        # A login is a state change on the target (session, last-login, audit rows): a
        # non-test host gets the same change control as writes (Sentinel R6-M2 / N2).
        if not lo:
            raise CapabilityError(f"auth profile {name}: logged_out_regex is mandatory for a "
                                  "non-test host (without it ZAP logs in again before "
                                  "almost every request).")
        window = _window(raw.get("window"), f"auth profile {name}")
        need = ("ticket", "approved_by", "owner_signoff", "test_account")
        if not isinstance(approval, dict):
            raise CapabilityError(f"auth profile {name}: approval must be an object.")
        missing = [k for k in need if not approval.get(k)]
        if missing:
            raise CapabilityError(f"auth profile {name}: approval needs {list(need)}; "
                                  f"missing {missing}.")
    return AuthProfile(
        name=name, host=host, kind=kind, login_url=login, login_body=body,
        username=SecretRef.parse(raw.get("username_ref"), f"auth profile {name} username_ref"),
        password=SecretRef.parse(raw.get("password_ref"), f"auth profile {name} password_ref"),
        logged_in_regex=li, logged_out_regex=str(raw.get("logged_out_regex") or ""),
        session=session, session_headers=headers,
        dedicated_test_account=raw.get("dedicated_test_account") is True, test_host=test,
        max_logins=lmax, login_min_interval_ms=int(-(-1000 // lrps)), window_ms=window,
        approval=dict(approval))


def _window(w, what: str) -> tuple[int, int]:
    if not isinstance(w, dict) or "start" not in w or "end" not in w:
        raise CapabilityError(f"{what}: a maintenance window "
                              '{"start": ..., "end": ...} is mandatory.')
    start, end = parse_time(w["start"], "window.start"), parse_time(w["end"], "window.end")
    if not 0 < end - start <= MAX_WINDOW_HOURS * 3600 * 1000:
        raise CapabilityError(f"{what}: window must be positive and at most "
                              f"{MAX_WINDOW_HOURS} hours.")
    return start, end


# Round 6c (Sentinel I-6b-3): only the ZAP header-session templates zap-mcp needs, with a
# plain path; any other template-shaped text ({%...%} with another or no prefix, {{...}},
# ${...}, #{...}, <%...%>) is refused - it could be a literal credential in disguise or a
# template another layer expands.
_ZAP_TEMPLATE_RE = re.compile(r"\{%(?:json|header):[A-Za-z0-9_.\[\]-]{1,128}%\}")
_TEMPLATE_SHAPED_RE = re.compile(r"\{%|%\}|\{\{|\}\}|\$\{|#\{|<%|%>|\$\(")


def _check_session_headers(name: str, headers: str) -> None:
    """Round 6b (Sentinel R6-I5) / 6c (I-6b-3): every session header value is exactly one
    ZAP template ({%json:path%} or {%header:name%}) with at most a scheme word in front;
    literal credentials and any other template-shaped value are refused."""
    for line in re.split(r"[\r\n]+", headers):
        if not line.strip():
            continue
        hname, sep, value = line.partition(":")
        if not sep or not re.fullmatch(r"[A-Za-z0-9-]{1,64}", hname.strip()):
            raise CapabilityError(f"auth profile {name}: session_headers lines must be "
                                  "'Header-Name:value'.")
        m = re.fullmatch(r"\s*(?:(?:Bearer|Token|Basic|JWT)\s+)?(\{%[^\s]*?%\})\s*", value,
                         re.IGNORECASE)
        if not m or not _ZAP_TEMPLATE_RE.fullmatch(m.group(1)) or \
                _TEMPLATE_SHAPED_RE.search(_ZAP_TEMPLATE_RE.sub("", value)):
            raise CapabilityError(f"auth profile {name}: session_headers must be one ZAP "
                                  "template, {%json:<path>%} or {%header:<name>%} (e.g. "
                                  "Authorization:Bearer {%json:authentication.token%}); "
                                  "literal credentials and other template forms are "
                                  "refused.")


# Random paths a specific allow entry must never match (Sentinel R6-L2: catch-alls such as
# ^/.*?, ^/\S*, ^/[^\n]*, ^/.{0,} or ^(/|$) were accepted before).
_PROBE_PATHS = ("/", "/x", "/zq9", "/zq9x7k2/b", "/a/b/c/d", "/%41", "/.", "/-", "/_",
                "/0", "/index.html", "/api", "/api/", "/login", "/admin/users/1")


# Round 6c (Sentinel R6b-L1): a broad probe set - every first character, with and without
# a second segment, scheme-relative and dot paths.
_PROBE_CHARS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.~%"
_BROAD_PROBES = _PROBE_PATHS + tuple(
    x for c in _PROBE_CHARS for x in (f"/{c}", f"/{c}zq9", f"/{c}zq9/1", f"//{c}", f"/{c}/")) \
    + ("//", "///x", "/./x", "/../x", "/;x", "/?x", "/#x", "/\n", "/zq9\n")
_PATH_LITERAL = frozenset(map(ord, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
                                   "0123456789_-"))


def _ends_anchored(seq: list) -> bool:
    if not seq:
        return False
    op, av = seq[-1]
    if op is _sre.AT:
        return av in (_sre.AT_END, _sre.AT_END_STRING)
    if op is _sre.BRANCH:
        return all(_ends_anchored(list(alt)) for alt in av[1])
    if op is _sre.SUBPATTERN:
        return _ends_anchored(list(av[-1]))
    return False


def _alternatives_specific(seq: list, st: int = 0, n: int = 0, budget: list | None = None
                           ) -> bool:
    """Every alternative of the parsed entry (the parser factors common prefixes out of
    'a|b' and inlines '(?:a|b)', so alternation is expanded wherever it appears in the
    prefix) must read '^', '/', at least two literal path characters, ..., and end with
    '$'. st: 0 expects '^', 1 expects '/', 2 counts literal path characters."""
    budget = budget if budget is not None else [2000]
    budget[0] -= 1
    if budget[0] < 0:
        return False
    for idx, (op, av) in enumerate(seq):
        if op is _sre.BRANCH:
            return all(_alternatives_specific(list(alt) + seq[idx + 1:], st, n, budget)
                       for alt in av[1])
        if st == 0:
            if (op, av) != (_sre.AT, _sre.AT_BEGINNING):
                return False
            st = 1
        elif st == 1:
            if (op, av) != (_sre.LITERAL, ord("/")):
                return False
            st = 2
        elif op is _sre.LITERAL and av in _PATH_LITERAL:
            n += 1
        else:
            return n >= 2 and _ends_anchored(seq)
    return False


def _specific_path(p: str) -> bool:
    """Round 6c (Sentinel R6b-L1): the entry is parsed with Python's regex parser instead
    of being matched as text. Alternation ('a|b', also inside a leading group) is expanded
    and EVERY alternative must be '^/' + at least two literal path characters + ... + '$';
    then the whole entry must match none of a broad set of probe paths (every first
    character, second segments, '//', dot paths)."""
    try:
        tree = _sre.parse(p)
    except (re.error, OverflowError, RecursionError):
        return False
    if not _alternatives_specific(list(tree)):
        return False
    rx = re.compile(p, re.IGNORECASE | re.DOTALL)
    return not any(rx.search(x) for x in _BROAD_PROBES)


def _write_policy(host: str, raw: dict, policy: Policy, auth: dict, test: bool,
                  source: str) -> WritePolicy:
    host = host.lower()
    if host not in policy.allowed_hosts:
        raise CapabilityError(f"write scanning for {host}: not an allowed host.")
    if not isinstance(raw, dict):
        raise CapabilityError(f"write scanning for {host}: must be an object.")
    known = {"methods", "allow_paths", "deny_paths", "max_rps", "max_requests", "dry_run",
             "auth_profile", "window", "approval", "spider_post_forms"}
    extra = set(raw) - known
    if extra:
        raise CapabilityError(f"write scanning for {host}: unknown keys {sorted(extra)}.")
    methods = tuple(str(m).upper() for m in raw.get("methods", UNSAFE_METHODS if test else []))
    if not methods or not set(methods) <= set(UNSAFE_METHODS):
        raise CapabilityError(f"write scanning for {host}: methods must be a non-empty subset "
                              f"of {list(UNSAFE_METHODS)}.")
    allow = _regexes(raw.get("allow_paths", ["^/"] if test else None),
                     f"write scanning for {host}: allow_paths")
    deny = _regexes(raw.get("deny_paths", []), f"write scanning for {host}: deny_paths")
    try:
        rps = float(raw.get("max_rps", 20.0 if test else 1.0))
        cap = int(raw.get("max_requests", 100000 if test else 500))
    except (TypeError, ValueError):
        raise CapabilityError(f"write scanning for {host}: max_rps / max_requests must be "
                              "numbers.") from None
    if not 0 < rps <= (MAX_WRITE_RPS_LAB if test else MAX_WRITE_RPS_REAL):
        raise CapabilityError(f"write scanning for {host}: max_rps must be > 0 and <= "
                              f"{MAX_WRITE_RPS_LAB if test else MAX_WRITE_RPS_REAL}.")
    if not 4 <= cap <= (MAX_WRITE_REQUESTS_LAB if test else MAX_WRITE_REQUESTS_REAL):
        raise CapabilityError(f"write scanning for {host}: max_requests out of range "
                              "(4 or more: it counts wire requests, up to 4 per approved "
                              "write).")
    dry = raw.get("dry_run", not test)
    if dry not in (True, False):
        raise CapabilityError(f"write scanning for {host}: dry_run must be true or false.")
    prof = raw.get("auth_profile")
    if prof is not None and prof not in auth:
        raise CapabilityError(f"write scanning for {host}: auth_profile {prof!r} is not "
                              "defined.")
    window = None
    if test and raw.get("window") is not None:
        # Round 6c (I-6b-4): a lab host's write window is honoured, not ignored.
        window = _window(raw.get("window"), f"write scanning for {host}")
    approval = raw.get("approval") or {}
    for p in allow:
        if not p.startswith("^/"):
            raise CapabilityError(f"write scanning for {host}: allow_paths entry {p!r} must be "
                                  "anchored at the path start ('^/...'); it is matched "
                                  "against the path only, never the query.")
    if not test:
        if not allow or any(_CATCH_ALL.match(p) or not _specific_path(p) for p in allow):
            raise CapabilityError(f"write scanning for {host}: allow_paths must list the "
                                  "specific paths that may receive writes: '^/<literal "
                                  "prefix>...$', anchored at both ends, no catch-all; with "
                                  "'|', every alternative must be '^/<literal prefix>...$' "
                                  "(prefer one entry per path).")
        if not prof:
            raise CapabilityError(f"write scanning for {host}: auth_profile is mandatory (a "
                                  "dedicated test account) for a non-test host.")
        if not auth[prof].dedicated_test_account or auth[prof].host != host:
            raise CapabilityError(f"write scanning for {host}: auth_profile {prof!r} must be a "
                                  "dedicated test account on the same host.")
        window = _window(raw.get("window"), f"write scanning for {host}")
        need = ("ticket", "approved_by", "owner_signoff", "test_account", "backups_verified")
        missing = [k for k in need if not approval.get(k)]
        if missing or approval.get("backups_verified") is not True:
            raise CapabilityError(f"write scanning for {host}: approval needs {list(need)} "
                                  f"(backups_verified: true); missing {missing}.")
    return WritePolicy(host=host, methods=methods, allow_paths=allow, deny_paths=deny,
                       max_rps=rps, max_requests=cap, dry_run=dry, auth_profile=prof,
                       window_ms=window, approval=dict(approval),
                       spider_post_forms=raw.get("spider_post_forms", test) is True,
                       test_host=test, source=source)


def load_capabilities(raw: dict, system_policy: dict | None, policy: Policy) -> Capabilities:
    """Build the capabilities from the admin policy (any host) and, for test hosts only,
    the user config. Raises CapabilityError (start-up refusal) on anything invalid."""
    sp = system_policy or {}
    test_hosts = set(policy.http_hosts)
    for key in ("write_scanning", "auth_profiles", "api_import_dir"):
        if key in raw:
            raise CapabilityError(f"'{key}' may only be set in the admin system policy; the "
                                  f"user config may use 'lab_{key}' for test hosts.")
    lab_keys = [k for k in ("lab_write_scanning", "lab_auth_profiles", "lab_api_import_dir")
                if raw.get(k)]
    if lab_keys and system_policy is not None and sp.get("allow_lab_capabilities") is not True:
        raise CapabilityError(f"{lab_keys} in the user config need the admin system policy to "
                              'set "allow_lab_capabilities": true.')
    auth: dict[str, AuthProfile] = {}
    for name, prof in (sp.get("auth_profiles") or {}).items():
        a = _auth_profile(name, prof, policy, False)
        auth[name] = a
    for name, prof in (raw.get("lab_auth_profiles") or {}).items():
        if name in auth:
            raise CapabilityError(f"lab auth profile {name} would shadow a policy profile.")
        a = _auth_profile(name, prof, policy, True)
        if a.host not in test_hosts:
            raise CapabilityError(f"lab auth profile {name}: host {a.host} is not a test host; "
                                  "non-test profiles belong in the system policy.")
        auth[name] = a
    write: dict[str, WritePolicy] = {}
    for host, w in (sp.get("write_scanning") or {}).items():
        write[host.lower()] = _write_policy(host, w, policy, auth, host.lower() in test_hosts,
                                            "system_policy")
    for host, w in (raw.get("lab_write_scanning") or {}).items():
        h = host.lower()
        if h not in test_hosts:
            raise CapabilityError(f"lab_write_scanning: {h} is not a test host; write "
                                  "scanning for a real host is set only in the admin system "
                                  "policy (write_scanning).")
        if h in write:
            raise CapabilityError(f"lab_write_scanning: {h} is already set by the system "
                                  "policy; the user config cannot change it.")
        write[h] = _write_policy(h, w, policy, auth, True, "lab_config")
    imp_dir, zap_dir, src = None, None, ""
    if sp.get("api_import_dir"):
        imp_dir, zap_dir, src = Path(str(sp["api_import_dir"])), sp.get("zap_api_import_dir"), \
            "system_policy"
    elif raw.get("lab_api_import_dir"):
        if not policy.allowed_hosts <= policy.http_hosts:
            raise CapabilityError("lab_api_import_dir is only allowed when every allowed host "
                                  "is a test host.")
        imp_dir, zap_dir, src = Path(str(raw["lab_api_import_dir"])), \
            raw.get("lab_zap_api_import_dir"), "lab_config"
    if imp_dir is not None and not imp_dir.is_absolute():
        raise CapabilityError("api_import_dir must be an absolute path.")
    return Capabilities(write=write, auth=auth, api_import_dir=imp_dir,
                        zap_api_import_dir=str(zap_dir) if zap_dir else None,
                        api_import_source=src)


# ------------------------------------------------------------------ API definitions
def check_import_name(name: str) -> str:
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", name) \
            or name.startswith(".") or ".." in name:
        raise PolicyError("Definition file name: letters, digits, '.', '-', '_' only, no "
                          "folders.")
    return name


def openapi_endpoints(doc: dict, base: str | None) -> list[str]:
    """Absolute URLs an OpenAPI 2/3 document targets (servers x paths, or base x paths)."""
    paths = list((doc.get("paths") or {}).keys())
    roots: list[str] = []
    if base:
        # target_url overrides the definition's server origin; keep each server's path.
        b = urlsplit(base)
        origin = f"{b.scheme}://{b.netloc}"
        roots = [base.rstrip("/")]
        for s in doc.get("servers") or []:
            sp = urlsplit(str((s or {}).get("url") or "/")).path.rstrip("/")
            if sp and origin + sp not in roots:
                roots.append(origin + sp)
        if doc.get("basePath"):
            roots.append(origin + str(doc["basePath"]).rstrip("/"))
    elif doc.get("swagger"):
        host = doc.get("host")
        bp = str(doc.get("basePath") or "")
        for scheme in doc.get("schemes") or ["https"]:
            roots.append(f"{scheme}://{host}{bp}".rstrip("/") if host else bp.rstrip("/"))
    else:
        for s in doc.get("servers") or [{"url": "/"}]:
            roots.append(str((s or {}).get("url") or "/").rstrip("/"))
    out = []
    for r in roots:
        for p in paths:
            out.append(f"{r}/{str(p).lstrip('/')}")
    return out
