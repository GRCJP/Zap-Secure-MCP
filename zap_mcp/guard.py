"""ZAP request guard (round 5, Sentinel H-1 and H-3).

ZAP's context exclusions are matched against the URL *path* only (query string removed)
and against the stored, still percent-encoded URI, and active-scan rules send guessed
paths that are not in the site tree at all. So the context alone cannot enforce what
zap-mcp checks in Python. The guard closes that gap inside ZAP itself:

* zap-mcp writes an HttpSender script (Graal.js) and loads it into ZAP from
  setup_context. ZAP runs HttpSender scripts for every outgoing request: spider, AJAX
  spider (browser via the proxy), active scan, manual requests.
* For each request the script checks, in this order:
    1. origin   - scheme://host[:port] must be one of the approved site roots;
    2. method   - must be in allowed_methods (default GET, HEAD, OPTIONS: no form POST,
                  PUT, DELETE or PATCH reaches the target);
    3. exclusion - every exclusion regex, case-insensitive, against the FULL URL
                  (path + query), raw and percent-decoded up to three times; the same
                  semantics as Policy.is_excluded in Python.
* A blocked request is rewritten to GET http://blocked.zap-mcp.invalid/ with no body.
  ".invalid" never resolves (RFC 2606), so the request never leaves the ZAP host.
* The script counts blocked requests in ZAP global variables (zmg.blocked, zmg.last,
  zmg.r.<reason>), which zap-mcp reads back and audits. Every error path inside the script
  blocks instead of throwing: ZAP disables an HttpSender script that throws.

Round 6 (policy-controlled write scanning, authenticated scanning):

* ``CFG.write[origin]`` (only for hosts with a WritePolicy from the admin policy, or a lab
  opt-in for a test host) lets the listed unsafe methods through, after the exclusion
  check, only if: the path has no traversal / encoded-slash / ';' tricks, no deny_paths
  pattern matches (raw or decoded), an allow_paths pattern matches the raw path+query, the
  time is inside the maintenance window, the per-host request cap and minimum interval
  (max_rps) are respected, and the write-audit backlog has room. In dry-run mode the
  request is blocked (sent to the .invalid sink) but recorded as "would send".
* ``CFG.auth[origin]`` lets exactly the configured login path through with POST (the
  dedicated test account's login, only from ZAP's authentication initiators 5/14), with no
  query or fragment, recorded as "auth". Round 6b (Sentinel R6-M2): logins are metered by a
  per-host budget (``zmg.ln.<j>``), a minimum interval (``zmg.lt.<j>``) and the profile's
  window (reasons login_cap, login_rate, login_window).
* Writes also need the per-host gate ``zmg.wo.<i>``, which zap-mcp sets to the ZAP initiator
  of the approved write scan it started ("2" active scanner, "3" spider) while that scan runs
  and to "0" when it ends (reason "write_closed"); a request from any other initiator (proxy,
  manual request, AJAX browser, importer) gets "write_initiator" even while it is open
  (Sentinel R6-L1).
* Every write/dry-run/auth request is appended to ``zmg.wlog`` (seq, kind, method,
  initiator, URL);
  zap-mcp writes one audit record per line and acknowledges in ``zmg.wack``. If more than
  WRITE_BACKLOG records are unacknowledged the guard blocks further writes (no write is
  ever sent without room for its audit record).
* Counter updates run under one JVM-wide lock (System properties putIfAbsent), so ZAP's
  scanner threads cannot race past the cap or the rate.

setup_context verifies the guard: the script must be listed, enabled and error-free,
and a self-test request to a nonce URL on a .invalid host must be counted as blocked.
"""
from __future__ import annotations

import json
import re
from urllib.parse import urlsplit

from .policy import MAX_URL_LEN as POLICY_MAX_URL_LEN
from .policy import Policy, zap_exclude_regex

GUARD_SCRIPT_NAME = "zap-mcp-request-guard"
# ZAP global variables (keys must be < 30 characters; a longer key makes the script throw,
# and ZAP then DISABLES the script - found in the round-5 live run).
VAR_BLOCKED = "zmg.blocked"
VAR_LAST = "zmg.last"
# R5-L7: random id of the running ZAP instance (global vars do not survive a ZAP restart).
VAR_INSTANCE = "zmg.inst"
REASONS = ("origin", "method", "exclusion", "error", "write_path", "write_deny",
           "write_window", "write_cap", "write_rate", "write_backlog", "dry_run",
           "write_closed", "write_initiator", "login_window", "login_cap", "login_rate",
           "write_gap", "url_length")
VAR_WSEQ = "zmg.wseq"
VAR_WLOG = "zmg.wlog"
VAR_WACK = "zmg.wack"
# Round 6c (Sentinel I-6b-5): set by zap-mcp when the write log has a sequence gap; while
# set, the guard blocks every write and login (reason write_gap). zap-mcp never clears it:
# only a fresh ZAP process (new window) does.
VAR_GAP = "zmg.gap"
# Round 6c (N10): the guard records ZAP's JVM proxy properties here when it loads.
VAR_JVP = "zmg.jvp"
JVP_KEYS = ("http.proxyHost", "http.proxyPort", "https.proxyHost", "https.proxyPort",
            "http.nonProxyHosts")
WRITE_BACKLOG = 500
MAX_WRITE_HOSTS = 5
MAX_AUTH_HOSTS = 5
# Round 6b (Sentinel R6-L2 / N5): also encoded ';' (%3b), NUL (%00), double encoding (%25)
# and overlong / non-shortest UTF-8 lead bytes (%c0, %c1, %e0%8x/%e0%9x, %f0%8x).
# Round 6d (R6c-L3): an unsafe request whose path+query is longer than this is refused
# before any admin regex runs on it (bounds regex work in ZAP's sender threads).
MAX_WRITE_PQ = 2048
# Round 6e (Sentinel R6d-L1/L2): every request (any method) whose URL is longer than this is
# blocked before ANY regex (exclusions, allow/deny) runs on it. With the round-6e lint
# (at most one backtracking unbounded repeat per admin pattern) this bounds the regex work
# per request in ZAP's sender threads. The Python Policy refuses such URLs too.
MAX_URL_LEN = POLICY_MAX_URL_LEN
# Round 6e (Sentinel I-6d-2): self-test verdicts get their own variable, so concurrent scan
# traffic (which rewrites zmg.last) cannot make the self-test fail or pass by accident.
VAR_SELFTEST = "zmg.st"
SELFTEST_MARK = "zap-mcp-selftest"
_BAD_WRITE_PATH = (r"(^|/)\.\.?(/|$)|%2e|%2f|%5c|\\|//|;|%3b|%00|%25|%c[01]|%e0%[89]"
                   r"|%f0%8|[\x00-\x1f\x7f]")


def var_reason(why: str) -> str:
    return f"zmg.r.{why}"
SAFE_METHODS = ("GET", "HEAD", "OPTIONS")
BLOCKED_URL = "http://blocked.zap-mcp.invalid/"
SELFTEST_HOST = "zap-mcp-selftest.invalid"

_TEMPLATE = r"""// zap-mcp request guard - generated by zap-mcp; do not edit.
var CFG = __CONFIG__;
var Pattern = Java.type("java.util.regex.Pattern");
var ScriptVars = Java.type("org.zaproxy.zap.extension.script.ScriptVars");
var URI = Java.type("org.apache.commons.httpclient.URI");
// Sentinel R5-L1: DOTALL so "." also crosses decoded line terminators (%0a, %0d, %85,
// U+2028/9), UNICODE_CASE so case folding matches Python's (e.g. U+017F long s).
var FLAGS = __FLAGS__;
var PATS = CFG.block.map(function (p) { return Pattern.compile(p, FLAGS); });

function pdecode(s) {
  return s.replace(/%([0-9a-fA-F]{2})/g, function (m, h) {
    return String.fromCharCode(parseInt(h, 16));
  });
}

// UTF-8 decoding as Python's unquote does it (%c5%bf -> U+017F); null if not valid UTF-8.
function udecode(s) {
  try { return decodeURIComponent(s); } catch (e) { return null; }
}

function originOf(uri) {
  var scheme = String(uri.getScheme()).toLowerCase();
  var host = String(uri.getHost()).toLowerCase();
  var port = uri.getPort();
  if (port < 0) { port = scheme === "https" ? 443 : 80; }
  var dflt = (scheme === "https" && port === 443) || (scheme === "http" && port === 80);
  return scheme + "://" + host + (dflt ? "" : ":" + port);
}

var BADPATH = new RegExp(CFG.bad_write_path, "i");
var WPATS = {};
Object.keys(CFG.write).forEach(function (o) {
  WPATS[o] = {allow: CFG.write[o].allow.map(function (p) { return Pattern.compile(p, FLAGS); }),
              deny: CFG.write[o].deny.map(function (p) { return Pattern.compile(p, FLAGS); })};
});
var SP = Java.type("java.lang.System").getProperties();
var RL = Java.type("java.util.concurrent.locks.ReentrantLock");
SP.putIfAbsent("zap-mcp.guard.lock", new RL());
var LOCK = SP.get("zap-mcp.guard.lock");
// Round 6c (N10): record the JVM proxy properties so zap-mcp can check that ZAP's own
// parsers (swagger-parser) send their fetches through ZAP, i.e. through this guard.
(function () {
  try {
    var v = [];
    var k = ["http.proxyHost", "http.proxyPort", "https.proxyHost", "https.proxyPort",
             "http.nonProxyHosts"];
    for (var i = 0; i < k.length; i++) {
      var x = SP.getProperty(k[i]);
      v.push(x === null ? "<unset>" : String(x));
    }
    ScriptVars.setGlobalVar("zmg.jvp", v.join("\t"));
  } catch (e) { /* reporting only */ }
})();
function gapped() {
  var g = ScriptVars.getGlobalVar("zmg.gap");
  return g !== null && g !== "";
}

function excluded(c) {
  for (var i = 0; i < 4; i++) {
    var cands = [c];
    var u = udecode(c);
    if (u !== null && u !== c) { cands.push(u); }
    for (var k = 0; k < cands.length; k++) {
      for (var j = 0; j < PATS.length; j++) {
        if (PATS[j].matcher(cands[k]).matches()) { return true; }
      }
    }
    var d = pdecode(c);
    if (d === c) { break; }
    c = d;
  }
  return false;
}

function anyDecoded(pats, s) {
  var c = s;
  for (var i = 0; i < 4; i++) {
    var cands = [c];
    var u = udecode(c);
    if (u !== null && u !== c) { cands.push(u); }
    for (var k = 0; k < cands.length; k++) {
      for (var j = 0; j < pats.length; j++) {
        if (pats[j].matcher(cands[k]).find()) { return true; }
      }
    }
    var d = pdecode(c);
    if (d === c) { break; }
    c = d;
  }
  return false;
}

function gnum(key) {
  var v = ScriptVars.getGlobalVar(key);
  return v ? parseInt(v, 10) : 0;
}

// Append one write-audit record; false if the backlog is full (caller blocks).
function record(kind, method, url, init) {
  var seq = gnum("zmg.wseq") + 1;
  var ack = gnum("zmg.wack");
  if (seq - ack > CFG.write_backlog) { return false; }
  var old = ScriptVars.getGlobalVar("zmg.wlog") || "";
  var keep = old.split("\n").filter(function (l) {
    return l && parseInt(l.split("\t")[0], 10) > ack;
  });
  keep.push(seq + "\t" + kind + "\t" + method + "\t" + init + "\t" + url.substring(0, 300));
  ScriptVars.setGlobalVar("zmg.wlog", keep.join("\n"));
  ScriptVars.setGlobalVar("zmg.wseq", String(seq));
  return true;
}

function writeVerdict(o, idx, method, path, pq, url, now, init) {
  var w = CFG.write[o];
  // zap-mcp opens the per-host write gate only while an approved write scan runs, and
  // only for that scan's ZAP initiator (2 active scanner, 3 spider; Sentinel R6-L1).
  var gate = ScriptVars.getGlobalVar("zmg.wo." + idx);
  if (gate === null || gate === "0" || gate === "") { return "write_closed"; }
  if (gate !== String(init)) { return "write_initiator"; }
  if (pq.length > CFG.max_write_pq || BADPATH.test(path)) { return "write_path"; }
  if (anyDecoded(WPATS[o].deny, pq)) { return "write_deny"; }
  // The allow list matches the path only (no query string; R6-L2).
  var ok = false;
  for (var j = 0; j < WPATS[o].allow.length; j++) {
    if (WPATS[o].allow[j].matcher(path).find()) { ok = true; break; }
  }
  if (!ok) { return "write_path"; }
  if (w.window !== null && (now < w.window[0] || now >= w.window[1])) { return "write_window"; }
  if (gapped()) { return "write_gap"; }
  LOCK.lock();
  try {
    var n = gnum("zmg.wn." + idx);
    if (n + w.wire_factor > w.max_requests) { return "write_cap"; }
    var last = gnum("zmg.wt." + idx);
    if (last > 0 && now - last < w.min_interval_ms) { return "write_rate"; }
    if (!record(w.dry_run ? "dry" : "sent", method, url, init)) { return "write_backlog"; }
    ScriptVars.setGlobalVar("zmg.wn." + idx, String(n + w.wire_factor));
    ScriptVars.setGlobalVar("zmg.wt." + idx, String(now));
  } finally { LOCK.unlock(); }
  return w.dry_run ? "dry_run" : null;
}

function verdict(msg, initiator) {
  var h = msg.getRequestHeader();
  var method = String(h.getMethod()).toUpperCase();
  var uri = h.getURI();
  var o = originOf(uri);
  if (CFG.origins.indexOf(o) < 0) { return "origin"; }
  var c = String(uri.toString());
  if (c.length > CFG.max_url) { return "url_length"; }
  var path = String(uri.getEscapedPath() || "/");
  var q = uri.getEscapedQuery();
  var pq = path + (q === null ? "" : "?" + String(q));
  var a = CFG.auth[o];
  if (CFG.methods.indexOf(method) >= 0) {
    if (excluded(c)) { return "exclusion"; }
    // Round 6b: ZAP fetches the login page (GET, authentication initiator) before every
    // login attempt; a blocked login POST makes ZAP retry before every request, so the
    // GET is metered with the same window and interval (own timestamp zmg.lg.<j>).
    if (a && CFG.auth_initiators.indexOf(initiator) >= 0) {
      var gnow = Date.now();
      if (a.window !== null && (gnow < a.window[0] || gnow >= a.window[1])) {
        return "login_window";
      }
      LOCK.lock();
      try {
        var lg = gnum("zmg.lg." + a.index);
        if (lg > 0 && gnow - lg < a.min_interval_ms) { return "login_rate"; }
        ScriptVars.setGlobalVar("zmg.lg." + a.index, String(gnow));
      } finally { LOCK.unlock(); }
    }
    return null;
  }
  // Only ZAP's own login request (authentication initiators) is exempt; a scanner or
  // spider POST to the login URL is an ordinary write. Round 6b (Sentinel R6-M2): the
  // login is metered - window, per-host login budget and minimum interval.
  if (method === "POST" && a && a.paths.indexOf(path) >= 0 && c.indexOf("?") < 0 &&
      c.indexOf("#") < 0 && CFG.auth_initiators.indexOf(initiator) >= 0) {
    if (excluded(c)) { return "exclusion"; }
    var now = Date.now();
    if (a.window !== null && (now < a.window[0] || now >= a.window[1])) {
      return "login_window";
    }
    if (gapped()) { return "write_gap"; }
    LOCK.lock();
    try {
      var ln = gnum("zmg.ln." + a.index);
      if (ln >= a.max_logins) { return "login_cap"; }
      var lt = gnum("zmg.lt." + a.index);
      if (lt > 0 && now - lt < a.min_interval_ms) { return "login_rate"; }
      if (!record("auth", method, c, initiator)) { return "write_backlog"; }
      ScriptVars.setGlobalVar("zmg.ln." + a.index, String(ln + 1));
      ScriptVars.setGlobalVar("zmg.lt." + a.index, String(now));
    } finally { LOCK.unlock(); }
    return null;
  }
  var w = CFG.write[o];
  if (!w || w.methods.indexOf(method) < 0) { return "method"; }
  if (excluded(c)) { return "exclusion"; }
  return writeVerdict(o, w.index, method, path, pq, c, Date.now(), initiator);
}

// ZAP global-variable keys must be shorter than 30 characters.
function bump(key) {
  try {
    var n = parseInt(ScriptVars.getGlobalVar(key) || "0", 10) + 1;
    ScriptVars.setGlobalVar(key, String(n));
  } catch (e) { /* counting must never stop the block */ }
}

function block(msg, why) {
  var h = msg.getRequestHeader();
  var line = "";
  try { line = h.getMethod() + " " + String(h.getURI().toString()).substring(0, 300); }
  catch (e) { line = "?"; }
  h.setMethod("GET");
  h.setURI(new URI(CFG.blocked_url, true));
  h.setHeader("Host", "blocked.zap-mcp.invalid");
  msg.setRequestBody("");
  h.setContentLength(0);
  bump("zmg.blocked");
  bump("zmg.r." + why);
  try { ScriptVars.setGlobalVar("zmg.last", why + " " + line); } catch (e) { /* ignore */ }
  try {
    if (line.indexOf(CFG.selftest_mark) >= 0) {
      ScriptVars.setGlobalVar("zmg.st", why + " " + line);
    }
  } catch (e) { /* ignore */ }
}

// A script that throws is disabled by ZAP, and then nothing is guarded. So every error
// path blocks the request instead of throwing (fail closed).
function sendingRequest(msg, initiator, helper) {
  var why = null;
  try { why = verdict(msg, Number(initiator)); } catch (e) { why = "error"; }
  if (why === null) { return; }
  try { block(msg, why); } catch (e) {
    try { msg.getRequestHeader().setURI(new URI(CFG.blocked_url, true)); } catch (e2) { /* */ }
  }
}

function responseReceived(msg, initiator, helper) {}
"""


# ZAP HttpSender initiators of its own login requests (AUTHENTICATION_INITIATOR,
# AUTHENTICATION_HELPER_INITIATOR); every other initiator gets the write rules.
AUTH_INITIATORS = (5, 14)
ACTIVE_SCANNER_INITIATOR = 2
# Write-gate values (Sentinel R6-L1): the gate holds the initiator of the scan it is for.
INIT_ACTIVE = ACTIVE_SCANNER_INITIATOR
INIT_SPIDER = 3


def wire_factor(caps, host: str) -> int:
    """Upper bound on wire requests per approved write (see guard_config)."""
    return 4 if any(p.host == host for p in caps.auth.values()) else 2


def guard_config(policy: Policy, methods: tuple[str, ...], caps=None) -> dict:
    """The guard's configuration. ``caps`` is a capability.Capabilities (round 6); None or
    empty means the 5g behaviour: GET/HEAD/OPTIONS only, nothing else reaches a target."""
    write: dict = {}
    login: dict = {}
    if caps is not None:
        hosts = sorted(caps.write)
        if len(hosts) > MAX_WRITE_HOSTS:
            raise ValueError(f"write scanning is limited to {MAX_WRITE_HOSTS} hosts.")
        for i, host in enumerate(hosts):
            w = caps.write[host]
            # ZAP can re-send an approved request below the listener layer (re-login and
            # resend on a logged-out response, HTTP 401 challenge retry), so each approved
            # write is charged as wire_factor requests against the cap and the rate.
            f = wire_factor(caps, host)
            write[policy.origin_for(host)] = {
                "index": i, "methods": list(w.methods), "allow": list(w.allow_paths),
                "deny": list(w.deny_paths), "dry_run": w.dry_run,
                "min_interval_ms": f * (int(-(-1000 // w.max_rps)) if w.max_rps < 1000 else 1),
                "max_requests": w.max_requests, "wire_factor": f,
                "window": list(w.window_ms) if w.window_ms else None}
        ahosts = sorted({prof.host for prof in caps.auth.values()})
        if len(ahosts) > MAX_AUTH_HOSTS:
            raise ValueError(f"authenticated scanning is limited to {MAX_AUTH_HOSTS} hosts.")
        for j, host in enumerate(ahosts):
            profs = [x for x in caps.auth.values() if x.host == host]
            wins = [x.window_ms for x in profs if x.window_ms]
            wpol = caps.write_for(host)
            if wpol is not None and wpol.window_ms:
                wins.append(wpol.window_ms)  # N2: a write host's logins share its window
            login[policy.origin_for(host)] = {
                "index": j, "paths": sorted({x.login_path() for x in profs}),
                # the strictest of the host's profiles
                "max_logins": min(x.max_logins for x in profs),
                "min_interval_ms": max(x.login_min_interval_ms for x in profs),
                "window": ([max(w[0] for w in wins), min(w[1] for w in wins)]
                           if wins else None)}
    return {"origins": policy.site_urls(),
            "methods": [m.upper() for m in methods],
            # Same wrapping as the context exclusions: Java matches() needs a full match.
            "block": [zap_exclude_regex(p) for p in policy.exclusion_regexes],
            "blocked_url": BLOCKED_URL, "write": write, "auth": login,
            "bad_write_path": _BAD_WRITE_PATH, "max_write_pq": MAX_WRITE_PQ,
            "max_url": MAX_URL_LEN, "selftest_mark": SELFTEST_MARK,
            "write_backlog": WRITE_BACKLOG,
            "auth_initiators": list(AUTH_INITIATORS)}


# java.util.regex.Pattern flags used by the guard (R5-L1). The JVM parity test compiles the
# same patterns with the same flags.
JAVA_FLAGS = ("CASE_INSENSITIVE", "DOTALL", "UNICODE_CASE")


def render(policy: Policy, methods: tuple[str, ...] = SAFE_METHODS, caps=None) -> str:
    cfg = json.dumps(guard_config(policy, methods, caps), sort_keys=True)
    flags = " | ".join(f"Pattern.{f}" for f in JAVA_FLAGS)
    return _TEMPLATE.replace("__CONFIG__", cfg).replace("__FLAGS__", flags)


# ------------------------------------------------------------- Python mirror (round 6)
_FLAGS_PY = re.IGNORECASE | re.DOTALL


def _decoded(s: str) -> list[str]:
    from .policy import decode_candidates
    return decode_candidates(s)


def _zap_wire(url: str) -> str:
    """The URL as ZAP's HttpRequestHeader holds it (and the guard script sees it): no
    fragment, and an empty query string ('...?') dropped (Sentinel R6-I1 parity)."""
    u = url.split("#", 1)[0]
    return u[:-1] if u.endswith("?") else u


def _origin(url: str) -> tuple[str, str, str | None, str]:
    url = _zap_wire(url)
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    port = parts.port or (443 if scheme == "https" else 80)
    dflt = (scheme == "https" and port == 443) or (scheme == "http" and port == 80)
    origin = f"{scheme}://{host}" + ("" if dflt else f":{port}")
    return origin, parts.path or "/", (parts.query if "?" in url else None), url


def decide(cfg: dict, method: str, url: str, now_ms: int, state: dict,
           initiator: int = ACTIVE_SCANNER_INITIATOR) -> str | None:
    """Python mirror of the guard's verdict (same order, same state keys). ``state`` holds
    the ZAP global variables (strings). Returns the block reason, or None if sent."""
    method = method.upper()
    origin, path, query, full = _origin(url)
    if origin not in cfg["origins"]:
        return "origin"
    if len(full) > cfg["max_url"]:
        return "url_length"
    pq = path + ("" if query is None else "?" + query)
    pats = [re.compile(p, _FLAGS_PY) for p in cfg["block"]]

    def excluded(c: str) -> bool:
        return any(p.fullmatch(x) for x in _decoded(c) for p in pats)

    def num(k: str) -> int:
        return int(state.get(k) or 0)

    def record(kind: str) -> bool:
        seq, ack = num(VAR_WSEQ) + 1, num(VAR_WACK)
        if seq - ack > cfg["write_backlog"]:
            return False
        keep = [x for x in (state.get(VAR_WLOG) or "").split("\n")
                if x and int(x.split("\t")[0]) > ack]
        keep.append(f"{seq}\t{kind}\t{method}\t{initiator}\t{full[:300]}")
        state[VAR_WLOG] = "\n".join(keep)
        state[VAR_WSEQ] = str(seq)
        return True

    a = cfg["auth"].get(origin)
    if method in cfg["methods"]:
        if excluded(full):
            return "exclusion"
        if a and initiator in cfg["auth_initiators"]:
            # ZAP's login-page GET (before every login attempt) is metered too.
            if a["window"] is not None and not a["window"][0] <= now_ms < a["window"][1]:
                return "login_window"
            lg = num(f"zmg.lg.{a['index']}")
            if lg > 0 and now_ms - lg < a["min_interval_ms"]:
                return "login_rate"
            state[f"zmg.lg.{a['index']}"] = str(now_ms)
        return None
    if method == "POST" and a and path in a["paths"] and "?" not in full and \
            "#" not in full and initiator in cfg["auth_initiators"]:
        if excluded(full):
            return "exclusion"
        if a["window"] is not None and not a["window"][0] <= now_ms < a["window"][1]:
            return "login_window"
        if state.get(VAR_GAP):
            return "write_gap"
        j = a["index"]
        ln = num(f"zmg.ln.{j}")
        if ln >= a["max_logins"]:
            return "login_cap"
        lt = num(f"zmg.lt.{j}")
        if lt > 0 and now_ms - lt < a["min_interval_ms"]:
            return "login_rate"
        if not record("auth"):
            return "write_backlog"
        state[f"zmg.ln.{j}"] = str(ln + 1)
        state[f"zmg.lt.{j}"] = str(now_ms)
        return None
    w = cfg["write"].get(origin)
    if not w or method not in w["methods"]:
        return "method"
    if excluded(full):
        return "exclusion"
    gate = state.get(f"zmg.wo.{w['index']}")
    if gate in (None, "0", ""):
        return "write_closed"
    if gate != str(initiator):
        return "write_initiator"
    if len(pq) > cfg["max_write_pq"] or re.search(cfg["bad_write_path"], path, re.IGNORECASE):
        return "write_path"
    deny = [re.compile(p, _FLAGS_PY) for p in w["deny"]]
    if any(p.search(x) for x in _decoded(pq) for p in deny):
        return "write_deny"
    if not any(re.compile(p, _FLAGS_PY).search(path) for p in w["allow"]):
        return "write_path"
    if w["window"] is not None and not w["window"][0] <= now_ms < w["window"][1]:
        return "write_window"
    if state.get(VAR_GAP):
        return "write_gap"
    i = w["index"]
    n = num(f"zmg.wn.{i}")
    if n + w["wire_factor"] > w["max_requests"]:
        return "write_cap"
    last = num(f"zmg.wt.{i}")
    if last > 0 and now_ms - last < w["min_interval_ms"]:
        return "write_rate"
    if not record("dry" if w["dry_run"] else "sent"):
        return "write_backlog"
    state[f"zmg.wn.{i}"] = str(n + w["wire_factor"])
    state[f"zmg.wt.{i}"] = str(now_ms)
    return "dry_run" if w["dry_run"] else None


def parse_write_log(text: str, after: int) -> list[dict]:
    """Records in zmg.wlog with seq > after (kind: sent | dry | auth; initiator = the ZAP
    HttpSender initiator that sent it, Sentinel R6-L1)."""
    out = []
    for line in (text or "").split("\n"):
        parts = line.split("\t", 4)
        if len(parts) != 5 or not parts[0].isdigit() or int(parts[0]) <= after:
            continue
        out.append({"seq": int(parts[0]), "kind": parts[1], "method": parts[2],
                    "initiator": int(parts[3]) if parts[3].isdigit() else -1,
                    "url": parts[4]})
    return sorted(out, key=lambda r: r["seq"])


_LOOPBACK = {"127.0.0.1", "localhost", "::1", "[::1]"}


def jvm_proxy_status(value: str | None, zap_port: int) -> dict:
    """Round 6c (Sentinel N10): are ZAP's JVM proxy properties set so that ZAP's own
    parsers (swagger-parser's URL fetches) go through ZAP itself and so through the guard?
    ``value`` is the guard's zmg.jvp record. Membrane (SOAP) ignores these properties;
    condition 9 (egress limit) stays the control for it."""
    if not value:
        return {"ok": False, "detail": "not reported (guard not loaded yet)"}
    parts = value.split("\t")
    if len(parts) != len(JVP_KEYS):
        return {"ok": False, "detail": "malformed report"}
    p = dict(zip(JVP_KEYS, parts, strict=True))
    bad = []
    for scheme in ("http", "https"):
        if p[f"{scheme}.proxyHost"].strip().lower() not in _LOOPBACK:
            bad.append(f"-D{scheme}.proxyHost must be 127.0.0.1")
        if p[f"{scheme}.proxyPort"].strip() != str(zap_port):
            bad.append(f"-D{scheme}.proxyPort must be ZAP's port {zap_port}")
    # nonProxyHosts must be set and empty. The JDK (sun.net.spi.DefaultProxySelector) uses
    # "localhost|127.*|[::1]|0.0.0.0|[::0]" when it is unset and appends that list to any
    # non-empty value; "127.*" is a glob on the host NAME, so a DNS name such as
    # "127.x.example" that resolves to any address would be fetched directly, outside ZAP
    # and the guard (internal lab evidence evidence/lab/nph-result.txt, not published). Only the
    # empty string disables it.
    if p["http.nonProxyHosts"] != "":
        bad.append("-Dhttp.nonProxyHosts must be set and empty (any other value, or unset, "
                   "lets host names starting with 127. bypass ZAP)")
    return {"ok": not bad, "detail": "; ".join(bad) or "JVM proxy points at ZAP"}
