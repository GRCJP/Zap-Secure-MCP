"""Evidence mode: what tool results may return to the AI model (C-7 / F-9 primary control).

``summary`` (forced for every non-test host). Round 5c (Sentinel R5b-M1): a summary-mode
result carries **no target-derived content**. A finding is described only by ZAP's rule
and a redacted location:

    name (round 5d, R5c-L2: the alert title only if it equals ZAP's static rule name
    for that plugin id, read from ZAP's scanner list; otherwise [rule <id>]),
    rule_name (ZAP's static scanner name for the plugin id, "" if unknown),
    plugin_id, risk, confidence, cweid, wascid,
    rule_doc        ZAP's static description and solution for the rule
                    (https://www.zaproxy.org/docs/alerts/<plugin_id>/),
    url             a path template: scheme://host[:port]/; a segment is kept only if it
                    is in a fixed dictionary of common static words (``STATIC_SEGMENTS``:
                    api, rest, admin, login, static, assets, ...; round 5d, R5c-L2);
                    every other segment becomes [ID] (has a digit) or [SEG]; the query
                    becomes ?[QUERY]; fragment and userinfo dropped,
    param_location  query / path / cookie / header / body / other (from ZAP's input
                    vector, a fixed set),
    param_ref, attack_ref
                    short salted hashes (random per server process) of the parameter name
                    and of ZAP's attack string, so findings on the same parameter can be
                    grouped; they cannot be reversed by guessing (the salt never leaves
                    the process). Empty when ZAP gave none.

Never in summary mode: per-instance description/solution/reference text, parameter names,
attack strings, URL path segments outside the static dictionary, query names or values,
evidence, otherinfo, headers, bodies, cookies, message ids. Why all parameter names and
attacks, not only cookie/header/body ones: names carry data (``applicant.918273645``),
ZAP often builds the attack from the original value in an encoding we cannot reliably
strip, and the location kind is known only from ZAP's input vector, which can be wrong.

The allow-list is built field by field (``summary_alert``); a second check
(``assert_no_evidence``) refuses any tool result that carries an evidence-bearing key, and
the normal redaction still runs over everything as a further layer.

``full`` (redacted as before) is allowed only for test hosts (loopback or admin-named lab
hosts, R5b-H1), and only per alert. Exported report files keep full evidence (redacted)
in the report folder (0700/0600; Windows owner-only ACL) for a human; the export tool
returns only the path and counts, never file content.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from typing import Any
from urllib.parse import urlsplit

MODES = ("summary", "full")
VALUE = "[VALUE]"
ID, SEG, QUERY = "[ID]", "[SEG]", "?[QUERY]"
RULE_DOC = "https://www.zaproxy.org/docs/alerts/{}/"
# R5c-L2: a fixed dictionary, not a pattern; a name like "msmith" or "jane-doe" never
# matches. Compared exactly (lower case as sent).
STATIC_SEGMENTS = frozenset("""
api rest admin administration login logout signin signup register auth oauth oauth2 sso
static assets public images img image css js scripts fonts media files download downloads
uploads app apps web www v1 v2 v3 v4 graphql health status metrics docs doc help about
contact home index search products product items item catalog categories category cart
basket checkout orders order account accounts user users profile profiles settings
config dashboard reports report news blog faq terms privacy en de fr es ftp
""".split())
_REF_KEY = secrets.token_bytes(32)   # per process; never logged or returned
_LOCATIONS = {"querystring": "query", "query": "query", "url": "query", "urlpath": "path",
              "url path": "path", "path": "path", "cookie": "cookie", "header": "header",
              "httpheaders": "header", "postdata": "body", "post": "body", "json": "body",
              "xml": "body", "multipart": "body", "form": "body", "body": "body"}

# Keys that carry target-derived content. Matched case-insensitively anywhere in a
# summary-mode tool result (any depth) -> the result is refused.
EVIDENCE_KEYS = frozenset({
    "evidence", "otherinfo", "other_info", "requestheader", "requestbody", "responseheader",
    "responsebody", "request", "response", "messageid", "message_id", "inputvector",
    "input_vector", "value", "values", "body", "headers", "cookie", "cookies", "param",
    "attack", "description", "solution", "reference"})

SUMMARY_FIELDS = ("name", "rule_name", "plugin_id", "risk", "confidence", "cweid", "wascid",
                  "rule_doc",
                  "url", "param_location", "param_ref", "attack_ref")


class EvidenceLeak(RuntimeError):
    """A summary-mode tool result carried an evidence-bearing field."""


def _segment(seg: str, index: int) -> str:
    if seg in STATIC_SEGMENTS:
        return seg
    return ID if any(c.isdigit() for c in seg) else SEG


def summary_url(url: str) -> str:
    """Redacted path template, e.g. https://h/api/users/[ID]/[SEG]?[QUERY]."""
    try:
        parts = urlsplit(str(url))
        host = parts.hostname or ""
        port = parts.port
    except ValueError:
        return ""
    if port:
        host = f"{host}:{port}"
    segs = [x for x in parts.path.split("/") if x != ""]
    path = "/" + "/".join(_segment(x, i) for i, x in enumerate(segs))
    if parts.path.endswith("/") and segs:
        path += "/"
    out = f"{parts.scheme}://{host}{path}" if parts.scheme else path
    return out + (QUERY if parts.query else "")


def ref(text: Any) -> str:
    """Salted, per-process 12-hex reference for grouping (not reversible by guessing)."""
    if text in (None, ""):
        return ""
    return hmac.new(_REF_KEY, str(text).encode("utf-8"), hashlib.sha256).hexdigest()[:12]


def param_location(a: dict) -> str:
    raw = str(a.get("inputVector") or a.get("inputvector") or "").strip().lower()
    if not raw:
        return "" if not a.get("param") else "other"
    return _LOCATIONS.get(raw, "other")


def rule_doc(plugin_id: Any) -> str:
    pid = str(plugin_id or "")
    return RULE_DOC.format(pid) if pid.isdigit() else ""


def rule_name(a: dict, pid: Any, static_names: dict[str, str] | None) -> str:
    """R5c-L2: the alert title only when it equals ZAP's static rule name for this plugin
    id (from ZAP's scanner list); any other title (scripted rules, add-ons, a title with
    target data) becomes [rule <id>]. Unknown static names fail closed."""
    title = str(a.get("alert") or a.get("name") or "")
    static = (static_names or {}).get(str(pid))
    return title if static and title == static else f"[rule {pid or 'unknown'}]"


_RISKS = frozenset({"High", "Medium", "Low", "Informational"})
_CONFIDENCES = frozenset({"High", "Medium", "Low", "Confirmed", "False Positive",
                          "User Confirmed"})


def _digits(v: Any) -> str:
    """ZAP's numeric ids (plugin, CWE, WASC) as digits only; anything else becomes ""."""
    t = str(v if v is not None else "").strip()
    return t if t.lstrip("-").isdigit() and len(t) <= 12 else ""


def _enum(v: Any, allowed: frozenset[str]) -> str:
    t = str(v or "")
    return t if t in allowed else ""


def risk_label(v: Any) -> str:
    """ZAP risk as one of its four words, else "Unknown" (counts in results)."""
    return _enum(v, _RISKS) or "Unknown"


def summary_alert(a: dict, static_names: dict[str, str] | None = None) -> dict:
    """Allow-list only: every value is a fixed enum, digits, a static rule title, a static
    docs URL, a path template, a location class or a salted reference (R5b-M1)."""
    pid = _digits(a.get("pluginId") or a.get("pluginid") or a.get("plugin_id"))
    return {
        "name": rule_name(a, pid, static_names),
        "rule_name": _static_name(pid, static_names),
        "plugin_id": pid,
        "risk": _enum(a.get("risk"), _RISKS),
        "confidence": _enum(a.get("confidence"), _CONFIDENCES),
        "cweid": _digits(a.get("cweid")),
        "wascid": _digits(a.get("wascid")),
        "rule_doc": rule_doc(pid),
        "url": summary_url(str(a.get("url") or "")),
        "param_location": param_location(a),
        "param_ref": ref(a.get("param")),
        "attack_ref": ref(a.get("attack")),
    }


def _static_name(pid: Any, static_names: dict[str, str] | None) -> str:
    name = (static_names or {}).get(str(pid), "")
    return name if re.fullmatch(r"[\w .,:;()/'&+-]{1,120}", name) else ""


def full_alert(a: dict, static_names: dict[str, str] | None = None) -> dict:
    """Test hosts only: the summary plus ZAP's evidence and other info (redacted later)."""
    row = summary_alert(a, static_names)
    row.update({"url": a.get("url"), "param": a.get("param"), "attack": a.get("attack"),
                "description": a.get("description"), "solution": a.get("solution"),
                "reference": a.get("reference"),
                "evidence": a.get("evidence"), "otherinfo": a.get("other") or
                a.get("otherinfo") or a.get("otherInfo")})
    return row


SUMMARY_ERROR = "ZAP API error"


def summary_error(msg: str, zap_code: str | None) -> str:
    """R5b-L4: ZAP's own error message can quote target content; in summary mode only its
    code word is returned (the full text is in the audit log, redacted). zap_code is None
    for zap-mcp's own messages, which are kept."""
    if zap_code is None:
        return msg
    if not re.fullmatch(r"[a-z_]{1,40}", zap_code):
        zap_code = ""
    return f"{SUMMARY_ERROR}{f' ({zap_code})' if zap_code else ''}; details are in the audit log."


def assert_no_evidence(result: Any, path: str = "result") -> None:
    """Refuse a summary-mode result that carries any evidence-bearing key."""
    if isinstance(result, dict):
        for k, v in result.items():
            if str(k).lower() in EVIDENCE_KEYS:
                raise EvidenceLeak(f"{path}.{k}")
            assert_no_evidence(v, f"{path}.{k}")
    elif isinstance(result, (list, tuple)):
        for i, v in enumerate(result):
            assert_no_evidence(v, f"{path}[{i}]")
