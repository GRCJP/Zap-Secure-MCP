"""Credential redaction for free text, structured results and reports.

Design: find every ``name <separator> value`` candidate with one generic regex,
decide in Python whether the *name* is sensitive, and only then replace the
value. Deciding in code (not by listing every variant in a regex) is what makes
spacing, quoting, case and encoding variants behave the same way.

Handled shapes (any case, any amount of spaces/tabs around the separator):
  name=value  name = value  name: value  name : value
  "name": "value"  'name': 'value'  name="value"  name='value'
  \\"name\\": \\"value\\"  (escaped JSON inside text)
  &quot;name&quot;: &quot;value&quot;  (HTML-escaped)
  name%3Dvalue  name%253Dvalue  ...%3Fname%3Dvalue%26next  (URL-encoded)
  Cookie/Set-Cookie/Authorization headers: whole header value
  Bearer/Basic/Digest/Negotiate/NTLM credentials, JWTs
  Split pairs (round 4, C-7): name=csrf value=..., <input name="csrf" value="...">
  in either attribute order, raw or HTML-escaped, and {"name": "csrf", "value": "..."}
Personal data (round 4, C-7): e-mail addresses, SSN-shaped values (ddd-dd-dddd) and
card numbers (known prefixes, Luhn-checked) always; US phone numbers when enabled
with configure_pii(phone=True).
It is still pattern-based: a secret with no recognisable name next to it
(e.g. a bare random string in a response body) is not detected.
"""
from __future__ import annotations

import re
from typing import Any

from . import protected

REDACTED = "[REDACTED]"

# A name is sensitive if it CONTAINS one of these (case-insensitive)...
_CONTAINS = (
    "token", "passw", "passcode", "passphrase", "pwd", "secret", "session", "sessid",
    "csrf", "xsrf", "apikey", "api_key", "api-key", "cookie", "authoriz", "credential",
    "privatekey", "private_key", "private-key", "signature", "saml", "jwt", "bearer",
    "social_security", "socialsecurity",
)
# ...or if one of its components (split on non-alphanumerics) EQUALS one of these.
# Kept as whole components so "author", "authority", "footprint", "compass" stay visible.
_COMPONENTS = frozenset({"auth", "pass", "pw", "sid", "otp", "totp", "hotp", "mfa", "2fa",
                         "ticket", "sig", "nonce", "ssn"})
# Headers whose whole value (to end of line) is a credential.
_FULL_LINE_HEADERS = r"(?:set-)?cookie2?|(?:proxy-)?authorization"

_QUOTE = r"""(?:\\?"|\\?'|&quot;|&\#0?39;|&\#x27;|&apos;)"""
_QUOTED_VALUE = (
    r'"(?:[^"\\\r\n]|\\.)*"'                                  # "..."
    r"|'(?:[^'\\\r\n]|\\.)*'"                                 # '...'
    r'|\\"(?:(?!\\")[^\r\n])*\\"'                             # \"...\"
    r"|&quot;(?:(?!&quot;)[^\r\n<])*&quot;"                   # &quot;...&quot;
    r"|&\#(?:0?39|x27);(?:(?!&\#(?:0?39|x27);)[^\r\n<])*&\#(?:0?39|x27);"
    r"|&apos;(?:(?!&apos;)[^\r\n<])*&apos;"
)
# Unquoted value: stops at whitespace and list/markup delimiters, and at their
# percent-encoded (and double-encoded) forms: & ; , space " ' # < > CR LF TAB.
_ENC_STOP = r"%(?:25)?(?:26|3[Bb]|2[Cc]|20|22|27|23|3[Cc]|3[Ee]|0[AaDd9])"
_UNQUOTED_VALUE = rf"(?:(?!{_ENC_STOP})(?:[^\s&;,\"'<>\\#%{{}}()\[\]]|%[0-9A-Fa-f]{{2}}))+"
_SPACE = r"(?:[ \t]|%(?:25)?20|\+)*"
_SEP = rf"{_SPACE}(?:=|:|%(?:25)?3[DdAa]){_SPACE}"

_PAIR = re.compile(
    rf"(?:(?P<q1>{_QUOTE})|(?<![A-Za-z0-9_.\-]))(?P<name>[A-Za-z0-9_.\-]{{1,80}}"
    rf"(?:(?:\[|%5[Bb])[A-Za-z0-9_.\-]{{0,80}}(?:\]|%5[Dd]))*)(?(q1)(?P=q1))"
    rf"(?P<sep>{_SEP})(?=(?P<val>{_QUOTED_VALUE}|{_QUOTE}?{_UNQUOTED_VALUE}))"
)
_HEADER_LINE = re.compile(
    rf"(?i)(?<![A-Za-z0-9_.\-])(?P<q1>{_QUOTE}?)(?P<name>{_FULL_LINE_HEADERS})(?P=q1)"
    rf"(?P<sep>[ \t]*:{_SPACE})(?P<val>{_QUOTED_VALUE}|[^\r\n\"'<>\\]+)"
)
_AUTH_SCHEME = re.compile(
    r"(?i)(?<![A-Za-z0-9])(?P<scheme>bearer|basic|digest|negotiate|ntlm)(?P<sp>\s+)"
    r"(?P<val>[A-Za-z0-9._~+/=-]{8,})"
)
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*")
# Already-redacted value right after the separator (keeps redact_text idempotent).
_ALREADY = re.compile(rf"(?:[ \t+]|%(?:25)?20)*{_QUOTE}?{re.escape(REDACTED)}")
_QUOTE_TOKENS = ('\\"', "\\'", '"', "'", "&quot;", "&#39;", "&#039;", "&#x27;", "&apos;")


def is_sensitive_name(name: str) -> bool:
    low = name.lower()
    if any(word in low for word in _CONTAINS):
        return True
    return any(part in _COMPONENTS for part in re.split(r"[^a-z0-9]+", low))


def _strip_encoded_prefix(text: str, start: int, name: str) -> str:
    """'%3Fsid' is matched as name '3Fsid': drop the hex pair(s) that belong to the escape."""
    if start > 0 and text[start - 1] == "%":
        m = re.match(r"(?:25)?[0-9A-Fa-f]{2}", name)
        if m:
            return name[m.end():]
    return name


def _redact_value(val: str) -> str:
    for q in _QUOTE_TOKENS:
        if len(val) >= 2 * len(q) and val.startswith(q) and val.endswith(q):
            return f"{q}{REDACTED}{q}"
    return REDACTED


def _redact_pairs(text: str) -> str:
    out, pos = [], 0
    for m in _PAIR.finditer(text):
        if m.start() < pos:  # inside a value we already replaced
            continue
        name = _strip_encoded_prefix(text, m.start("name"), m.group("name"))
        val = m.group("val")
        if not name or not is_sensitive_name(name) or REDACTED in val \
                or _ALREADY.match(text, m.end("sep")):
            continue
        out.append(text[pos:m.end("sep")])
        out.append(_redact_value(val))
        pos = m.end("sep") + len(val)
    out.append(text[pos:])
    return "".join(out)


def _header_sub(m: re.Match) -> str:
    q1 = m.group("q1") or ""
    return f"{q1}{m.group('name')}{q1}{m.group('sep')}{_redact_value(m.group('val'))}"


def _scheme_sub(m: re.Match) -> str:
    val, scheme = m.group("val"), m.group("scheme")
    # "basic authentication" is prose; real credentials have digits, symbols or mixed case.
    looks_secret = (scheme.lower() == "bearer" or re.search(r"[0-9+/=_.~-]", val)
                    or (val[1:] != val[1:].lower()))
    return f"{scheme}{m.group('sp')}{REDACTED}" if looks_secret else m.group(0)


# --- Split name/value pairs (C-7) -------------------------------------------------
# A field whose NAME is given by one attribute/key and whose VALUE by another:
#   <input type="hidden" name="csrf" value="abc">   <meta name="csrf-token" content="abc">
#   name=csrf value=abc      {"name": "csrf", "value": "abc"}   (any order)
_NAME_KEYS = r"name|key|param|parameter|field|property|id"
_VALUE_KEYS = r"value|content|val|evidence"
_NAMEREF = re.compile(
    rf"(?i)(?:(?P<q1>{_QUOTE})|(?<![A-Za-z0-9_.\-]))(?P<key>{_NAME_KEYS})(?(q1)(?P=q1))"
    rf"(?P<sep>{_SEP})(?P<val>{_QUOTED_VALUE}|{_QUOTE}?{_UNQUOTED_VALUE})"
)
_VALUEREF = re.compile(
    rf"(?i)(?:(?P<q1>{_QUOTE})|(?<![A-Za-z0-9_.\-]))(?P<key>{_VALUE_KEYS})(?(q1)(?P=q1))"
    rf"(?P<sep>{_SEP})(?P<val>{_QUOTED_VALUE}|{_QUOTE}?{_UNQUOTED_VALUE})"
)
# The pair must sit in the same tag, object or line: stop at these boundaries.
_OPEN = ("<", "&lt;", "{", "\n")
_CLOSE = (">", "&gt;", "}", "\n")
_WINDOW = 400


def _unquote(val: str) -> str:
    for q in _QUOTE_TOKENS:
        if len(val) >= 2 * len(q) and val.startswith(q) and val.endswith(q):
            return val[len(q):-len(q)]
    for q in _QUOTE_TOKENS:
        if val.startswith(q):
            return val[len(q):]
    return val


def _segment(text: str, start: int, end: int) -> tuple[int, int]:
    lo = max(0, start - _WINDOW)
    left = max((text.rfind(t, lo, start) for t in _OPEN), default=-1)
    hi = min(len(text), end + _WINDOW)
    rights = [i for i in (text.find(t, end, hi) for t in _CLOSE) if i != -1]
    return (left + 1 if left != -1 else lo), (min(rights) if rights else hi)


def _redact_split_pairs(text: str) -> str:
    spans: list[tuple[int, int, str]] = []
    for m in _NAMEREF.finditer(text):
        if not is_sensitive_name(_unquote(m.group("val")).strip()):
            continue
        seg_lo, seg_hi = _segment(text, m.start(), m.end())
        for v in _VALUEREF.finditer(text, seg_lo, seg_hi):
            val = v.group("val")
            if REDACTED in val:
                continue
            spans.append((v.start("val"), v.end("val"), _redact_value(val)))
    if not spans:
        return text
    out, pos = [], 0
    for start, end, repl in sorted(set(spans)):
        if start < pos:
            continue
        out.append(text[pos:start])
        out.append(repl)
        pos = end
    out.append(text[pos:])
    return "".join(out)


# --- Personal data (C-7) ----------------------------------------------------------
_EMAIL = re.compile(
    r"(?<![A-Za-z0-9._%+\-])[A-Za-z0-9._%+\-]{1,64}(?:@|%40)"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}(?![A-Za-z0-9\-])"
)
_SSN = re.compile(r"(?<![0-9A-Za-z\-])[0-9]{3}-[0-9]{2}-[0-9]{4}(?![0-9A-Za-z\-])")
# Card numbers: Visa 4, Mastercard 51-55 / 22-27, Amex 34/37, Discover 6011/65.
_CARD = re.compile(
    r"(?<![0-9A-Za-z])(?:4|5[1-5]|2[2-7]|3[47]|6011|65)(?:[ \-]?[0-9]){11,17}(?![0-9A-Za-z])"
)
_PHONE = re.compile(
    r"(?<![0-9A-Za-z])(?:\+?1[ .\-]?)?(?:\([0-9]{3}\)[ ]?|[0-9]{3}[ .\-])[0-9]{3}[ .\-][0-9]{4}"
    r"(?![0-9A-Za-z])"
)
# Round 5 (Sentinel M-4): date of birth and undashed SSN / member ids, keyword-anchored so
# ordinary dates and numbers stay readable.
_DATE = (r"(?:[0-9]{4}[-/.][0-9]{1,2}[-/.][0-9]{1,2}|[0-9]{1,2}[-/.][0-9]{1,2}[-/.][0-9]{2,4}"
         r"|[A-Za-z]{3,9}\.? [0-9]{1,2},? [0-9]{4})")
_KW_SEP = r"""(?:["']?\s*[:=]\s*["']?|\s+(?:is\s+)?|%3[Dd]|&quot;:\s*&quot;)"""
_DOB = re.compile(
    rf"(?i)(\b(?:dob|d\.o\.b\.?|date[ _-]?of[ _-]?birth|birth[ _-]?date|birthdate|birthday)"
    rf"{_KW_SEP})({_DATE})")
# Round 6g4: the generic keywords are here (a health-plan member id is "member id",
# "recipient id" or "MA id"); an organisation's own record-number names (its benefit or
# case system) come from the protected-names profile's id_keywords (zap_mcp/protected.py).
_ID_KEYWORDS_GENERIC = (
    r"ssn[a-z_-]*|social[ _-]?security(?:[ _-]?(?:no|number|num))?|ss[ _-]?no|tin|itin"
    r"|ma[ _-]?(?:id|no|number|recipient[ _-]?id)|mmis[ _-]?id|member[ _-]?id"
    r"|recipient[ _-]?id|client[ _-]?id|case[ _-]?(?:no|number|id)")


def _id_keyword_re(extra: tuple[str, ...]) -> re.Pattern:
    words = "|".join((_ID_KEYWORDS_GENERIC, *extra))
    return re.compile(rf"(?i)(\b(?:{words}){_KW_SEP})([0-9][0-9 \-]{{7,13}}[0-9])(?![0-9])")


_ID_KEYWORD = _id_keyword_re(protected.active().id_keywords)
_PII_OPTIONS = {"phone": True, "card": True}


def configure_pii(*, phone: bool | None = None, card: bool | None = None) -> None:
    """Server-wide switches for the optional personal-data patterns."""
    if phone is not None:
        _PII_OPTIONS["phone"] = bool(phone)
    if card is not None:
        _PII_OPTIONS["card"] = bool(card)


def _luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _card_sub(m: re.Match) -> str:
    digits = re.sub(r"[ \-]", "", m.group(0))
    return "[REDACTED-CARD]" if 13 <= len(digits) <= 19 and _luhn_ok(digits) else m.group(0)


def redact_pii(text: str) -> str:
    text = _EMAIL.sub("[REDACTED-EMAIL]", text)
    text = _SSN.sub("[REDACTED-SSN]", text)
    text = _DOB.sub(lambda m: m.group(1) + "[REDACTED-DOB]", text)
    text = _ID_KEYWORD.sub(lambda m: m.group(1) + "[REDACTED-ID]", text)
    if _PII_OPTIONS["card"]:
        text = _CARD.sub(_card_sub, text)
    if _PII_OPTIONS["phone"]:
        text = _PHONE.sub("[REDACTED-PHONE]", text)
    return text


# Round 5 (Sentinel L-1): secret shapes that have no recognisable name=value form.
_PEM = re.compile(r"-----BEGIN ((?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?)-----.*?"
                  r"(?:-----END \1-----|$)", re.S)
_AWS_KEY_ID = re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)"
                         r"[A-Z0-9]{16}(?![A-Z0-9])")
_AWS_SECRET = re.compile(r"(?i)(aws[_-]?secret[_-]?access[_-]?key\W{0,4})"
                         r"[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])")
_USERINFO = re.compile(r"(?i)\b([a-z][a-z0-9+.\-]{1,15}://)[^\s/@:<>\"']{1,128}:"
                       r"[^\s/@<>\"']{1,256}@")
_VIEWSTATE = re.compile(
    r"(?i)(__(?:VIEWSTATE|VIEWSTATEGENERATOR|EVENTVALIDATION|PREVIOUSPAGE)"
    r"(?:\"|&quot;|')?(?:\s+[a-z-]+=(?:\"[^\"]*\"|'[^']*'))*?"
    r"(?:\s+value=|=|%3[Dd]|\"\s*:\s*)(?:\"|'|&quot;)?)([A-Za-z0-9+/=%_\-]{8,})")


def redact_secret_shapes(text: str) -> str:
    text = _PEM.sub("[REDACTED-PRIVATE-KEY]", text)
    # Before the name=value pass, which would stop an unquoted "123 45 6789" at the space.
    text = _ID_KEYWORD.sub(lambda m: m.group(1) + "[REDACTED-ID]", text)
    text = _AWS_KEY_ID.sub("[REDACTED-AWS-KEY-ID]", text)
    text = _AWS_SECRET.sub(lambda m: m.group(1) + REDACTED, text)
    text = _USERINFO.sub(lambda m: m.group(1) + "[REDACTED-USERINFO]@", text)
    return _VIEWSTATE.sub(lambda m: m.group(1) + REDACTED, text)


def redact_text(text: str, secrets: tuple[str, ...] = ()) -> str:
    for secret in secrets:
        if secret:
            text = text.replace(secret, REDACTED)
    text = redact_secret_shapes(text)
    text = _HEADER_LINE.sub(_header_sub, text)
    text = _JWT.sub("[REDACTED-JWT]", text)
    text = _AUTH_SCHEME.sub(_scheme_sub, text)
    text = _redact_pairs(text)
    text = _redact_split_pairs(text)
    return redact_pii(text)


class RedactionTimeout(RuntimeError):
    """L-2: a text report took longer than the configured redaction budget."""


_CHUNK = 512 * 1024
_BOUNDARIES = ("</tr>", "</li>", "\n\n", "\n")


def _cut(text: str, start: int, size: int) -> int:
    """End index for the chunk starting at start: after a row/paragraph/line boundary."""
    end = start + size
    if end >= len(text):
        return len(text)
    for b in _BOUNDARIES:
        i = text.find(b, end, end + size)
        if i >= 0:
            return i + len(b)
    return end + size if end + size < len(text) else len(text)


def redact_text_bounded(text: str, secrets: tuple[str, ...] = (), timeout_s: float = 120.0,
                        chunk: int = _CHUNK, clock=None) -> str:
    """redact_text for large HTML/SARIF text, in chunks, with a wall-clock budget (L-2).

    Chunks end at a table row, list item, blank line or line boundary so name/value pairs
    in one report row stay together. Multi-line PEM blocks are removed over the whole text
    first. Over budget the export fails closed (no unredacted file is written)."""
    import time as _time
    clock = clock or _time.monotonic
    deadline = clock() + timeout_s
    for secret in secrets:
        if secret:
            text = text.replace(secret, REDACTED)
    text = _PEM.sub("[REDACTED-PRIVATE-KEY]", text)
    out, i = [], 0
    while i < len(text):
        j = _cut(text, i, chunk)
        out.append(redact_text(text[i:j], secrets))
        i = j
        if clock() > deadline:
            raise RedactionTimeout(f"redaction took longer than {timeout_s:g} s; the report "
                                   "was not written. Export json, or raise "
                                   "redaction_timeout_seconds.")
    return "".join(out)


_STRUCT_NAME_KEYS = frozenset({"name", "key", "param", "parameter", "field", "property", "id"})
_STRUCT_VALUE_KEYS = frozenset({"value", "content", "val", "evidence"})


def _split_pair_sensitive(value: dict) -> bool:
    return any(str(k).lower() in _STRUCT_NAME_KEYS and isinstance(v, str)
               and is_sensitive_name(v.strip()) for k, v in value.items())


def redact(value: Any, secrets: tuple[str, ...] = ()) -> Any:
    """Structured redaction: sensitive keys lose their value; strings are text-redacted.

    A dict that names a sensitive field in one key and carries its value in another
    ({"name": "csrf", "value": "..."}, or a ZAP alert with param=password) loses the value.
    """
    if isinstance(value, dict):
        split = _split_pair_sensitive(value)
        return {k: REDACTED if value[k] not in (None, "") and (
                    is_sensitive_name(str(k))
                    or (split and str(k).lower() in _STRUCT_VALUE_KEYS))
                else redact(v, secrets) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(v, secrets) for v in value]
    if isinstance(value, str):
        return redact_text(value, secrets)
    return value
