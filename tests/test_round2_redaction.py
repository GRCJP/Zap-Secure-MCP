"""Round 2: systematic redaction tests (spacing, quoting, case, encoding, lists, reports).

Round 1 only tested the no-space ``name=value`` form, which is how ``sessionid = XYZ987``
slipped through. These tests generate the variants instead of listing a few by hand.
"""
import html
import itertools
import json
import re
from html.parser import HTMLParser

import pytest
from hypothesis import HealthCheck, example, given, settings
from hypothesis import strategies as st

from zap_mcp.policy import Policy, redact_json_report
from zap_mcp.redaction import REDACTED, is_sensitive_name, redact, redact_text

HOST = "staging.example.com"
SECRET = "XYZ987secret"

SENSITIVE_NAMES = [
    "session", "sessionid", "session_id", "jsessionid", "JSESSIONID", "phpsessid", "PHPSESSID",
    "asp.net_sessionid", "ASP.NET_SessionId", "ASPSESSIONIDQQGGGNCU", "laravel_session",
    "connect.sid", "sid", "token", "access_token", "refresh_token", "id_token", "auth_token",
    "csrf_token", "_csrf", "csrfmiddlewaretoken", "xsrf-token", "X-XSRF-TOKEN", "X-CSRF-Token",
    "auth", "x-auth", "apikey", "api_key", "api-key", "X-API-Key", "x-zap-api-key",
    "password", "Password", "PASSWORD", "passwd", "pwd", "user_password", "passcode",
    "secret", "client_secret", "otp", "totp", "mfa_code", "authorization_code",
    "saml_response", "SAMLResponse", "jwt", "ticket", "X-Amz-Signature", "sig",
    "user[password]", "creds[0][pwd]", "cookie",
]
BENIGN_NAMES = [
    "user", "username", "page", "id", "q", "lang", "theme", "status", "code", "author",
    "authority", "Content-Type", "path", "Path", "expires", "domain", "risk", "confidence",
    "footprint", "compass", "keyboard", "monkey", "passenger", "description", "name", "url",
]

# (template) -> expected output; {n}=name, {v}=value
FORMS = [
    ("{n}={v}", "{n}=" + REDACTED),
    ("{n} = {v}", "{n} = " + REDACTED),
    ("{n}  =   {v}", "{n}  =   " + REDACTED),
    ("{n}\t=\t{v}", "{n}\t=\t" + REDACTED),
    ("{n}={v}", "{n}=" + REDACTED),
    ("{n}:{v}", "{n}:" + REDACTED),
    ("{n}: {v}", "{n}: " + REDACTED),
    ("{n} : {v}", "{n} : " + REDACTED),
    ('{n}="{v}"', '{n}="' + REDACTED + '"'),
    ("{n}='{v}'", "{n}='" + REDACTED + "'"),
    ('{n} = "{v}"', '{n} = "' + REDACTED + '"'),
    ('"{n}":"{v}"', '"{n}":"' + REDACTED + '"'),
    ('"{n}": "{v}"', '"{n}": "' + REDACTED + '"'),
    ('"{n}" : "{v}"', '"{n}" : "' + REDACTED + '"'),
    ("'{n}': '{v}'", "'{n}': '" + REDACTED + "'"),
    ('\\"{n}\\": \\"{v}\\"', '\\"{n}\\": \\"' + REDACTED + '\\"'),
    ("&quot;{n}&quot;: &quot;{v}&quot;", "&quot;{n}&quot;: &quot;" + REDACTED + "&quot;"),
    ("&#39;{n}&#39;: &#39;{v}&#39;", "&#39;{n}&#39;: &#39;" + REDACTED + "&#39;"),
    ("{n}%3D{v}", "{n}%3D" + REDACTED),
    ("{n}%3d{v}", "{n}%3d" + REDACTED),
    ("{n}%253D{v}", "{n}%253D" + REDACTED),
    ("{n}%20%3D%20{v}", "{n}%20%3D%20" + REDACTED),
    ("{n}+=+{v}", "{n}+=+" + REDACTED),
]
# Context around the pair -> must survive untouched.
WRAPPERS = [
    ("", ""), ("x ", " y"), ("GET /a?", "&page=2 HTTP/1.1"), ("a=1; ", "; theme=dark"),
    ("a=1&", "&b=2"), ("<td>", "</td>"), ("{", "}"), ("(", ")"), ("[", "]"), ("\n", "\n"),
    ("q=1,", ",z=2"), ("%3F", "%26next%3D1"),
]


def _case_variants(name):
    return {name, name.lower(), name.upper(), name.title()}


@pytest.mark.parametrize("name", SENSITIVE_NAMES)
def test_names_are_classified_sensitive(name):
    assert is_sensitive_name(name)


@pytest.mark.parametrize("name", BENIGN_NAMES)
def test_benign_names_are_not_sensitive(name):
    assert not is_sensitive_name(name)


@pytest.mark.parametrize("name", sorted({v for n in SENSITIVE_NAMES for v in _case_variants(n)}))
@pytest.mark.parametrize("form,expected", FORMS)
def test_every_form_and_case_is_redacted(name, form, expected):
    text = form.format(n=name, v=SECRET)
    assert redact_text(text) == expected.format(n=name)


@pytest.mark.parametrize("prefix,suffix", WRAPPERS)
@pytest.mark.parametrize("form,expected", FORMS)
def test_surrounding_text_is_preserved(prefix, suffix, form, expected):
    text = prefix + form.format(n="sessionid", v=SECRET) + suffix
    assert redact_text(text) == prefix + expected.format(n="sessionid") + suffix


@pytest.mark.parametrize("name", BENIGN_NAMES)
@pytest.mark.parametrize("form,_", FORMS)
def test_benign_pairs_are_not_redacted(name, form, _):
    text = form.format(n=name, v="value123")
    assert redact_text(text) == text


@pytest.mark.parametrize("text", [
    "The session ID was found in the URL.",
    "Cookie No HttpOnly Flag",
    "A cookie has been set without the secure flag, which means it can be accessed.",
    "basic authentication is enabled on this endpoint",
    "Use bearer tokens over TLS only.",
    "status code: 200, Content-Type: text/html; charset=utf-8",
    "https://staging.example.com/app/home?page=2&lang=en",
    "Set the SameSite attribute to 'Lax' or 'Strict'.",
    "author=Jane authority=CA footprint=3",
    '{"risk": "High", "confidence": "Medium", "param": "JSESSIONID"}',
])
def test_prose_and_benign_report_text_survives(text):
    assert redact_text(text) == text


@pytest.mark.parametrize("text,leaks", [
    ("Cookie: a=1; JSESSIONID=S1; theme=dark", ["S1", "theme=dark"]),          # whole header
    ("cookie : JSESSIONID=S1;PHPSESSID=S2", ["S1", "S2"]),
    ("Set-Cookie: JSESSIONID=S1; Path=/; HttpOnly", ["S1"]),
    ("set-cookie:JSESSIONID=S1", ["S1"]),
    ("Authorization: Bearer abc.def.ghi123", ["abc.def.ghi123"]),
    ("authorization : Basic YWxpY2U6eA==", ["YWxpY2U6eA=="]),
    ("Proxy-Authorization: NTLM TlRMTVNTUAAB", ["TlRMTVNTUAAB"]),
    ('"Cookie": "a=S1; b=S2"', ["S1", "S2"]),
])
def test_credential_headers_lose_whole_value(text, leaks):
    out = redact_text(text)
    assert all(leak not in out for leak in leaks), out


def test_cookie_list_without_header_keeps_benign_cookies():
    out = redact_text("lang=en; JSESSIONID=S1; PHPSESSID=S2; theme=dark; sid=S3")
    assert out == (f"lang=en; JSESSIONID={REDACTED}; PHPSESSID={REDACTED}; theme=dark; "
                   f"sid={REDACTED}")


@pytest.mark.parametrize("text,secret", [
    ("next=%2Fhome%3Fsid%3DS3CR3T%26a%3D1", "S3CR3T"),
    ("next=%252Fh%253Ftoken%253DS3CR3T%2526a", "S3CR3T"),
    ("redirect=/x?token=S3CR3T&a=1", "S3CR3T"),                  # inside another value
    ("r=https%3A%2F%2Fh%2Fcb%3Faccess_token%3DS3CR3T", "S3CR3T"),
    ("user%5Bpassword%5D=S3CR3T&x=1", "S3CR3T"),
    ("Bearer abcdefghijklmnop", "abcdefghijklmnop"),
    ("x eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl y", "eyJzdWIiOiIxIn0"),
    ('token="S3CR3T', "S3CR3T"),                                   # unterminated quote
])
def test_encoded_nested_and_scheme_secrets(text, secret):
    assert secret not in redact_text(text)


def test_value_with_spaces_inside_quotes_is_fully_redacted():
    assert redact_text('password = "correct horse battery"') == f'password = "{REDACTED}"'


def test_redaction_is_idempotent_on_samples():
    for form, _ in FORMS:
        once = redact_text(form.format(n="token", v=SECRET))
        assert redact_text(once) == once


def test_structured_redact_uses_same_name_rules():
    out = redact({"SessionID": "S", "api-key": "K", "page": "2", "nested": {"pwd": "P"},
                  "note": "sessionid = XYZ987"})
    assert out == {"SessionID": REDACTED, "api-key": REDACTED, "page": "2",
                   "nested": {"pwd": REDACTED}, "note": f"sessionid = {REDACTED}"}


# ---------------------------------------------------------------------------------------
# Property tests (hypothesis): random names, separators, spacing, quoting and values.
# ---------------------------------------------------------------------------------------

VALUE_ALPHABET = st.characters(
    whitelist_categories=("Lu", "Ll", "Nd"), whitelist_characters="-._~+/=:@!$*",
    max_codepoint=127)
values = st.text(VALUE_ALPHABET, min_size=1, max_size=40).map(lambda v: "V" + v)
spaces = st.sampled_from(["", " ", "  ", "\t", " \t "])
seps = st.sampled_from(["=", ":"])
quotes = st.sampled_from(["", '"', "'"])
names = st.sampled_from(SENSITIVE_NAMES).flatmap(
    lambda n: st.sampled_from(sorted(_case_variants(n))))
wrappers = st.sampled_from(WRAPPERS)


@settings(max_examples=600, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(name=names, value=values, sp1=spaces, sp2=spaces, sep=seps, nq=quotes, vq=quotes,
       wrap=wrappers)
def test_property_sensitive_pair_is_always_fully_redacted(name, value, sp1, sp2, sep, nq, vq,
                                                         wrap):
    if not vq:
        # Unquoted values end at delimiters by design; keep them out of unquoted values.
        value = re.sub(r"[:@!$*]", "x", value)
    pair = f"{nq}{name}{nq}{sp1}{sep}{sp2}{vq}{value}{vq}"
    prefix, suffix = wrap
    out = redact_text(prefix + pair + suffix)
    expected = f"{nq}{name}{nq}{sp1}{sep}{sp2}{vq}{REDACTED}{vq}"
    if name.lower() in ("cookie",) and sep == ":" and not vq:
        # A Cookie header value runs to end of line / markup, so the suffix may go too.
        assert out.startswith(prefix + f"{nq}{name}{nq}{sp1}{sep}{sp2}{REDACTED}")
    else:
        assert out == prefix + expected + suffix
    assert redact_text(out) == out


# Round 6d (Sentinel I-6c-7): derandomized so the run is reproducible, and the value may not
# hold its own "label:" / "label=" pair (e.g. "V/PW:0"), which redaction rightly treats as
# a nested secret field (fail-safe over-redaction, not a leak).
@settings(max_examples=400, deadline=None, derandomize=True, database=None)
@given(name=st.sampled_from(BENIGN_NAMES), value=values, sp1=spaces, sp2=spaces, sep=seps,
       vq=quotes)
# Round 6e (Sentinel I-6d-3): the old @example("V/PW:0") was rewritten to "V/PWx0" by the
# substitution below, so it tested nothing new. The example is now a value that survives
# the substitutions, and the 6c counterexample itself has its own test after this one.
@example(name=BENIGN_NAMES[0], value="V/PWx0", sp1="", sp2="", sep="=", vq="")
def test_property_benign_pairs_unchanged(name, value, sp1, sp2, sep, vq):
    value = re.sub(r"(?i)bearer|basic|digest|negotiate|ntlm|eyJ", "v", value)
    value = re.sub(r"[:=]", "x", value)
    # Round 4: an e-mail address or SSN/card-shaped value is personal data and is redacted
    # whatever the field name, so keep '@' and digit runs out of the "benign" values.
    value = value.replace("@", "a").replace("%40", "a")
    value = re.sub(r"[0-9]", "7", value) if re.search(r"[0-9]{3}", value) else value
    text = f"{name}{sp1}{sep}{sp2}{vq}{value}{vq}"
    assert redact_text(text) == text


def test_i6d3_nested_label_pair_is_redacted_fail_safe():
    """Round 6e (I-6d-3): a value holding its own "PW:" pair is treated as a nested secret
    field and redacted (fail-safe over-redaction), and the benign twin is unchanged."""
    name = BENIGN_NAMES[0]
    out = redact_text(f"{name}=V/PW:0")
    assert out != f"{name}=V/PW:0" and REDACTED in out and out.endswith(REDACTED)
    assert redact_text(f"{name}=V/PWx0") == f"{name}=V/PWx0"


@settings(max_examples=300, deadline=None)
@given(st.text(max_size=200))
def test_property_never_crashes_and_is_idempotent(text):
    once = redact_text(text)
    assert redact_text(once) == once


secret_strings = st.builds(
    lambda n, sp, v: f"{n}{sp}={sp}{v}", st.sampled_from(SENSITIVE_NAMES), spaces, values)
json_leaves = st.one_of(st.text(max_size=30), secret_strings, st.integers(), st.none())
json_docs = st.recursive(
    json_leaves,
    lambda children: st.one_of(st.lists(children, max_size=4),
                               st.dictionaries(st.sampled_from(["evidence", "otherinfo", "uri",
                                                                "param", "desc", "attack"]),
                                               children, max_size=4)),
    max_leaves=12)


@settings(max_examples=300, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(doc=json_docs, secret=secret_strings)
def test_property_json_reports_stay_valid_and_lose_secrets(doc, secret):
    report = {"site": [{"@host": HOST, "alerts": [{"evidence": secret, "extra": doc}]}]}
    out = redact_json_report(json.dumps(report), Policy(frozenset({HOST})))
    parsed = json.loads(out)  # must stay valid JSON
    value = secret.split("=", 1)[1].strip()
    assert value not in json.dumps(parsed["site"][0]["alerts"][0]["evidence"])


class _TagBalance(HTMLParser):
    def __init__(self):
        super().__init__()
        self.stack = []

    def handle_starttag(self, tag, attrs):
        if tag not in ("br", "meta", "img", "hr"):
            self.stack.append(tag)

    def handle_endtag(self, tag):
        assert self.stack and self.stack[-1] == tag, (tag, self.stack)
        self.stack.pop()


@settings(max_examples=300, deadline=None)
@given(cells=st.lists(st.one_of(st.text(max_size=40), secret_strings), min_size=1, max_size=6))
def test_property_html_reports_keep_markup(cells):
    body = "".join(f"<tr><td>{html.escape(c)}</td></tr>" for c in cells)
    doc = f"<html><body><table>{body}</table></body></html>"
    out = redact_text(doc)
    parser = _TagBalance()
    parser.feed(out)
    parser.close()
    assert parser.stack == []
    assert out.count("<td>") == out.count("</td>") == len(cells)


def test_forms_matrix_size():
    # Guard against someone shrinking the matrix: names x cases x forms.
    combos = list(itertools.product(SENSITIVE_NAMES, FORMS))
    assert len(combos) >= 50 * 20
