"""C-7: HTML form fields, split name/value pairs and personal data (the reviewer's probes)."""
import pytest

from zap_mcp.policy import redact_json_report
from zap_mcp.redaction import configure_pii, redact, redact_text


@pytest.fixture(autouse=True)
def _reset_pii():
    yield
    configure_pii(phone=False, card=True)


@pytest.mark.parametrize("text,secret", [
    ('<input type="hidden" name="csrf" value="Zx81kq">', "Zx81kq"),
    ('<input value="Zx81kq" name="authenticity_token" type="hidden">', "Zx81kq"),
    ("<input name='__RequestVerificationToken' value='Zx81kq'/>", "Zx81kq"),
    ("&lt;input name=&quot;csrf&quot; value=&quot;Zx81kq&quot;&gt;", "Zx81kq"),
    ('<meta name="csrf-token" content="Zx81kq">', "Zx81kq"),
    ("name=csrf value=Zx81kq", "Zx81kq"),                         # the reviewer's probe
    ('{"name": "csrf_token", "value": "Zx81kq"}', "Zx81kq"),
    ('{"value": "Zx81kq", "name": "password"}', "Zx81kq"),
    ('field=otp, value=Zx81kq', "Zx81kq"),
])
def test_split_pairs_are_redacted(text, secret):
    out = redact_text(text)
    assert secret not in out and "[REDACTED]" in out
    assert redact_text(out) == out


@pytest.mark.parametrize("text", [
    '<input name="q" value="hello">', "name=username value=bob",
    '<meta name="description" content="Juice Shop">'])
def test_benign_split_pairs_stay(text):
    assert redact_text(text) == text


def test_split_pair_does_not_leak_across_tags():
    text = '<input name="csrf" value="A1"><input name="q" value="visible">'
    assert redact_text(text) == ('<input name="csrf" value="[REDACTED]">'
                                 '<input name="q" value="visible">')


@pytest.mark.parametrize("text,label,value", [
    ("Contact admin@juice-sh.op for help", "EMAIL", "admin@juice-sh.op"),
    ("email=jane.doe%40agency.example", "EMAIL", "jane.doe%40agency.example"),
    ("SSN on file: 123-45-6789.", "SSN", "123-45-6789"),
    ("card 4111 1111 1111 1111 exp", "CARD", "4111 1111 1111 1111"),
    ("card 5555-5555-5555-4444", "CARD", "5555-5555-5555-4444"),
    ("amex 378282246310005", "CARD", "378282246310005"),
])
def test_personal_data_is_redacted(text, label, value):
    out = redact_text(text)
    assert value not in out and f"[REDACTED-{label}]" in out


def test_non_luhn_numbers_timestamps_and_versions_stay():
    for text in ("order 4111111111111112", "ts=1733443200000", "version 2.17.1",
                 "cwe 79", "ip 10.1.2.3", "date 2026-12-05"):
        assert redact_text(text) == text


def test_phone_is_optional():
    assert redact_text("call (410) 555-1234") == "call (410) 555-1234"
    configure_pii(phone=True)
    assert redact_text("call (410) 555-1234") == "call [REDACTED-PHONE]"
    assert redact_text("call 410-555-1234") == "call [REDACTED-PHONE]"


def test_structured_split_pair_and_alert_evidence():
    out = redact({"param": "password", "evidence": "hunter2", "attack": "' OR 1=1",
                  "name": "Weak auth"})
    assert out["evidence"] == "[REDACTED]" and out["attack"] == "' OR 1=1"
    assert redact({"param": "q", "evidence": "x"}) == {"param": "q", "evidence": "x"}


def test_json_report_alert_instance_with_sensitive_param():
    import json
    body = json.dumps({"site": [{"@host": "localhost", "alerts": [{"instances": [
        {"uri": "http://localhost:3000/login", "param": "password", "evidence": "s3cret!",
         "otherinfo": "user admin@juice-sh.op"}]}]}]})

    class P:
        allowed_hosts = frozenset({"localhost"})
    out = json.loads(redact_json_report(body, P()))
    inst = out["site"][0]["alerts"][0]["instances"][0]
    assert inst["evidence"] == "[REDACTED]" and "admin@" not in inst["otherinfo"]
