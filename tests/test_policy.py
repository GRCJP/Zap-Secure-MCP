import re

import pytest

from zap_mcp.policy import (
    Policy,
    PolicyError,
    check_report_name,
    redact,
    redact_text,
    validate_hosts,
)

HOST = "staging.example.com"
POLICY = Policy(
    allowed_hosts=frozenset({HOST}),
    exclusion_regexes=(r"(?i)/logout", r"(?i)/payment"),
)


def test_approved_https_target_is_allowed():
    assert POLICY.check_target(f"https://{HOST}/app/home") == f"https://{HOST}/app/home"


@pytest.mark.parametrize("url", [
    f"http://{HOST}/",                       # plain http
    "https://prod.example.com/",         # other host
    f"https://{HOST}.evil.example/",         # suffix trick
    f"https://evil.example/?x={HOST}",       # host in query string
    "https://10.0.0.5/",                     # IP literal
    f"https://{HOST}:8443/",                 # non-default port
    f"https://user:pw@{HOST}/",              # credentials in URL
])
def test_out_of_scope_targets_are_refused(url):
    with pytest.raises(PolicyError):
        POLICY.check_target(url)


def test_exclusion_pattern_blocks_target():
    with pytest.raises(PolicyError):
        POLICY.check_target(f"https://{HOST}/app/Logout")


def test_context_include_regex_matches_only_approved_host():
    rx = re.compile(POLICY.context_include_regexes()[0])
    assert rx.match(f"https://{HOST}/anything")
    assert not rx.match(f"https://{HOST}.evil.example/")
    assert not rx.match(f"http://{HOST}/")


def test_validate_hosts_rejects_wildcards_and_ports():
    with pytest.raises(ValueError):
        validate_hosts(["*.example.com"])
    with pytest.raises(ValueError):
        validate_hosts([f"{HOST}:443"])
    with pytest.raises(ValueError):
        validate_hosts([])


def test_redact_removes_cookie_and_api_key_values():
    text = "Cookie: iPlanetDirectoryPro=abc123SECRET; other=1\napikey=KEY999&x=1"
    out = redact_text(text, secrets=("KEY999",))
    assert "abc123SECRET" not in out
    assert "KEY999" not in out
    assert "[REDACTED]" in out


def test_redact_handles_nested_structures_and_secret_keys():
    data = {"alerts": [{"evidence": "Authorization: Bearer xyz", "name": "ok"}],
            "api_key": "k", "note": "fine"}
    out = redact(data, secrets=())
    assert out["api_key"] == "[REDACTED]"
    assert "xyz" not in out["alerts"][0]["evidence"]
    assert out["note"] == "fine"


def test_report_names_are_restricted():
    assert check_report_name("staging_2026-12-04") == "staging_2026-12-04"
    for bad in ["../etc", "a/b", "x" * 65, "name.json", ""]:
        with pytest.raises(PolicyError):
            check_report_name(bad)
