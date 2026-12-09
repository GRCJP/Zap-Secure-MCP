"""Seeded random fuzz of the redactor (deterministic, so failures reproduce).

Set ZAP_MCP_FUZZ_N to run more iterations locally, e.g. ZAP_MCP_FUZZ_N=100000.
"""
import os
import random
import string

import pytest
from test_round2_redaction import BENIGN_NAMES, SENSITIVE_NAMES

from zap_mcp.redaction import redact_text

N = int(os.environ.get("ZAP_MCP_FUZZ_N", "6000"))
PRE = ["", " ", "x=1&", "a=1; ", "<td>", "{", "(", "\n", "GET /?", ",", "%3F", "%26",
       '"a":"b",', "'", "|"]
SUF = ["", " ", "&y=2", "; b=2", "</td>", "}", ")", "\n", " HTTP/1.1", ",", "%26z", '","c":1',
       "|"]


@pytest.mark.parametrize("seed", [7, 2026, 31337])
def test_fuzz_sensitive_values_never_survive(seed):
    rnd = random.Random(seed)
    failures = []
    for _ in range(N):
        n = rnd.choice(SENSITIVE_NAMES)
        n = rnd.choice([n, n.upper(), n.lower(), n.title()])
        v = "Q" + "".join(rnd.choice(string.ascii_letters + string.digits + "-._~+/=")
                          for _ in range(rnd.randint(4, 30)))

        def sp():
            return rnd.choice(["", " ", "  ", "\t", "%20", "+"])

        sep = rnd.choice(["=", ":", "%3D", "%3d", "%253D", "%3A"])
        q = rnd.choice(["", '"', "'", "&quot;", '\\"'])
        nq = rnd.choice(["", q]) if q else ""
        text = rnd.choice(PRE) + f"{nq}{n}{nq}{sp()}{sep}{sp()}{q}{v}{q}" + rnd.choice(SUF)
        out = redact_text(text)
        if v[:6] in out or redact_text(out) != out:
            failures.append((text, out))
    assert failures == []


@pytest.mark.parametrize("seed", [11, 4242])
def test_fuzz_benign_text_is_untouched(seed):
    rnd = random.Random(seed)
    changed = []
    for _ in range(N):
        n = rnd.choice(BENIGN_NAMES)
        v = "".join(rnd.choice(string.ascii_lowercase + string.digits)
                    for _ in range(rnd.randint(1, 12)))
        text = (rnd.choice(PRE) + f"{n}{rnd.choice(['', ' '])}{rnd.choice(['=', ':'])}"
                f"{rnd.choice(['', ' '])}{v}" + rnd.choice(SUF))
        if redact_text(text) != text:
            changed.append(text)
    assert changed == []
