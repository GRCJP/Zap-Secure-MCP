"""Round 6g4 (Sentinel R6g3-L1): a seeded differential fuzz test for the "never matches"
check of zap_mcp/regexlint.py.

Small patterns are generated from a grammar of the constructs the check reasons about
(literals, ., classes, groups, atomic groups, alternation, and every greedy, lazy and
possessive count form). For each pattern the oracle looks for a witness: strings are built
from the pattern itself (random counts and branches) and, if none matches, every string
up to BRUTE_LEN characters over the pattern's alphabet is tried. Matching uses Python's
``re`` with IGNORECASE | DOTALL, which agrees with java.util.regex on these constructs
(Sentinel's 6g3 report: Python and Java agree on every probe). A pattern the lint accepts
must have a witness. Lookarounds and word boundaries are left out on purpose: the check
does not reason about contradictions between assertions (THREAT-MODEL.md residual).
"""
from __future__ import annotations

import itertools
import random
import re
import time
from dataclasses import dataclass, field

ALPHABET = "ab/x"
EXTRA = "z"                     # a character no literal names
BRUTE_LEN = 5
QUANTS = ["", "", "", "*", "+", "?", "{1}", "{2}", "{0,1}", "{1,2}", "{0,3}", "{1,1}"]
MODES = ["", "", "?", "+"]      # greedy, lazy, possessive
CLASSES = {".": ALPHABET + EXTRA, "[ab]": "ab", "[^a]": "b/xz", "[a-b]": "ab", "[/x]": "/x"}


@dataclass
class Node:
    kind: str                   # lit, cls, group, atomic, alt, seq
    text: str = ""
    kids: list = field(default_factory=list)
    lo: int = 1
    hi: int = 1
    quant: str = ""


def _parse_quant(q: str) -> tuple[int, int]:
    if q == "":
        return 1, 1
    if q == "*":
        return 0, 4
    if q == "+":
        return 1, 4
    if q == "?":
        return 0, 1
    m = re.fullmatch(r"\{(\d+)(?:,(\d+))?\}", q)
    assert m
    lo = int(m.group(1))
    return lo, int(m.group(2)) if m.group(2) else lo


def _seq(rng: random.Random, depth: int) -> Node:
    return Node("seq", kids=[_item(rng, depth) for _ in range(rng.randint(1, 3))])


def _alt(rng: random.Random, depth: int) -> Node:
    n = 1 if rng.random() < 0.7 else 2
    return Node("alt", kids=[_seq(rng, depth) for _ in range(n)])


def _item(rng: random.Random, depth: int) -> Node:
    r = rng.random()
    if depth > 0 and r < 0.3:
        atom = Node("group" if rng.random() < 0.75 else "atomic", kids=[_alt(rng, depth - 1)])
    elif r < 0.65:
        atom = Node("lit", text=rng.choice(ALPHABET))
    else:
        atom = Node("cls", text=rng.choice(list(CLASSES)))
    q = rng.choice(QUANTS)
    atom.lo, atom.hi = _parse_quant(q)
    atom.quant = q + (rng.choice(MODES) if q else "")
    return atom


def render(n: Node) -> str:
    if n.kind == "seq":
        return "".join(render(k) for k in n.kids)
    if n.kind == "alt":
        return "|".join(render(k) for k in n.kids)
    if n.kind == "lit" or n.kind == "cls":
        core = n.text
    elif n.kind == "group":
        core = "(?:" + render(n.kids[0]) + ")"
    else:
        core = "(?>" + render(n.kids[0]) + ")"
    return core + n.quant


def sample(n: Node, rng: random.Random, mode: str = "random") -> str:
    """A string built from the tree: ``mode`` "min" takes every count at its minimum,
    "max" at its maximum, "random" chooses."""
    if n.kind == "seq":
        return "".join(sample(k, rng, mode) for k in n.kids)
    if n.kind == "alt":
        return sample(rng.choice(n.kids), rng, mode)
    if mode == "min":
        count = n.lo
    elif mode == "max":
        count = n.hi
    else:
        count = rng.choice([n.lo, n.hi, rng.randint(n.lo, n.hi)])
    out = []
    for _ in range(count):
        if n.kind == "lit":
            out.append(n.text)
        elif n.kind == "cls":
            out.append(rng.choice(CLASSES[n.text]))
        else:
            out.append(sample(n.kids[0], rng, mode))
    return "".join(out)


def generate(rng: random.Random) -> tuple[str, Node, str, str]:
    """(pattern, body tree, prefix, suffix)."""
    body = _seq(rng, 2)
    prefix = rng.choice(["", "/", "^/"])
    suffix = rng.choice(["", "x", "/x", "b", "$"])
    return prefix + render(body) + suffix, body, prefix, suffix


def has_witness(pattern: str, body: Node, prefix: str, suffix: str,
                rng: random.Random, tries: int = 80, max_sample: int = 12) -> bool:
    """``max_sample`` caps the length of a built witness: 12 for a pattern the lint refused
    (nested unbounded repeats backtrack exponentially in Python's own engine on a long
    string), 200 for one it accepted (the lint already refused such nesting)."""
    rx = re.compile(pattern, re.I | re.S)
    pre = prefix.lstrip("^")
    post = "" if suffix == "$" else suffix
    for i in range(tries):
        s = pre + sample(body, rng, "min" if i < 8 else "max" if i < 12 else "random") + post
        if len(s) <= max_sample and rx.search(s):
            return True
    chars = sorted(set(ALPHABET + EXTRA))
    for length in range(BRUTE_LEN + 1):
        for t in itertools.product(chars, repeat=length):
            if rx.search("".join(t)):
                return True
    return False


def run(lint, n: int = 3000, seed: int = 6004, budget_s: float = 240.0,
        kinds: tuple[str, ...] = ("url", "exclusion", "body")) -> dict:
    """Generate n patterns; lint each for every kind. Returns the counts and every accepted
    pattern without a witness ("missed")."""
    rng = random.Random(seed)
    wrng = random.Random(seed + 1)
    t0 = time.monotonic()
    stats = {"seed": seed, "generated": 0, "unique": 0, "accepted_any_kind": 0,
             "refused_all_kinds": 0, "dead": 0, "dead_caught": 0, "missed": [],
             "live_accepted": 0}
    seen: set[str] = set()
    while stats["generated"] < n:
        pattern, body, prefix, suffix = generate(rng)
        stats["generated"] += 1
        if pattern in seen:
            continue
        seen.add(pattern)
        try:
            re.compile(pattern)
        except re.error:
            continue
        accepted = [k for k in kinds if lint(pattern, k) is None]
        live = has_witness(pattern, body, prefix, suffix, wrng,
                           max_sample=200 if accepted else 12)
        if accepted:
            stats["accepted_any_kind"] += 1
            if live:
                stats["live_accepted"] += 1
        else:
            stats["refused_all_kinds"] += 1
        if not live:
            stats["dead"] += 1
            if accepted:
                stats["missed"].append((pattern, accepted))
            else:
                stats["dead_caught"] += 1
        if time.monotonic() - t0 > budget_s:
            raise AssertionError(f"fuzz run over its {budget_s} s budget at "
                                 f"{stats['generated']} patterns")
    stats["unique"] = len(seen)
    stats["seconds"] = round(time.monotonic() - t0, 1)
    return stats


# Known-dead patterns the oracle itself must classify as dead (an oracle self-check).
ORACLE_DEAD = ["a*+a", "(?:.*+)x", "(?>.*)x", "[ab]++b", "(?:a|.*+)y(?:.*+)y", "(?>a+)a"]
