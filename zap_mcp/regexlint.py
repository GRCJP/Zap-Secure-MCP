"""Admin regexes that run inside ZAP are linted for catastrophic backtracking (ReDoS) and
for Python/Java dialect gaps before they are used (round 6d, tightened in round 6e).

The allow/deny path regexes, exclusions and login indicators are compiled by
java.util.regex in ZAP's sender threads (guard script, context, authentication) with
CASE_INSENSITIVE | UNICODE_CASE (| DOTALL). Round 6e (Sentinel R6d-L1) found patterns that
passed the round-6d lint and still took 3-20 s on 41-55 character paths in Java. The lint
now parses the pattern ITSELF with a small Java-syntax parser (Python's own parser merges
``a|A`` into a character class and so hid the case-folding ambiguity), applies Java's
case-insensitive semantics when it compares characters, and refuses:

* patterns longer than MAX_PATTERN_LEN characters; ``(?#...)`` comments; Python-only or
  Java-only syntax (``(?P<n>``, ``(?P=n)``, ``(?<n>``, ``\\Z``, ``\\Q``, ``\\p{..}``,
  class intersections ``[a&&b]`` / nested classes, back-references, a ``{`` that is not a
  quantifier);
* repetition counts above MAX_REPEAT_COUNT;
* any variable-width repeat inside a repeat that can match more than once (``(a+)+``,
  ``(?:a{1,30}){1,30}``, ``(?:a{1,2}b?){1,100}``);
* alternation inside such a repeat unless the alternatives start with characters that
  cannot be equal under Java's case folding (``(?:a|A){1,100}``, ``(ab|a)*``);
* two variable-width repeats next to each other (also across optional items) whose
  characters overlap (``a?a?a?...``, ``.{0,99}.{0,99}``);
* more than MAX_UNBOUNDED backtracking unbounded repeats (``*``, ``+``, ``{n,}``) in one
  pattern: 1 for allow/deny path patterns, which only the guard runs, after its URL length
  cap (so the work per URL is at most quadratic in 2,048 characters); 0 for exclusions,
  because ZAP's own Context check also runs them on URLs of any length, and 0 for login
  indicators, which run on whole response bodies (the built-in default exclusions are
  vetted linear forms and are exempt from the exclusion limit, see policy.py);
* bounded variable repeats whose spans multiply to more than MAX_SPAN_PRODUCT (login
  indicators: MAX_SPAN_PRODUCT_BODY, round 6f).

Round 6f (Sentinel R6e-L1, R6e-L2, I-6e-3) adds:

* Java's case folding exactly: the fold table merges the pairs Java 25 treats as equal and
  Python does not (U+0130 with ``i``, and five Unicode 16 pairs, JAVA_FOLD_EXTRA), and a
  character whose full lower-case form has more than one character also folds with the
  first one (what java.lang.Character's single-character mapping does). Inside a repeated
  alternation an alternative may not start with a non-ASCII character at all, so a later
  Java Unicode update cannot reopen the gap;
* an unanchored allow/deny pattern (the guard runs those with ``find()``, which tries
  every start position) may not combine an unbounded repeat with bounded variable spans
  (``a.{0,99}a.{0,9}a.*b``); anchor it with ``^`` or drop one of them;
* no unbounded repeat of a group wider than one character (``(a|b)+``, ``(?:ab)*``):
  java.util.regex recurses once per iteration there and overflows its stack on a long
  URL; use a character class (``[ab]+``) or a bounded count (``{1,100}``);
* no possessive repeat followed by a character it can consume (``/api/.*+regenerate``):
  it never gives characters back, so such a pattern never matches (an exclusion that
  silently does nothing).

Round 6g (Sentinel R6f-L1, R6f-L2) adds:

* nested fixed-count group repeats are counted: java.util.regex recurses once per
  iteration of a repeated group (not of a single character or class), and nested counts
  multiply (``(?:(?:a|b){50}){40}`` is 2,000 nested iterations and overflows a 1 MB thread
  stack on a 2 KB URL). The iterations of group repeats, summed along the pattern and
  multiplied through nesting, may be at most MAX_GROUP_ITERATIONS;
* the longest match a pattern can make through its fixed counts is at most
  MAX_MATCH_WIDTH characters (``(?:[ab]{100}){100}`` can match 10,000 characters and costs
  about 2 s per 64 KB response as a login indicator);
* ``^`` is a start anchor only without the ``m`` flag: with ``(?m)`` it also matches after
  every line break (a decoded ``%0a``), so ``(?m)^...`` counts as unanchored. ``\\A`` stays
  a start anchor;
* login indicators may hold no unbounded repeat at all, possessive ones included: an
  indicator may start anywhere in the first 64 KB and then run to the end of the response,
  so ``[ab]*+!`` is quadratic there (1.3 s on 64 KB; ``(?:a|b)++!`` 29 s);
* the "never matches" check now follows group boundaries: a possessive repeat, or a greedy
  repeat at the end of an atomic group, that can consume what comes next makes that branch
  dead even when either side sits in a group (``(?:.*+)x``, ``.*+(?:)x``, ``(?:x|.*+)y``,
  ``(?>.*)y``).

Round 6g2 (Sentinel R6g-L1, R6g-L2) adds:

* the match-width limit counts the body of a lookaround (Java runs it at that position even
  though it consumes nothing), so ``(?=(?:[ab]{100}){100}!)`` is refused like its body and
  several lookarounds add up; in login indicators the widths of alternatives add up too
  (every alternative is tried at each start position, so 40 lookaheads in an alternation
  cost 56 s per 64 KB response before);
* the "never matches" check looks past optional items: ``(?i)/api/.*+x?delete`` is dead
  because the possessive ``.*+`` also takes the ``x`` and the ``d``.

Round 6g3 (Sentinel R6g2-L1) adds:

* The end of a group is worked out the same way, walking back over items that can match
  nothing: ``(?i)/api/(?:.*+x?)delete``, ``(?:.*+(?:x|))`` and ``(?:a|.*+x?)`` followed by
  characters the possessive repeat also takes are refused.

Round 6g4 (Sentinel R6g3-L1) replaces the "never matches" check:

* it is now one recursive pass over Python's own parse tree (``re._parser``, the tree
  ``re.compile`` builds, which every caller compiles anyway). Each node is handled
  explicitly: MAX_REPEAT, MIN_REPEAT and POSSESSIVE_REPEAT with any counts, SUBPATTERN,
  ATOMIC_GROUP, BRANCH, IN, ANY, LITERAL, NOT_LITERAL, AT, ASSERT and ASSERT_NOT; any other
  node (GROUPREF, conditional groups, a category it does not know) is refused, and so is a
  pattern Python cannot parse;
* the pass carries what may follow each node (the "follow set") down the tree, so a repeat
  with an upper count of at least 1 is looked into whatever its counts (``{1}``, ``{2}``,
  ``{1,3}``, ``?``, ``{0,1}``, ``??``, ``?+``, ``{1}+``, ``{1}?``), its body sees the
  pattern after it (and its own next iteration when that iteration must consume a
  character), and a count that may be 0 makes it optional like ``x?``. Atomic groups and
  possessive repeats seal what follows them: a greedy repeat inside may give characters
  back to the rest of its own group but not to anything after it;
* a possessive (or sealed greedy) run of one character class with a variable count is
  refused when anything that can come next starts with a character the run also takes:
  ``(?i)/api/(?:.*+){1}delete``, ``(?:.*+x?)?delete``, ``(?>.*){1}delete`` and
  ``(?:.{0,99}+){1}delete`` are refused for every kind, while ``(?:[0-9]*+){2}/delete``
  is live and passes. A run guarded by a negative lookahead (the defaults'
  ``(?:(?!x).)*+``) stops in front of ``x``, so only characters that cannot start ``x``
  count against it. tests/test_round6g4.py adds a seeded differential fuzz test: every
  generated pattern the lint accepts must match a witness string.

Possessive repeats and atomic groups never backtrack, so they do not count towards the
limits above; the contents of lookarounds are linted on their own. The built-in default
exclusions pass this lint (tests/test_round6e.py and tests/test_round6f.py check that and
time them in Java).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache

# Round 6g4: the "never matches" pass walks the tree re.compile builds (Python 3.11+).
from re import _constants as _sc  # type: ignore[attr-defined]
from re import _parser as _sp  # type: ignore[attr-defined]

MAX_PATTERN_LEN = 1024
MAX_REPEAT_COUNT = 100
MAX_SPAN_PRODUCT = 1000
# Round 6f (R6e-L1): login indicators run on up to policy.MAX_BODY_SCAN (64 KB) start
# positions per response, so their bounded spans may multiply to at most 250.
MAX_SPAN_PRODUCT_BODY = 250
MAX_UNBOUNDED = 1
MAX_UNBOUNDED_BODY = 0
# Round 6g (Sentinel R6f-L1): nested group-repeat iterations (stack depth in Java) and the
# longest match through fixed counts (work per start position).
MAX_GROUP_ITERATIONS = 100
MAX_MATCH_WIDTH = 1024
INF = float("inf")
_FLAG_LETTERS = set("imsux")


class _Refuse(Exception):
    pass


# ----------------------------------------------------------------- Java case folding
# Round 6f (Sentinel R6e-L1): pairs java.util.regex (JDK 25, Unicode 16) treats as equal
# under CASE_INSENSITIVE | UNICODE_CASE that Python's str.upper/lower (Unicode 15.1) does
# not: U+0130 (its full lower case is "i" + U+0307; Java's single-character mapping is "i")
# and five case pairs added in Unicode 16. tests/test_round6f.py recomputes Java's own
# relation for every BMP character and checks that this table covers it.
JAVA_FOLD_EXTRA = (("\u0130", "i"), ("\u019b", "\ua7dc"), ("\u0264", "\ua7cb"),
                   ("\u1c89", "\u1c8a"), ("\ua7cc", "\ua7cd"), ("\ua7da", "\ua7db"))


@lru_cache(maxsize=1)
def _fold_table() -> dict[str, frozenset[str]]:
    """Characters equal under Java CASE_INSENSITIVE | UNICODE_CASE: same
    lower(upper(c)) (single-character mappings only, as java.lang.Character does), merged
    with JAVA_FOLD_EXTRA and with the first character of any multi-character full
    lower-case mapping. Over-merging only makes the lint stricter."""
    parent: dict[str, str] = {}

    def find(x: str) -> str:
        while parent.setdefault(x, x) != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: str, b: str) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[max(ra, rb)] = min(ra, rb)

    for cp in range(0x10000):
        if 0xD800 <= cp <= 0xDFFF:
            continue
        ch = chr(cp)
        union(ch, _key(ch))
        low = ch.lower()
        if len(low) > 1:
            union(ch, low[0])
    for a, b in JAVA_FOLD_EXTRA:
        union(a, b)
    groups: dict[str, set[str]] = {}
    for ch in list(parent):
        groups.setdefault(find(ch), set()).add(ch)
    table: dict[str, frozenset[str]] = {}
    for members in groups.values():
        fz = frozenset(members)
        for ch in members:
            table[ch] = fz
    return table


def _key(ch: str) -> str:
    up = ch.upper()
    up = up if len(up) == 1 else ch
    low = up.lower()
    return low if len(low) == 1 else up


def fold(ch: str) -> frozenset[str]:
    return _fold_table().get(ch, frozenset({ch}))


# -------------------------------------------------------------------- char predicates
@dataclass(frozen=True)
class CharSet:
    """A single-character matcher: literal chars, ranges, categories, negation."""
    chars: frozenset = frozenset()
    ranges: tuple = ()
    cats: tuple = ()
    negate: bool = False
    any: bool = False

    def raw(self, ch: str) -> bool:
        if self.any:
            return True
        hit = ch in self.chars or any(a <= ord(ch) <= b for a, b in self.ranges) or \
            any(_cat(c, ch) for c in self.cats)
        return hit != self.negate

    def match(self, ch: str) -> bool:      # Java: case-insensitive, Unicode case
        return any(self.raw(x) for x in fold(ch))


def _cat(cat: str, ch: str) -> bool:
    if cat in "dD":
        r = ch.isdigit() and ch.isascii()
    elif cat in "wW":
        r = ch.isascii() and (ch.isalnum() or ch == "_")
    else:
        r = ch in " \t\n\x0b\f\r"
    return r if cat.islower() else not r


@lru_cache(maxsize=8192)
def overlap(a: CharSet | None, b: CharSet | None) -> bool:
    """Can a and b match the same character (Java case-insensitive)? None = unknown."""
    if a is None or b is None or a.any or b.any:
        return True
    if not (a.negate or a.ranges or a.cats) and not (b.negate or b.ranges or b.cats):
        return any(fold(x) & fold(y) for x in a.chars for y in b.chars)
    for cp in range(0x10000):
        if 0xD800 <= cp <= 0xDFFF:
            continue
        ch = chr(cp)
        if a.raw(ch) and b.match(ch):
            return True
    return False


# ------------------------------------------------------------------------ the parser
@dataclass
class Node:
    kind: str                     # char | seq | alt | group | repeat | zero
    cs: CharSet | None = None     # char
    items: list = field(default_factory=list)   # seq / alt
    body: Node | None = None      # group / repeat
    gkind: str = ""               # group: cap, noncap, look, atomic; zero: start, flags
    lo: int = 1
    hi: float = 1
    mode: str = "greedy"          # repeat: greedy, lazy, possessive


_ESC_CLASS = {"d", "D", "w", "W", "s", "S"}
_ESC_CTRL = {"t": "\t", "n": "\n", "r": "\r", "f": "\f", "a": "\a", "e": "\x1b"}


class _Parser:
    def __init__(self, s: str):
        self.s, self.i = s, 0
        self.multiline = False      # round 6g: any (?m) turns ^ into a line anchor

    def peek(self, k: int = 0) -> str:
        j = self.i + k
        return self.s[j] if j < len(self.s) else ""

    def parse(self) -> Node:
        n = self.alt()
        if self.i != len(self.s):
            raise _Refuse("unbalanced parenthesis")
        return n

    def alt(self) -> Node:
        branches = [self.seq()]
        while self.peek() == "|":
            self.i += 1
            branches.append(self.seq())
        return branches[0] if len(branches) == 1 else Node("alt", items=branches)

    def seq(self) -> Node:
        items = []
        while self.peek() not in ("", "|", ")"):
            atom = self.atom()
            items.append(self.quant(atom))
        return Node("seq", items=items)

    def quant(self, atom: Node) -> Node:
        c = self.peek()
        if c in ("*", "+", "?"):
            self.i += 1
            lo, hi = {"*": (0, INF), "+": (1, INF), "?": (0, 1)}[c]
        elif c == "{":
            j = self.s.find("}", self.i)
            body = self.s[self.i + 1:j] if j > 0 else ""
            parts = body.split(",")
            if j < 0 or not parts[0].isdigit() or len(parts) > 2 or \
                    (len(parts) == 2 and parts[1] and not parts[1].isdigit()):
                raise _Refuse("'{' must start a quantifier {n}, {n,} or {n,m} (escape it as "
                              "\\{ otherwise)")
            lo = int(parts[0])
            hi = lo if len(parts) == 1 else (INF if parts[1] == "" else int(parts[1]))
            if hi < lo:
                raise _Refuse("quantifier {n,m} with m < n")
            self.i = j + 1
        else:
            return atom
        if atom.kind == "zero":
            raise _Refuse("a quantifier on an anchor or lookaround is not allowed")
        if lo > MAX_REPEAT_COUNT or (hi != INF and hi > MAX_REPEAT_COUNT):
            raise _Refuse(f"repetition counts above {MAX_REPEAT_COUNT} are not allowed")
        mode = "greedy"
        if self.peek() == "?":
            mode, self.i = "lazy", self.i + 1
        elif self.peek() == "+":
            mode, self.i = "possessive", self.i + 1
        if self.peek() in ("*", "+", "?", "{"):
            raise _Refuse("stacked quantifiers are not allowed")
        return Node("repeat", body=atom, lo=lo, hi=hi, mode=mode)

    def atom(self) -> Node:
        c = self.peek()
        if c == "(":
            return self.group()
        if c == "[":
            return Node("char", cs=self.klass())
        if c == ".":
            self.i += 1
            return Node("char", cs=CharSet(any=True))
        if c in ("^", "$"):
            self.i += 1
            return Node("zero", gkind="caret" if c == "^" else "")
        if c == "\\":
            return self.escape(in_class=False)
        if c in ("*", "+", "?"):
            raise _Refuse("a quantifier with nothing to repeat")
        if c == "{":
            raise _Refuse("'{' must start a quantifier (escape it as \\{)")
        self.i += 1
        return Node("char", cs=CharSet(chars=frozenset({c})))

    def group(self) -> Node:
        s = self.s
        self.i += 1
        gkind = "cap"
        if s.startswith("?", self.i):
            rest = s[self.i:]
            if rest.startswith("?#"):
                raise _Refuse("(?#...) comments are not allowed (Java's regex engine rejects "
                              "them)")
            if rest.startswith(("?P", "?<") ) and not rest.startswith(("?<=", "?<!")):
                raise _Refuse("named groups and references are not allowed ((?P<..>), "
                              "(?<name>) read differently in Python and Java)")
            for pre, kind in (("?:", "noncap"), ("?=", "look"), ("?!", "look"),
                              ("?<=", "look"), ("?<!", "look"), ("?>", "atomic")):
                if rest.startswith(pre):
                    self.i += len(pre)
                    gkind = kind
                    break
            else:
                j = self.i + 1
                while j < len(s) and (s[j] in _FLAG_LETTERS or s[j] == "-"):
                    j += 1
                flags = s[self.i + 1:j]
                if j >= len(s) or s[j] not in (")", ":") or not flags or \
                        set(flags.replace("-", "")) - _FLAG_LETTERS:
                    raise _Refuse("unsupported group syntax (only (?:...), lookarounds, "
                                  "(?>...) and the inline flags imsux are allowed)")
                if "m" in flags.split("-")[0]:
                    self.multiline = True
                self.i = j + 1
                if s[j] == ")":
                    return Node("zero", gkind="flags")
                gkind = "noncap"
        body = self.alt()
        if self.peek() != ")":
            raise _Refuse("unbalanced parenthesis")
        self.i += 1
        if gkind == "look":
            return Node("zero", body=body, gkind="look")
        return Node("group", body=body, gkind=gkind)

    def escape(self, in_class: bool) -> Node:
        self.i += 1
        c = self.peek()
        if c == "":
            raise _Refuse("trailing backslash")
        self.i += 1
        if c in _ESC_CLASS:
            return Node("char", cs=CharSet(cats=(c,)))
        if not in_class and c in "bBAz":
            return Node("zero", gkind="start" if c == "A" else "")
        if c == "Z":
            raise _Refuse("\\Z means different things in Python and Java")
        if c in "QEpPkGRXhHvVN" or c == "c":
            raise _Refuse(f"\\{c} is not supported (Python/Java dialect gap)")
        if c.isdigit():
            raise _Refuse("back-references and octal escapes are not allowed")
        if c in _ESC_CTRL:
            return Node("char", cs=CharSet(chars=frozenset({_ESC_CTRL[c]})))
        if c in ("x", "u"):
            n = 2 if c == "x" else 4
            h = self.s[self.i:self.i + n]
            if len(h) != n or any(x not in "0123456789abcdefABCDEF" for x in h):
                raise _Refuse(f"\\{c} needs {n} hex digits")
            self.i += n
            return Node("char", cs=CharSet(chars=frozenset({chr(int(h, 16))})))
        if c.isalnum():
            raise _Refuse(f"\\{c} is not a supported escape")
        return Node("char", cs=CharSet(chars=frozenset({c})))

    def klass(self) -> CharSet:
        self.i += 1
        negate = False
        if self.peek() == "^":
            negate, self.i = True, self.i + 1
        chars: set[str] = set()
        ranges: list = []
        cats: list = []
        first = True
        while True:
            c = self.peek()
            if c == "":
                raise _Refuse("unterminated character class")
            if c == "]" and not first:
                self.i += 1
                break
            if c == "[" or (c == "&" and self.peek(1) == "&"):
                raise _Refuse("nested classes and class intersections ([a&&b]) are read "
                              "differently in Python and Java")
            if c == "\\":
                n = self.escape(in_class=True)
                if n.cs is None:
                    raise _Refuse("internal lint error")
                if n.cs.cats:
                    cats.extend(n.cs.cats)
                    first = False
                    continue
                lo_ch = next(iter(n.cs.chars))
            else:
                self.i += 1
                lo_ch = c
            first = False
            if self.peek() == "-" and self.peek(1) not in ("]", ""):
                self.i += 1
                if self.peek() == "\\":
                    n = self.escape(in_class=True)
                    if n.cs is None or n.cs.cats:
                        raise _Refuse("a range cannot end in a class escape")
                    hi_ch = next(iter(n.cs.chars))
                elif self.peek() == "[":
                    raise _Refuse("nested classes are not allowed")
                else:
                    hi_ch = self.peek()
                    self.i += 1
                if ord(hi_ch) < ord(lo_ch):
                    raise _Refuse("bad character range")
                ranges.append((ord(lo_ch), ord(hi_ch)))
            else:
                chars.add(lo_ch)
        return CharSet(chars=frozenset(chars), ranges=tuple(ranges), cats=tuple(cats),
                       negate=negate)


# ---------------------------------------------------------------------- the analysis
def _width(n: Node) -> tuple[float, float]:
    if n.kind == "char":
        return 1, 1
    if n.kind == "zero":
        return 0, 0
    if n.kind == "seq":
        lo = hi = 0.0
        for x in n.items:
            a, b = _width(x)
            lo, hi = lo + a, hi + b
        return lo, hi
    if n.kind == "alt":
        ws = [_width(x) for x in n.items]
        return min(w[0] for w in ws), max(w[1] for w in ws)
    if n.kind == "group":
        if n.body is None:
            raise _Refuse("internal lint error")
        return _width(n.body)
    if n.body is None:
        raise _Refuse("internal lint error")
    a, b = _width(n.body)
    return a * n.lo, (INF if n.hi == INF and b > 0 else b * n.hi)


def _elastic(n: Node) -> bool:
    """Contains a backtracking repeat whose width can vary (it can give characters back)."""
    if n.kind == "repeat":
        if n.mode == "possessive":
            return False
        lo, hi = _width(n)
        return lo != hi or (n.body is not None and _elastic(n.body))
    if n.kind == "group":
        return n.gkind != "atomic" and n.body is not None and _elastic(n.body)
    if n.kind in ("seq", "alt"):
        return any(_elastic(x) for x in n.items)
    return False


def _unit(n: Node) -> CharSet | None:
    """The character set of an elastic item when it repeats one character, else None."""
    while n.kind == "group" and n.body is not None and n.body.kind == "seq" and \
            len(n.body.items) == 1:
        n = n.body.items[0]
    if n.kind == "repeat" and n.body is not None:
        b = n.body
        while b.kind == "group" and b.body is not None and b.body.kind == "seq" and \
                len(b.body.items) == 1:
            b = b.body.items[0]
        if b.kind == "char":
            return b.cs
    return None


def _first(n: Node) -> CharSet | None:
    """The set of characters n can start with (None = unknown or can be empty)."""
    if n.kind == "char":
        return n.cs
    if n.kind == "seq":
        for x in n.items:
            if x.kind == "zero":
                continue
            if _width(x)[0] == 0:
                return None
            return _first(x)
        return None
    if n.kind == "group" and n.body is not None:
        return _first(n.body)
    if n.kind == "repeat" and n.body is not None and n.lo > 0:
        return _first(n.body)
    return None


def _delimited(body: Node) -> bool:
    r"""A repeated body like /\d{1,3}: it starts with one fixed character, and the
    elastic single-character repeats in it cannot match that character, each other, or any
    other character of the body (all under Java case folding)."""
    while body.kind == "group" and body.gkind in ("cap", "noncap") and body.body is not None:
        body = body.body
    if body.kind != "seq" or not body.items or body.items[0].kind != "char":
        return False
    delim = body.items[0].cs
    units: list[CharSet] = []
    fixed: list[CharSet] = [delim] if delim is not None else []
    for x in body.items[1:]:
        if x.kind == "zero" and x.body is None:
            continue
        if x.kind == "char" and x.cs is not None:
            fixed.append(x.cs)
            continue
        u = _unit(x)
        if u is None or x.kind != "repeat" or x.mode == "possessive":
            return False
        if _elastic(x):
            units.append(u)
        else:
            fixed.append(u)
    for i, u in enumerate(units):
        if any(overlap(u, f) for f in fixed) or any(overlap(u, v) for v in units[i + 1:]):
            return False
    return delim is not None and not delim.any


def _non_ascii(cs: CharSet | None) -> bool:
    """Can cs name a non-ASCII character explicitly (a literal or a range end above 0x7f)?
    Negated classes, categories and "." are judged by overlap() instead."""
    if cs is None:
        return False
    return any(ord(c) > 0x7F for c in cs.chars) or any(b > 0x7F for _, b in cs.ranges)


def _anchored(n: Node, multiline: bool = False) -> bool:
    """Does every match have to start at the beginning of the input (^ or \\A first)?
    Round 6g (R6f-L1): with the m flag anywhere in the pattern ^ also matches after every
    line break, so only \\A anchors then."""
    if n.kind == "zero":
        return n.gkind == "start" or (n.gkind == "caret" and not multiline)
    if n.kind == "seq":
        for x in n.items:
            if x.kind == "zero" and x.gkind == "flags":
                continue
            return _anchored(x, multiline)
        return False
    if n.kind == "alt":
        return all(_anchored(b, multiline) for b in n.items)
    if n.kind == "group" and n.body is not None:
        return _anchored(n.body, multiline)
    return False


def _iterations(n: Node) -> float:
    """Nested iterations of repeated groups (Java recurses once per iteration of a repeated
    group; a repeated single character or class and a possessive repeat run as loops)."""
    if n.kind == "char":
        return 0
    if n.kind == "zero":
        return _iterations(n.body) if n.body is not None else 0
    if n.kind == "seq":
        return sum(_iterations(x) for x in n.items)
    if n.kind == "alt":
        return max((_iterations(x) for x in n.items), default=0)
    if n.body is None:
        raise _Refuse("internal lint error")
    inner = _iterations(n.body)
    if n.kind == "group" or n.mode == "possessive" or _unit(n) is not None:
        return inner
    return n.hi * max(1, inner)


def _max_width(n: Node, add_alts: bool = False) -> float:
    """The longest match through fixed counts (an unbounded repeat counts as one pass).
    Round 6g2 (R6g-L1): a lookaround consumes nothing but Java still runs its body at that
    position, so its body counts like any other item: (?=(?:[ab]{100}){100}!) is as wide as
    its body and two lookaheads add up. With add_alts (login indicators) the alternatives
    add up as well, because every alternative is tried at each of 64 KB start positions."""
    if n.kind == "char":
        return 1
    if n.kind == "zero":
        return _max_width(n.body, add_alts) if n.body is not None else 0
    if n.kind == "seq":
        return sum(_max_width(x, add_alts) for x in n.items)
    if n.kind == "alt":
        widths = [_max_width(x, add_alts) for x in n.items]
        return sum(widths) if add_alts else max(widths, default=0)
    if n.body is None:
        raise _Refuse("internal lint error")
    w = _max_width(n.body, add_alts)
    if n.kind == "group":
        return w
    return w * (max(n.lo, 1) if n.hi == INF else n.hi)


# ------------------------------------------- round 6g4: the "never matches" pass
_DEAD = ("a possessive repeat (or a greedy repeat at the end of an atomic group) followed by "
         "characters it can also match never gives them back, so the pattern never matches "
         "(use a bounded repeat such as .{0,99} instead)")
_CATS = {_sc.CATEGORY_DIGIT: "d", _sc.CATEGORY_NOT_DIGIT: "D", _sc.CATEGORY_WORD: "w",
         _sc.CATEGORY_NOT_WORD: "W", _sc.CATEGORY_SPACE: "s", _sc.CATEGORY_NOT_SPACE: "S"}
_CHAR_OPS = (_sc.LITERAL, _sc.NOT_LITERAL, _sc.IN, _sc.ANY)
_REPEAT_OPS = (_sc.MAX_REPEAT, _sc.MIN_REPEAT, _sc.POSSESSIVE_REPEAT)
_ZERO_OPS = (_sc.AT, _sc.ASSERT, _sc.ASSERT_NOT)
# What may come next: (a first character, sealed) entries; a None character means the rest
# of the pattern (or of a lookaround body) can match nothing, so the run may take all.
Follow = list[tuple["CharSet | None", bool]]
_END: Follow = [(None, False)]


def _rep(av: object) -> tuple[int, int, list]:
    """The (min, max, body) of a repeat node."""
    rep: tuple = av                                          # type: ignore[assignment]
    return int(rep[0]), int(rep[1]), list(rep[2])


def _sre_charset(op: object, av: object) -> CharSet:
    """One character node of the parse tree as a CharSet. Unknown members are refused."""
    if op is _sc.LITERAL:
        return CharSet(chars=frozenset({chr(av)}))           # type: ignore[arg-type]
    if op is _sc.NOT_LITERAL:
        return CharSet(chars=frozenset({chr(av)}), negate=True)  # type: ignore[arg-type]
    if op is _sc.ANY:
        return CharSet(any=True)
    if op is not _sc.IN:
        raise _Refuse(f"internal lint error: unexpected node {op}")
    chars: set[str] = set()
    ranges: list[tuple[int, int]] = []
    cats: list[str] = []
    negate = False
    for mop, mav in av:                                      # type: ignore[attr-defined]
        if mop is _sc.NEGATE:
            negate = True
        elif mop is _sc.LITERAL:
            chars.add(chr(mav))
        elif mop is _sc.RANGE:
            ranges.append((mav[0], mav[1]))
        elif mop is _sc.CATEGORY and mav in _CATS:
            cats.append(_CATS[mav])
        else:                                                # fail closed
            raise _Refuse(f"unsupported character class member {mop} {mav}")
    return CharSet(chars=frozenset(chars), ranges=tuple(ranges), cats=tuple(cats),
                   negate=negate)


def _sre_props(sub: list) -> tuple[list[CharSet], bool]:
    """(first-character sets, can match nothing) of a sequence of nodes."""
    firsts: list[CharSet] = []
    for op, av in sub:
        f, empty = _sre_node_props(op, av)
        firsts += f
        if not empty:
            return firsts, False
    return firsts, True


def _sre_node_props(op: object, av: object) -> tuple[list[CharSet], bool]:
    if op in _CHAR_OPS:
        return [_sre_charset(op, av)], False
    if op is _sc.ASSERT and av[0] == 1:                      # type: ignore[index]
        # A positive lookahead: the next character must also start its body.
        f, empty = _sre_props(av[1])                         # type: ignore[index]
        return (f, False) if f and not empty else ([], True)
    if op in _ZERO_OPS:
        return [], True
    if op is _sc.SUBPATTERN:
        return _sre_props(av[3])                             # type: ignore[index]
    if op is _sc.ATOMIC_GROUP:
        return _sre_props(av)                                # type: ignore[arg-type]
    if op is _sc.BRANCH:
        firsts: list[CharSet] = []
        empty = False
        for b in av[1]:                                      # type: ignore[index]
            f, e = _sre_props(b)
            firsts += f
            empty = empty or e
        return firsts, empty
    if op in _REPEAT_OPS:
        lo, hi, body = _rep(av)
        if hi == 0:
            return [], True
        f, e = _sre_props(body)
        return f, lo == 0 or e
    raise _Refuse(f"unsupported regex construct {op} (back-references, conditionals and "
                  "other constructs the lint cannot check are not allowed)")


def _sre_unit(sub: list) -> tuple[tuple[CharSet, ...], tuple[CharSet, ...]] | None:
    """A repeat body that consumes exactly one character per iteration: (its character
    sets, the first characters of negative lookaheads in front of it). The run of such a
    repeat stops in front of a character it cannot take, or (with (?!x) in front) in front
    of x. None when the body is anything else (then only its inside is checked)."""
    excl: list[CharSet] = []
    rest = list(sub)
    while rest and rest[0][0] in _ZERO_OPS:
        op, av = rest.pop(0)
        if op is not _sc.ASSERT_NOT or av[0] != 1:
            return None              # a positive lookaround, lookbehind or anchor decides
        f, empty = _sre_props(av[1])
        if empty or not f:
            return None
        excl += f
    if len(rest) != 1:
        return None
    op, av = rest[0]
    if op in _CHAR_OPS:
        return (_sre_charset(op, av),), tuple(excl)
    inner: list | None = None
    if op is _sc.SUBPATTERN:
        inner = av[3]
    elif op is _sc.ATOMIC_GROUP:
        inner = av
    if inner is not None:
        u = _sre_unit(inner)
        if u is None:
            return None
        return u[0], u[1] + tuple(excl)
    if op is _sc.BRANCH and not excl:
        sets: list[CharSet] = []
        for b in av[1]:
            u = _sre_unit(b)
            if u is None or u[1]:
                return None
            sets += u[0]
        return tuple(sets), ()
    return None


def _sre_one_char(sub: list) -> tuple[list[CharSet], bool]:
    """(character sets of every way ``sub`` can match exactly one character, can match
    nothing). An over-approximation: assertions count as matching nothing, so a run of
    such a body is assumed to take more than it may (the check then refuses more, never
    less)."""
    ones: list[CharSet] = []
    empties: list[bool] = []
    items = [_sre_node_one_char(op, av) for op, av in sub]
    empties = [e for _, e in items]
    for i, (o, _) in enumerate(items):
        if o and all(e for j, e in enumerate(empties) if j != i):
            ones += o
    return ones, all(empties)


def _sre_node_one_char(op: object, av: object) -> tuple[list[CharSet], bool]:
    if op in _CHAR_OPS:
        return [_sre_charset(op, av)], False
    if op in _ZERO_OPS:
        return [], True
    if op is _sc.SUBPATTERN:
        return _sre_one_char(av[3])                          # type: ignore[index]
    if op is _sc.ATOMIC_GROUP:
        return _sre_one_char(av)                             # type: ignore[arg-type]
    if op is _sc.BRANCH:
        ones: list[CharSet] = []
        empty = False
        for br in av[1]:                                     # type: ignore[index]
            o, e = _sre_one_char(br)
            ones += o
            empty = empty or e
        return ones, empty
    if op in _REPEAT_OPS:
        lo, hi, body = _rep(av)
        if hi == 0:
            return [], True
        o, e = _sre_one_char(body)
        return (o if lo <= 1 or e else []), lo == 0 or e
    raise _Refuse(f"unsupported regex construct {op} (back-references, conditionals and "
                  "other constructs the lint cannot check are not allowed)")


@lru_cache(maxsize=4096)
def _takes(units: tuple[CharSet, ...], excl: tuple[CharSet, ...], nxt: CharSet) -> bool:
    """Can a run of `units` (stopping in front of `excl`) also take the character `nxt`
    could start with? Java case folding throughout."""
    if not excl:
        return any(overlap(u, nxt) for u in units)
    for cp in range(0x10000):
        if 0xD800 <= cp <= 0xDFFF:
            continue
        ch = chr(cp)
        if nxt.match(ch) and any(u.match(ch) for u in units) and \
                not any(e.match(ch) for e in excl):
            return True
    return False


def _sre_seal(follow: Follow) -> Follow:
    return [(cs, True) for cs, _ in follow]


def _sre_chars(sub: list) -> frozenset[CharSet]:
    """Every character set ``sub`` may consume (lookaround bodies consume nothing)."""
    out: set[CharSet] = set()
    for op, av in sub:
        out |= _sre_node_chars(op, av)
    return frozenset(out)


def _sre_node_chars(op: object, av: object) -> frozenset[CharSet]:
    if op in _CHAR_OPS:
        return frozenset({_sre_charset(op, av)})
    if op in _ZERO_OPS:
        return frozenset()
    if op is _sc.SUBPATTERN:
        return _sre_chars(av[3])                             # type: ignore[index]
    if op is _sc.ATOMIC_GROUP:
        return _sre_chars(av)                                # type: ignore[arg-type]
    if op is _sc.BRANCH:
        return frozenset().union(*(_sre_chars(b) for b in av[1]))  # type: ignore[index]
    if op in _REPEAT_OPS:
        return frozenset() if av[1] == 0 else _sre_chars(av[2])  # type: ignore[index]
    raise _Refuse(f"unsupported regex construct {op} (back-references, conditionals and "
                  "other constructs the lint cannot check are not allowed)")


def _sre_last(sub: list) -> tuple[list[CharSet], bool]:
    """(last-character sets, can match nothing) of a sequence: _sre_props from the right."""
    lasts: list[CharSet] = []
    for op, av in reversed(list(sub)):
        if op in _CHAR_OPS:
            lasts.append(_sre_charset(op, av))
            return lasts, False
        if op in _ZERO_OPS:
            continue
        if op is _sc.SUBPATTERN:
            f, e = _sre_last(av[3])
        elif op is _sc.ATOMIC_GROUP:
            f, e = _sre_last(av)
        elif op is _sc.BRANCH:
            f, e = [], False
            for br in av[1]:
                bf, be = _sre_last(br)
                f += bf
                e = e or be
        elif op in _REPEAT_OPS:
            if av[1] == 0:
                continue
            f, e = _sre_last(av[2])
            e = av[0] == 0 or e
        else:
            raise _Refuse(f"unsupported regex construct {op}")
        lasts += f
        if not e:
            return lasts, False
    return lasts, True


@lru_cache(maxsize=4096)
def _covers(run: CharSet, cs: CharSet) -> bool:
    """Does ``run`` take every character ``cs`` matches (Java case folding)?"""
    if run.any:
        return True
    for cp in range(0x10000):
        if 0xD800 <= cp <= 0xDFFF:
            continue
        ch = chr(cp)
        if cs.match(ch) and not run.match(ch):
            return False
    return True


def _sre_sealed_end(body: list, after: frozenset[CharSet]) -> None:
    """Round 6g4 (fuzz): in an atomic group or one iteration of a possessive repeat, a greedy
    run that can take every character of the rest of the group gives back only until that
    rest first matches, so the group ends after the LAST place the rest of the group can
    match. If anything after the group may need a character the rest of the group ends
    with, that branch is dead (``(?>.+x)x``, ``(?:b.+x){1,2}+x``)."""
    items = list(body)
    # A group or alternation at the end of the sealed group ends it too: look into it
    # (``(?:.*/a?|b){0,1}+/x``).
    if items and items[-1][0] is _sc.SUBPATTERN:
        _sre_sealed_end(items[:-1] + list(items[-1][1][3]), after)  # type: ignore[index]
    elif items and items[-1][0] is _sc.BRANCH:
        for br in items[-1][1][1]:                                  # type: ignore[index]
            _sre_sealed_end(items[:-1] + list(br), after)
    for i, (op, av) in enumerate(items):
        if op is not _sc.MAX_REPEAT or not av[1] > av[0]:          # type: ignore[index]
            continue
        unit = _sre_unit(av[2])                                    # type: ignore[index]
        if unit is None or unit[1]:
            continue
        rest = items[i + 1:]
        _, empty = _sre_props(rest)
        if empty:
            continue                       # the plain follow check handles this case
        if not all(any(_covers(u, c) for u in unit[0]) for c in _sre_chars(rest)):
            continue
        last, _ = _sre_last(rest)
        if any(overlap(lc, a) for lc in last for a in after):
            raise _Refuse(_DEAD)


# Round 6g4 (fuzz): short "shapes" of what a node can match, as tuples of character sets.
# A tuple shorter than SHAPE_LEN is a whole match of that length; one of exactly SHAPE_LEN
# is the start of a match at least that long. None means "too many to list" (the shape
# check is then skipped: it only ever adds refusals).
SHAPE_LEN = 4
_SHAPE_CAP = 256
_EMPTY_SHAPES: frozenset = frozenset({()})


def _shape_cat(a: frozenset | None, b: frozenset | None) -> frozenset | None:
    if a is None or b is None:
        return None
    out = {x if len(x) >= SHAPE_LEN else (x + y)[:SHAPE_LEN] for x in a for y in b}
    return frozenset(out) if len(out) <= _SHAPE_CAP else None


def _shape_union(a: frozenset | None, b: frozenset | None) -> frozenset | None:
    if a is None or b is None:
        return None
    out = a | b
    return out if len(out) <= _SHAPE_CAP else None


def _sre_shapes(sub: list) -> frozenset | None:
    out: frozenset | None = _EMPTY_SHAPES
    for op, av in sub:
        out = _shape_cat(out, _sre_node_shapes(op, av))
        if out is None:
            return None
    return out


def _repeat_shapes(lo: int, hi: int, body: frozenset | None) -> frozenset | None:
    """Shapes of ``lo`` to ``hi`` copies of ``body`` (hi may be MAXREPEAT)."""
    cur: frozenset | None = _EMPTY_SHAPES
    out: frozenset | None = _EMPTY_SHAPES if lo == 0 else frozenset()
    top = min(hi, lo + SHAPE_LEN + 1)
    for n in range(1, top + 1):
        cur = _shape_cat(cur, body)
        if n >= lo:
            out = _shape_union(out, cur)
        if out is None or cur is None:
            return None
    return out


def _sre_node_shapes(op: object, av: object) -> frozenset | None:
    if op in _CHAR_OPS:
        return frozenset({(_sre_charset(op, av),)})
    if op in _ZERO_OPS:
        return _EMPTY_SHAPES
    if op is _sc.SUBPATTERN:
        return _sre_shapes(av[3])                            # type: ignore[index]
    if op is _sc.ATOMIC_GROUP:
        return _sre_shapes(av)                               # type: ignore[arg-type]
    if op is _sc.BRANCH:
        out: frozenset | None = frozenset()
        for br in av[1]:                                     # type: ignore[index]
            out = _shape_union(out, _sre_shapes(br))
        return out
    if op in _REPEAT_OPS:
        lo, hi, body = _rep(av)
        if hi == 0:
            return _EMPTY_SHAPES
        return _repeat_shapes(lo, hi, _sre_shapes(body))
    raise _Refuse(f"unsupported regex construct {op}")


def _has_look(sub: list) -> bool:
    """Does ``sub`` hold a lookaround anywhere? The shape and one-character rules treat
    assertions as matching nothing, which is only safe without them (a guarded run such as
    the defaults' ``(?:(?!x).)*+`` is handled by _sre_unit instead)."""
    for op, av in sub:
        if op in (_sc.ASSERT, _sc.ASSERT_NOT):
            return True
        if op is _sc.SUBPATTERN and _has_look(av[3]):
            return True
        if op is _sc.ATOMIC_GROUP and _has_look(av):
            return True
        if op is _sc.BRANCH and any(_has_look(b) for b in av[1]):
            return True
        if op in _REPEAT_OPS and _has_look(av[2]):
            return True
    return False


def _shape_taken(body: frozenset | None, cont: frozenset | None) -> bool:
    """Round 6g4 (fuzz): can one whole iteration of a possessive repeat's body also match
    the start of what must come next? Then the repeat takes it (``(?:[^a]{2})*+[^a]{2}/``,
    ``(?:.[/x])++xx``). Skipped when either side is too large to list or what comes next
    can match nothing."""
    if body is None or cont is None or () in cont:
        return False
    for s in body:
        if not s or len(s) >= SHAPE_LEN:
            continue
        for c in cont:
            if len(c) >= len(s) and all(overlap(x, y) for x, y in zip(s, c, strict=False)):
                return True
    return False


def _sre_check(sub: list, follow: Follow, after: frozenset[CharSet] = frozenset(),
               cont: frozenset | None = _EMPTY_SHAPES) -> None:
    """Walk a sequence right to left, so every node knows what may follow it (``follow``:
    its first characters; ``after``: every character the rest of the pattern may take)."""
    cur = follow
    aft = after
    for op, av in reversed(list(sub)):
        _sre_node_check(op, av, cur, aft, cont)
        f, empty = _sre_node_props(op, av)
        cur = [(cs, False) for cs in f] + (cur if empty else [])
        aft = aft | _sre_node_chars(op, av)
        cont = _shape_cat(_sre_node_shapes(op, av), cont)


def _sre_node_check(op: object, av: object, follow: Follow,
                    after: frozenset[CharSet] = frozenset(),
                    cont: frozenset | None = _EMPTY_SHAPES) -> None:
    if op in _CHAR_OPS:
        _sre_charset(op, av)                       # validates class members (fail closed)
        return
    if op is _sc.AT:
        return
    if op in (_sc.ASSERT, _sc.ASSERT_NOT):
        _sre_check(av[1], _END)                    # type: ignore[index]  # on its own
        return
    if op is _sc.SUBPATTERN:
        _sre_check(av[3], follow, after, cont)     # type: ignore[index]
        return
    if op is _sc.ATOMIC_GROUP:
        _sre_sealed_end(av, after)                 # type: ignore[arg-type]
        _sre_check(av, _sre_seal(follow), after, cont)  # type: ignore[arg-type]
        return
    if op is _sc.BRANCH:
        for b in av[1]:                            # type: ignore[index]
            _sre_check(b, follow, after, cont)
        return
    if op not in _REPEAT_OPS:
        raise _Refuse(f"unsupported regex construct {op} (back-references, conditionals "
                      "and other constructs the lint cannot check are not allowed)")
    lo, hi, body = _rep(av)
    if hi == 0:
        return                                     # the body never runs
    possessive = op is _sc.POSSESSIVE_REPEAT
    outer = _sre_seal(follow) if possessive else follow
    f, empty = _sre_props(body)
    body_after = after | _sre_chars(body) if hi > 1 else after
    # The next iteration follows the body too, when one may come and it must consume. A
    # possessive repeat never backtracks into an earlier iteration (Java and Python agree:
    # (?:a+){2}+ never matches), so its next iteration is sealed like what follows it.
    again: Follow = [(cs, possessive) for cs in f] if hi > 1 and not empty else []
    bshapes = _sre_shapes(body)
    # What follows one iteration: more iterations (up to hi - 1), then the rest. As with
    # ``again``: when the body can match nothing, a later iteration may be empty (after a
    # run took everything, (?:[0-9]*+){2} matches nothing the second time), so only the
    # rest counts.
    more = _repeat_shapes(max(lo - 1, 0), hi - 1, bshapes) if hi > 1 and not empty \
        else _EMPTY_SHAPES
    body_cont = _shape_cat(more, cont)
    if possessive:
        _sre_sealed_end(body, body_after)
        if hi > lo and hi > 1 and not _has_look(body) and _shape_taken(bshapes, cont):
            raise _Refuse(_DEAD)
    if lo >= 2 and again:
        # an iteration another one must follow
        _sre_check(body, again, body_after, _shape_cat(_repeat_shapes(lo - 1, hi - 1, bshapes),
                                                  cont))
    _sre_check(body, again + outer, body_after, body_cont)
    if hi > 1 and hi > lo:
        unit = _sre_unit(body)
        if unit is None:
            # Round 6g4 (fuzz): a body that is not one character class (a group with
            # optional parts, several alternatives, a longer sequence) still takes the next
            # character whenever it can match that one character on its own, so the
            # characters of its one-character matches count as the run.
            if _has_look(body):
                return
            ones, _ = _sre_one_char(body)
            if not ones:
                return
            unit = (tuple(ones), ())
        if possessive:
            against = follow
        elif op is _sc.MAX_REPEAT:
            against = [e for e in follow if e[1]]  # sealed: after an enclosing atomic group
        else:
            against = []                           # lazy: gives way to what follows
        if any(cs is None for cs, _ in follow):
            return                  # the rest can match nothing: the run may take it all
        if any(cs is not None and _takes(unit[0], unit[1], cs) for cs, _ in against):
            raise _Refuse(_DEAD)


def _never_matches(pattern: str) -> str | None:
    """Round 6g4 (Sentinel R6g3-L1): the "never matches" check over Python's parse tree."""
    try:
        tree = _sp.parse(pattern)
    except (re.error, OverflowError, ValueError) as exc:
        return f"Python's regex parser cannot read the pattern ({exc})"
    try:
        _sre_check(list(tree), _END)
    except _Refuse as exc:
        return str(exc)
    return None


@dataclass
class _Stats:
    unbounded: int = 0
    span: float = 1
    possessive_unbounded: int = 0     # round 6g: counted for login indicators only


def _walk(n: Node, in_rep: bool, st: _Stats) -> None:
    if n.kind == "zero":
        if n.body is not None:                       # lookaround: linted on its own
            _walk(n.body, False, st)
        return
    if n.kind == "char":
        return
    if n.kind == "group":
        if n.body is None:
            raise _Refuse("internal lint error")
        _walk(n.body, in_rep and n.gkind != "atomic", st)
        return
    if n.kind == "alt":
        if in_rep:
            firsts = [_first(b) for b in n.items]
            if any(_non_ascii(f) for f in firsts):
                # Round 6f (R6e-L1): Java's case folding of non-ASCII characters changes
                # with its Unicode version (U+0130 folds to "i"); refuse rather than guess.
                raise _Refuse("an alternative inside a repeated group may not start with a "
                              "non-ASCII character (Java's case-insensitive matching folds "
                              "some of them to ASCII letters, e.g. \\u0130 to i)")
            for i, a in enumerate(firsts):
                for b in firsts[i + 1:]:
                    if overlap(a, b):
                        raise _Refuse("alternation inside a repeated group must start every "
                                      "alternative with characters that cannot be equal under "
                                      "Java's case-insensitive matching (e.g. not (?:a|A)+)")
        for b in n.items:
            _walk(b, in_rep, st)
        return
    if n.kind == "seq":
        # Round 6g4 (R6g3-L1): the "never matches" check moved to _never_matches, one
        # pass over Python's parse tree (it replaces _tails/_tails_of/_firsts_of/_firsts).
        open_sets: list[CharSet | None] = []
        for x in n.items:
            if x.kind == "zero":
                _walk(x, in_rep, st)
                continue
            if _elastic(x):
                u = _unit(x)
                for prev in open_sets:
                    if overlap(prev, u):
                        raise _Refuse("two variable-width repeats next to each other can "
                                      "match the same characters (e.g. a?a?a? or "
                                      ".{0,99}.{0,99}); separate them with a fixed literal")
                if _width(x)[0] > 0:
                    open_sets = [u]
                else:
                    open_sets.append(u)
            elif _width(x)[0] > 0:
                open_sets = []
            _walk(x, in_rep, st)
        return
    # repeat
    if n.body is None:
        raise _Refuse("internal lint error")
    if n.hi == INF and _unit(n) is None and n.mode != "possessive":
        # Round 6f (I-6e-3): java.util.regex runs (a|b)+ and (?:ab)* by recursion, one
        # stack frame chain per iteration; ~2,000 iterations overflow a ZAP sender thread.
        # A possessive group repeat (the defaults' (?:(?!x).)*+) runs as a loop instead.
        raise _Refuse("an unbounded repeat of a group wider than one character, such as "
                      "(a|b)+ or (?:ab)*, overflows Java's stack on long input (use a "
                      "character class such as [ab]+ or a bounded count such as {1,100})")
    if n.mode == "possessive":
        if n.hi == INF:
            st.possessive_unbounded += 1
        _walk(n.body, False, st)                     # never gives characters back
        return
    lo, hi = _width(n)
    variable = lo != hi
    if n.hi > 1 and _elastic(n.body) and _delimited(n.body):
        # Every iteration starts with a delimiter that nothing elastic can match, so the
        # iterations split the input in exactly one way: (?:/\d{1,3}){1,4}.
        if in_rep and variable:
            raise _Refuse("a variable-width repeat inside a repeated group can backtrack "
                          "catastrophically (e.g. (a+)+, (?:a{1,30}){1,30}, (?:ab?){1,100})")
        if n.hi == INF:
            st.unbounded += 1
        elif variable:
            st.span *= (n.hi - n.lo + 1)
        _walk(n.body, False, st)
        return
    if in_rep and (variable or _elastic(n.body)):
        raise _Refuse("a variable-width repeat inside a repeated group can backtrack "
                      "catastrophically (e.g. (a+)+, (?:a{1,30}){1,30}, (?:ab?){1,100})")
    if n.hi == INF:
        st.unbounded += 1
    elif variable:
        st.span *= (n.hi - n.lo + 1)
    _walk(n.body, in_rep or n.hi > 1, st)


# Round 6f (Sentinel R6e-L2): the advice names only forms this lint accepts and that
# match: counts stay at or below MAX_REPEAT_COUNT, and no possessive repeat (a possessive
# .*+ followed by more pattern never matches).
_HINT = {
    "url": " (use a literal or a bounded repeat such as [^/]{1,64} or .{0,99})",
    "exclusion": " (exclusions may hold no unbounded repeat; use a literal or a bounded "
                 "repeat such as .{0,99}, e.g. (?i)/api/.{0,99}delete)",
    "body": " (login indicators run on response bodies; use a literal or a bounded "
            "repeat such as .{0,80})",
}


def regex_problem(pattern: str, kind: str = "url") -> str | None:
    """Why ``pattern`` must not be used inside ZAP (None when it passes the lint).

    ``kind``: "url" for allow/deny path regexes (run only by the guard, after its URL
    length cap: at most MAX_UNBOUNDED unbounded repeats); "exclusion" for exclusions (ZAP's
    Context also runs them, on uncapped URLs) and "body" for login indicators (whole
    response bodies): no unbounded backtracking repeat at all."""
    if kind not in _HINT:
        raise ValueError(f"unknown regex kind {kind!r}")
    if not isinstance(pattern, str):
        return "not a string"
    if len(pattern) > MAX_PATTERN_LEN:
        return f"longer than {MAX_PATTERN_LEN} characters"
    try:
        parser = _Parser(pattern)
        tree = parser.parse()
    except _Refuse as exc:
        return str(exc)
    except RecursionError:
        return "nested too deeply"
    try:
        dead = _never_matches(pattern)
    except RecursionError:
        return "nested too deeply"
    if dead:
        return dead
    try:
        st = _Stats()
        _walk(tree, False, st)
        iterations = _iterations(tree)
        width = _max_width(tree, add_alts=kind == "body")
    except _Refuse as exc:
        return str(exc)
    except RecursionError:
        return "nested too deeply"
    if iterations > MAX_GROUP_ITERATIONS:
        # Round 6g (R6f-L1): (?:(?:a|b){50}){40} overflows Java's stack on a 2 KB URL.
        return (f"repeated groups add up to more than {MAX_GROUP_ITERATIONS} nested "
                "iterations (Java recurses once per iteration and can overflow its stack; "
                "use a character class such as [ab]{1,100} or smaller counts)")
    if width > MAX_MATCH_WIDTH:
        return (f"the pattern can match more than {MAX_MATCH_WIDTH} characters through its "
                "repeat counts, lookarounds included (e.g. (?:[ab]{100}){100}"
                + (", or alternatives that add up to that in a login indicator" if kind == "body"
                   else "") + "); use smaller counts")
    limit = MAX_UNBOUNDED if kind == "url" else MAX_UNBOUNDED_BODY
    if kind == "body" and st.possessive_unbounded:
        # Round 6g: a login indicator may start at any of 64 KB positions and then run to
        # the end of the response, so even a possessive [ab]*+ is quadratic there (1.3 s on
        # a 64 KB body; (?:a|b)++ 29 s). URLs and exclusions are capped at 2,048 characters.
        return ("login indicators may hold no unbounded repeat, possessive ones included "
                "(*+, ++)" + _HINT[kind])
    if st.unbounded > limit:
        return (f"more than {limit} unbounded quantifier(s) (*, +, {{n,}}) in one pattern"
                + _HINT[kind])
    span_limit = MAX_SPAN_PRODUCT_BODY if kind == "body" else MAX_SPAN_PRODUCT
    if st.span > span_limit:
        return f"bounded repeats multiply to more than {span_limit} combinations"
    if st.unbounded and st.span > 1 and not _anchored(tree, parser.multiline):
        # Round 6f (R6e-L1): the guard runs allow/deny patterns with find(), which retries
        # from every start position, so span x unbounded x URL length adds up (6 s on a
        # 2,041-character URL for a.{0,99}a.{0,9}a.*b).
        return ("an unanchored pattern may not combine an unbounded repeat (*, +, {n,}) "
                "with bounded variable repeats such as .{0,99} (anchor it with ^ without "
                "the m flag, or drop one of them)")
    return None
