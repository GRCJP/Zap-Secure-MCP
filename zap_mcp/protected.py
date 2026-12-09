"""Protected names: hosts that can never be declared lab test hosts, and extra record-number
keywords for report redaction (round 6g4).

zap-mcp is a general product, so these lists are data, not code. They come from a profile
file shipped next to this module, ``protected_names.json``. The public package ships no
profile (nothing is protected beyond the generic rules); an organisation's internal package
ships its own. Only the operator controls the profile: it is read once, from the installed
package, and nothing a user config or an MCP tool call contains can change or empty it
(the system policy's ``lab_denied_suffixes`` can add names on top, never remove them).

Profile format (every key optional; ``profile_name`` is a short display name, every other
value a list of lower-case strings):

* ``profile_name``: who the names belong to, shown in refusal messages;
* ``protected_domains``: DNS names; the name and every subdomain are protected;
* ``protected_labels``: a DNS label protected anywhere in a name (``*.label.*``);
* ``protected_label_parts``: text protected inside any label (``part`` in ``lab-part-1``);
* ``id_keywords``: extra keyword forms (regular-expression fragments, letters, digits and
  ``[ _-]?(|)`` only) whose following 8 to 15 digit number is redacted from reports.

A profile that does not follow this format stops the server (fail closed).
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

PROFILE_FILE = Path(__file__).with_name("protected_names.json")
_DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
                        r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_PART_RE = re.compile(r"^[a-z0-9-]{3,63}$")
_KEYWORD_RE = re.compile(r"^[a-z0-9 _\-\[\]()?:|]{2,80}$")
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 .,'-]{0,59}$")
_KEYS = ("profile_name", "protected_domains", "protected_labels", "protected_label_parts",
         "id_keywords")


@dataclass(frozen=True)
class Profile:
    domains: tuple[str, ...] = ()
    labels: tuple[str, ...] = ()
    label_parts: tuple[str, ...] = ()
    id_keywords: tuple[str, ...] = ()
    name: str = ""

    def protects(self, host: str, extra: tuple[str, ...] = ()) -> bool:
        """Is ``host`` a protected name? ``extra`` are the system policy's
        ``lab_denied_suffixes`` (a DNS suffix, or ``*.label.*`` for a label anywhere)."""
        h = host.lower().rstrip(".")
        labels = h.split(".")
        suffixes = tuple(d for d in extra if not (d.startswith("*.") and d.endswith(".*")))
        denied = {d[2:-2] for d in extra if d.startswith("*.") and d.endswith(".*")}
        if any(h == d or h.endswith("." + d) for d in self.domains + suffixes):
            return True
        return any(lb in self.labels or lb in denied or any(p in lb for p in self.label_parts)
                   for lb in labels)

    def describe(self) -> str:
        parts = [f"*.{d}" for d in self.domains] + [f"*.{lb}.*" for lb in self.labels] + \
            [f"'{p}' in a label" for p in self.label_parts]
        listed = ", ".join(parts) if parts else "none shipped"
        return f"{self.name}: {listed}" if self.name else listed


def parse(raw: object, source: str = "protected-names profile") -> Profile:
    if not isinstance(raw, dict):
        raise SystemExit(f"{source} must be a JSON object.")
    unknown = sorted(k for k in raw if k not in _KEYS and not str(k).startswith("_"))
    if unknown:
        raise SystemExit(f"{source}: unknown key(s) {unknown}.")
    name = raw.get("profile_name", "")
    if not isinstance(name, str) or (name and not _NAME_RE.match(name)):
        raise SystemExit(f"{source}: profile_name must be a short plain name.")
    checks = {"protected_domains": _DOMAIN_RE, "protected_labels": _LABEL_RE,
              "protected_label_parts": _PART_RE, "id_keywords": _KEYWORD_RE}
    out: dict[str, tuple[str, ...]] = {}
    for key, rx in checks.items():
        vals = raw.get(key, [])
        if not isinstance(vals, list) or not all(isinstance(v, str) and v == v.lower()
                                                 and rx.match(v) for v in vals):
            raise SystemExit(f"{source}: {key} must be a list of lower-case names in the "
                             "documented format.")
        if key == "id_keywords":
            for v in vals:
                try:
                    re.compile(v)
                except re.error as exc:
                    raise SystemExit(f"{source}: id_keywords entry {v!r} is not a valid "
                                     f"pattern ({exc}).") from None
        out[key] = tuple(vals)
    return Profile(out["protected_domains"], out["protected_labels"],
                   out["protected_label_parts"], out["id_keywords"], name)


def load(path: Path = PROFILE_FILE) -> Profile:
    """The shipped profile, or an empty one when the package ships none."""
    if not path.is_file():
        return Profile()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise SystemExit(f"{path.name} cannot be read ({type(exc).__name__}).") from None
    return parse(raw, path.name)


ACTIVE: Profile = load()


def active() -> Profile:
    return ACTIVE
