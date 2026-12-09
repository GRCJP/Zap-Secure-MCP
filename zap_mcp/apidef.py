"""API definitions are checked by zap-mcp before ZAP parses them (Sentinel R6-M1, R6b-M1).

ZAP's OpenAPI parser (swagger-parser, ``ParseOptions.setResolve(true)``) fetches remote
``$ref`` targets and OpenAPI 3.0 ``discriminator.mapping`` URLs with its own HTTP client,
and its SOAP parser (Membrane SOA Model) fetches ``xsd:import`` / ``wsdl:import``
locations. Those requests never pass ZAP's HttpSender, so the zap-mcp request guard
cannot see them. Round 6b refused external values in the known reference keywords; round
6c (0.6.2) closes the class instead of the instances with a **structural deny**:

* Every key and every string value anywhere in the definition is scanned (also its
  percent-decoded and NFKC-normalised forms) for an absolute URI (any ``scheme://``, or a
  known fetchable scheme such as ``http:``, ``file:``, ``jar:``, ``ftp:``, ``data:``,
  ``urn:``, ``ldap:`` ... even without slashes) or a scheme-relative ``//host`` /
  ``\\\\host``. The only absolute URIs allowed are plain ``http(s)://host[:port]/path``
  URLs **inside the approved scope** (no user info, no backslash). A parser never needs
  an out-of-scope URL to build requests for the in-scope API, so nothing else is allowed.
* Reference-like values must be local, whatever the URL: ``$ref``, ``$dynamicRef``,
  ``$recursiveRef``, ``operationRef`` and ``$id`` must be ``#`` or ``#/...``
  (``$id`` only ``#...``); ``discriminator.mapping`` values must be ``#/...`` or a bare
  schema name (letters, digits, ``_``, ``-``); ``$anchor`` / ``$dynamicAnchor`` must be
  plain names; ``externalValue`` (an example to fetch) is refused.
* ``servers`` at every level (document, path item, operation) are resolved (server
  variables: default and enum values) and every absolute server URL must be in scope;
  scheme-relative server URLs are refused; every declared endpoint (server x path) must be
  in scope.
* Documentation-only fields that some parsers dereference and that scanning never needs
  are removed from the copy ZAP gets, not checked: ``externalDocs`` (anywhere),
  ``$schema`` (anywhere), ``jsonSchemaDialect``, ``info.termsOfService``,
  ``info.contact``, ``info.license`` and the OAuth/OIDC URLs of security schemes
  (``openIdConnectUrl``, ``authorizationUrl``, ``tokenUrl``, ``refreshUrl``). The result
  says how many were removed.
* JSON only (YAML refused), duplicate keys refused, size, depth and node limits.
* WSDL / XSD: no DOCTYPE, entity or processing instruction other than the XML
  declaration; no ``wsdl:import``; no ``import`` / ``include`` / ``redefine`` /
  ``override`` with a ``location``, ``schemaLocation`` or ``href`` (XInclude); no
  ``schemaLocation`` / ``noNamespaceSchemaLocation`` attribute; ``href`` / ``URI`` /
  ``PolicyURIs`` local only. XML namespace names (``xmlns``, ``namespace``,
  ``targetNamespace``) and the SOAP identifier attributes (``transport``,
  ``soapAction``, ``encodingStyle``, WS-Addressing ``Action``) are identifiers that no
  parser dereferences and are not checked; every other attribute value and all text
  content get the structural URI check; every service address must be in scope.
* GraphQL: SDL or introspection JSON text gets the structural URI check (an Apollo
  ``@link(url: ...)`` to a spec host is refused; remove it for the import).

zap-mcp then writes the checked (sanitised) copy to its own staging folder and imports
THAT file, so ZAP parses exactly what was checked (no time-of-check / time-of-use gap).
A URL import is fetched by zap-mcp through ZAP's HttpSender (the guard checks origin,
method and exclusions), checked the same way and imported as a staged file; ZAP's own
URL importers are never used. The staging target's ZAP must still run with the JVM proxy
properties (N10) and an egress limit (condition 9) as backstops for ZAP's own API.

Round 6d (Sentinel R6c-L1 / N11, R6c-L2, I-6c-3): the URI scan is linear (each URI-like
match is checked on its own token, at most MAX_URI_TOKEN characters, found once per
token) and every definition check has a work and time budget (MAX_NODES, MAX_DEPTH,
MAX_URIS, MAX_REFS, CHECK_TIME_BUDGET_S); exceeding any of them refuses the import.
The server runs the check outside its main lock. ``servers`` lists are scope-checked
wherever they sit, whatever the parent key is called (a callback expression or webhook
named ``properties`` included). Deep nesting is a clear refusal, not a RecursionError.
"""
from __future__ import annotations

import itertools
import json
import re
import time
import unicodedata
import xml.etree.ElementTree as ET  # nosec B405
from urllib.parse import unquote, urlsplit

from .capability import MAX_IMPORT_BYTES, openapi_endpoints
from .policy import Policy, PolicyError

REF_KEYS = ("$ref", "$dynamicRef", "$recursiveRef", "operationRef")
MAX_DEPTH = 64
MAX_NODES = 200_000
MAX_SERVER_COMBOS = 64
# Round 6d (R6c-L1 / N11): the check is linear in the definition size and its work is
# bounded; exceeding any bound refuses the import (fail closed).
MAX_URI_TOKEN = 4096          # longest URI-like token checked (longer: refused)
MAX_URIS = 100_000            # URI-like matches per definition (all variants)
MAX_REFS = 20_000             # local $ref / mapping entries per definition
CHECK_TIME_BUDGET_S = 10.0    # wall-clock budget for one definition check
_IMPORT_TAGS = {"import", "include", "redefine", "override"}
_LOCATION_ATTRS = {"location", "schemalocation", "nonamespaceschemalocation", "href"}
_ADDRESS_TAGS = {"address", "endpoint"}
# XML attributes whose values are identifiers (never dereferenced by a parser)
_IDENT_ATTRS = {"namespace", "targetnamespace", "transport", "soapaction", "encodingstyle",
                "action"}
_LOCAL_ONLY_ATTRS = {"href", "uri", "policyuris"}
# schemes a Java/JS/Python client can fetch or that name a resource; always refused
# unless an in-scope http(s) URL (http/https only)
_SCHEMES = ("http|https|ftp|ftps|sftp|tftp|file|jar|wsjar|zip|wsdl|netdoc|jrt|jmod|classpath|"
            "bundle|vfs|res|resource|mailto|news|nntp|gopher|ldap|ldaps|dict|smb|cifs|nfs|"
            "data|urn|ws|wss|telnet|ssh|git|svn|jndi|rmi|iiop|corbaname|dns|php|phar|expect|"
            "glob|blob|javascript|vbscript|chrome|about|view-source|intent")
_SCHEME_RE = re.compile(r"(?i)(?<![a-z0-9+.\-])(" + _SCHEMES + r")\s*:")
_AUTHORITY_RE = re.compile(r"(?i)(?<![a-z0-9+.\-])([a-z][a-z0-9+.\-]*)\s*:\s*[/\\]{2}")
_SCHEME_REL_RE = re.compile(r"(?:^|[\s\"'(<>=,;\[{|])[/\\]{2}(?=[^/\\\s])")
_DELIM_RE = re.compile(r"[\s\"'<>`]")
_SAFE_URL_RE = re.compile(r"(?i)https?://[a-z0-9.\-]+(?::\d{1,5})?(?:[/?#][^\s\\@\"'<>]*)?")
_TRIM = "".join(chr(i) for i in range(33)) + "\u200b\u200c\u200d\u200e\u200f\u2060\ufeff"
_ZW_RE = re.compile("[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f\u200b-\u200f\u2060\ufeff]")
_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_.\-]{0,127}")
_MAPPING_NAME_RE = re.compile(r"[A-Za-z0-9_\-]{1,128}")
_STRIP_ANYWHERE = {"externalDocs", "$schema"}
_STRIP_SECURITY_URLS = {"openIdConnectUrl", "authorizationUrl", "tokenUrl", "refreshUrl"}

_DEEP_MSG = ("The definition is nested too deeply to check safely (limit "
             f"{MAX_DEPTH} levels); refused.")
_REF_MSG = ("The definition has an external reference ({where}: not a local #/ pointer). "
            "ZAP would fetch it outside the request guard; refused. Bundle the definition "
            "into one file with local #/ references.")
_URI_MSG = ("The definition contains {what} at {where}. Parsers can fetch such values "
            "outside the request guard, so only URLs inside the approved scope are allowed; "
            "refused. Remove or replace it (documentation links, examples, @link ...).")


class DefinitionError(PolicyError):
    """The definition cannot be imported safely (refused before ZAP sees it)."""


class _Budget:
    """Round 6d (R6c-L1): work and time bounds for one definition check."""

    def __init__(self, seconds: float | None = None):
        self.deadline = time.monotonic() + (CHECK_TIME_BUDGET_S if seconds is None
                                            else seconds)
        self.uris = 0
        self.refs = 0

    def tick(self) -> None:
        if time.monotonic() > self.deadline:
            raise DefinitionError("The definition check exceeded its time budget "
                                  f"({CHECK_TIME_BUDGET_S:g} s); refused. Split or simplify "
                                  "the definition.")

    def uri(self) -> None:
        self.uris += 1
        if self.uris > MAX_URIS:
            raise DefinitionError(f"The definition has more than {MAX_URIS} URI-like values; "
                                  "refused.")
        if not self.uris & 63:
            self.tick()

    def ref(self) -> None:
        self.refs += 1
        if self.refs > MAX_REFS:
            raise DefinitionError(f"The definition has more than {MAX_REFS} references; "
                                  "refused.")


def _text(raw: bytes) -> str:
    if len(raw) > MAX_IMPORT_BYTES:
        raise DefinitionError(f"Definition is larger than {MAX_IMPORT_BYTES} bytes.")
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise DefinitionError("Definition is not UTF-8 text.") from None


def _variants(s: str) -> set[str]:
    out = {s}
    t = s
    for _ in range(4):
        u = unquote(t)
        if u == t:
            break
        out.add(u)
        t = u
    for v in list(out):
        out.add(unicodedata.normalize("NFKC", v))
    for v in list(out):
        out.add(_ZW_RE.sub("", v).strip(_TRIM))
    return out


def _safe_in_scope(token: str, policy: Policy) -> bool:
    m = _SAFE_URL_RE.match(token)
    if not m or m.end() != len(token):
        return False
    return policy.in_scope_url(token)


def uri_problem(s: str, policy: Policy, budget: _Budget | None = None) -> str | None:
    """Why ``s`` is not allowed in a definition (None when it holds no foreign URI).
    Round 6d (R6c-L1): linear in len(s). Each URI-like match is checked on its own token
    (up to the next delimiter, found once per token and never copied past MAX_URI_TOKEN),
    so a long run of URLs no longer costs O(n^2)."""
    b = budget or _Budget()
    for v in _variants(s):
        for rx in (_AUTHORITY_RE, _SCHEME_RE):
            delim_at = -1                 # position of the delimiter ending the current run
            for m in rx.finditer(v):
                b.uri()
                start = m.start()
                if delim_at < start:
                    d = _DELIM_RE.search(v, start, min(len(v), start + MAX_URI_TOKEN + 1))
                    delim_at = d.start() if d else min(len(v), start + MAX_URI_TOKEN + 1)
                if delim_at - start > MAX_URI_TOKEN:
                    return f"a URI-like value longer than {MAX_URI_TOKEN} characters"
                scheme = m.group(1).lower()
                token = v[start:delim_at].rstrip(").,;:!]}*")
                if scheme in ("http", "https") and _safe_in_scope(token, policy):
                    continue
                return f"an absolute URI ({scheme}:) that is not an in-scope http(s) URL"
        if _SCHEME_REL_RE.search(v):
            return "a scheme-relative URI (//host or \\\\host)"
    return None


def _ptr(path: list) -> str:
    return "/" + "/".join(str(p).replace("~", "~0").replace("/", "~1") for p in path)


def _no_dupes(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise DefinitionError("The definition has a duplicate key; refused (parsers "
                                  "disagree on which value wins).")
        out[k] = v
    return out


def _strip_here(path: list, key: str) -> bool:
    if key in _STRIP_ANYWHERE:
        return True
    if not path and key == "jsonSchemaDialect":
        return True
    if path == ["info"] and key in ("termsOfService", "contact", "license"):
        return True
    if key in _STRIP_SECURITY_URLS:
        # components.securitySchemes.<n>.openIdConnectUrl / .flows.<f>.<url>;
        # Swagger 2 securityDefinitions.<n>.<url>
        p = [str(x) for x in path]
        if len(p) == 3 and p[:2] == ["components", "securitySchemes"]:
            return True
        if len(p) == 5 and p[:2] == ["components", "securitySchemes"] and p[3] == "flows":
            return True
        if len(p) == 2 and p[0] == "securityDefinitions":
            return True
    return False


def _expand_server(s: dict) -> list[str]:
    url = str((s or {}).get("url") or "")
    names = re.findall(r"\{([^{}]*)\}", url)
    if not names:
        return [url]
    variables = (s or {}).get("variables") or {}
    choices = []
    for n in names:
        var = variables.get(n) if isinstance(variables, dict) else None
        if not isinstance(var, dict) or "default" not in var:
            return []           # unresolved variable: caller decides
        vals = [str(var["default"])] + [str(x) for x in (var.get("enum") or [])]
        choices.append(list(dict.fromkeys(vals)))
    out = []
    for combo in itertools.islice(itertools.product(*choices), MAX_SERVER_COMBOS + 1):
        u = url
        for n, val in zip(names, combo, strict=True):
            u = u.replace("{" + n + "}", val, 1)
        out.append(u)
    if len(out) > MAX_SERVER_COMBOS:
        raise DefinitionError("A server URL has too many variable combinations to check.")
    return out


def _check_server_url(u: str, policy: Policy, where: str) -> None:
    v = u.strip()
    if re.match(r"^[/\\]{2}", v):
        raise DefinitionError(_URI_MSG.format(what="a scheme-relative server URL",
                                              where=where))
    if re.match(r"(?i)^[a-z][a-z0-9+.\-]*:", v):
        if not _safe_in_scope(v, policy):
            raise DefinitionError("The definition declares a server outside the approved "
                                  f"scope at {where}; refused.")
    elif uri_problem(v, policy):
        raise DefinitionError(_URI_MSG.format(what="a foreign URI in a server URL",
                                              where=where))


def check_openapi(raw: bytes, policy: Policy, target: str | None,
                  budget: _Budget | None = None) -> tuple[bytes, dict]:
    """Checked, sanitised OpenAPI JSON and facts about it. Raises DefinitionError."""
    b = budget or _Budget()
    text = _text(raw)
    try:
        doc = json.loads(text, object_pairs_hook=_no_dupes)
    except DefinitionError:
        raise
    except RecursionError:
        raise DefinitionError(_DEEP_MSG) from None
    except ValueError:
        raise DefinitionError("OpenAPI definitions must be JSON (convert YAML first); the "
                              "check needs to read every reference.") from None
    if not isinstance(doc, dict) or not (doc.get("openapi") or doc.get("swagger")):
        raise DefinitionError("Not an OpenAPI / Swagger document.")
    nodes = 0
    stripped = 0
    local_refs = 0
    servers: list[tuple[str, dict, list]] = []   # (where, server object, path)

    def check_str(s: str, path: list) -> None:
        why = uri_problem(s, policy, b)
        if why:
            raise DefinitionError(_URI_MSG.format(what=why, where=_ptr(path)))

    def walk(node, path: list):
        nonlocal nodes, stripped, local_refs
        nodes += 1
        if nodes > MAX_NODES or len(path) > MAX_DEPTH:
            raise DefinitionError("Definition is too large or too deeply nested.")
        if not nodes & 1023:
            b.tick()
        if isinstance(node, dict):
            out: dict = {}
            parent = str(path[-1]) if path else ""
            for k, v in node.items():
                here = path + [k]
                if _strip_here(path, k):
                    stripped += 1
                    continue
                check_str(str(k), here)
                if k in REF_KEYS:
                    if not isinstance(v, str) or not (v == "#" or v.startswith("#/")):
                        raise DefinitionError(_REF_MSG.format(where=_ptr(here)))
                    check_str(v, here)
                    local_refs += 1
                    b.ref()
                    out[k] = v
                elif k == "$id":
                    if not isinstance(v, str) or not v.startswith("#"):
                        raise DefinitionError(_REF_MSG.format(where=_ptr(here)))
                    check_str(v, here)
                    out[k] = v
                elif k in ("$anchor", "$dynamicAnchor"):
                    if not isinstance(v, str) or not _NAME_RE.fullmatch(v):
                        raise DefinitionError(_REF_MSG.format(where=_ptr(here)))
                    out[k] = v
                elif k == "externalValue":
                    raise DefinitionError(_URI_MSG.format(
                        what="an externalValue (an example ZAP would fetch)", where=_ptr(here)))
                elif k == "mapping" and parent == "discriminator":
                    if not isinstance(v, dict):
                        raise DefinitionError(_REF_MSG.format(where=_ptr(here)))
                    for mk, mv in v.items():
                        check_str(str(mk), here + [mk])
                        if not isinstance(mv, str) or not (
                                mv.startswith("#/") or _MAPPING_NAME_RE.fullmatch(mv)):
                            raise DefinitionError(_REF_MSG.format(where=_ptr(here + [mk])))
                        check_str(mv, here + [mk])
                        local_refs += 1
                        b.ref()
                    out[k] = dict(v)
                elif k == "servers" and isinstance(v, list):
                    # Round 6d (R6c-L2): a servers list is checked wherever it sits (root,
                    # path item, operation, callback or webhook path item, whatever the
                    # parent key is called, including "properties"). Server objects are
                    # resolved and scope-checked below; anything else in the list gets the
                    # ordinary structural check when walked.
                    for i, s in enumerate(v):
                        if isinstance(s, dict):
                            servers.append((_ptr(here + [i]), s, path))
                    out[k] = walk(v, here)
                else:
                    out[k] = walk(v, here)
            return out
        if isinstance(node, list):
            return [walk(x, path + [i]) for i, x in enumerate(node)]
        if isinstance(node, str):
            # server URLs are checked (resolved) below; everything else here
            if not (len(path) >= 3 and path[-1] == "url" and isinstance(path[-2], int)
                    and str(path[-3]) == "servers"):
                check_str(node, path)
        return node

    try:
        clean = walk(doc, [])
    except RecursionError:
        raise DefinitionError(_DEEP_MSG) from None
    for where, s, owner in servers:
        b.tick()
        resolved = _expand_server(s)
        if not resolved:
            if owner == [] and target:
                continue          # root server pinned by target_url
            raise DefinitionError("A server URL uses variables; give target_url to pin the "
                                  f"base URL ({where}).")
        for u in resolved:
            if "{" in str(s.get("url") or "") and owner == [] and target:
                continue
            _check_server_url(u, policy, where)
    eps = openapi_endpoints(clean, target)
    eps += _path_level_endpoints(clean)
    excluded = 0
    for ep in eps:
        if not policy.in_scope_url(ep):
            raise DefinitionError("The definition declares an endpoint outside the approved "
                                  "scope; refused (give target_url to pin the base URL).")
        if policy.is_excluded(ep):
            excluded += 1
    body = json.dumps(clean, sort_keys=True).encode("utf-8")
    return body, {"endpoints_declared": len(eps), "endpoints_in_scope": len(eps) - excluded,
                  "endpoints_excluded": excluded, "local_refs": local_refs,
                  "external_docs_removed": stripped, "doc_fields_removed": stripped}


def _path_level_endpoints(doc: dict) -> list[str]:
    """Endpoints from path-item and operation ``servers`` (absolute ones; relative ones
    are resolved against the document servers by openapi_endpoints already)."""
    out = []
    for p, item in (doc.get("paths") or {}).items():
        if not isinstance(item, dict):
            continue
        lists = [item.get("servers") or []]
        lists += [(op or {}).get("servers") or [] for op in item.values()
                  if isinstance(op, dict)]
        for lst in lists:
            for s in lst if isinstance(lst, list) else []:
                for u in _expand_server(s) if isinstance(s, dict) else []:
                    if re.match(r"(?i)^[a-z][a-z0-9+.\-]*://", u.strip()):
                        out.append(f"{u.strip().rstrip('/')}/{str(p).lstrip('/')}")
    return out


def _local(tag_or_attr: str) -> str:
    return tag_or_attr.rsplit("}", 1)[-1].split(":")[-1].lower()


def _ns(tag: str) -> str:
    return tag[1:].split("}", 1)[0] if tag.startswith("{") else ""


_WSDL_NS = {"http://schemas.xmlsoap.org/wsdl/", "http://www.w3.org/ns/wsdl"}


def check_wsdl(raw: bytes, policy: Policy,
               budget: _Budget | None = None) -> tuple[bytes, dict]:
    """Checked WSDL (unchanged bytes) and facts. Raises DefinitionError."""
    b = budget or _Budget()
    text = _text(raw)
    if re.search(r"<!\s*(DOCTYPE|ENTITY)", text, re.IGNORECASE):
        raise DefinitionError("WSDL/XSD with a DOCTYPE or entity declaration is refused.")
    if re.search(r"<\?(?!xml[\s?])", text.lstrip("\ufeff"), re.IGNORECASE):
        raise DefinitionError("WSDL/XSD with a processing instruction (other than the XML "
                              "declaration) is refused.")
    try:
        # no DOCTYPE (checked above), so no entity expansion or external fetch
        root = ET.fromstring(text)  # noqa: S314  # nosec B314
    except ET.ParseError:
        raise DefinitionError("The WSDL is not well-formed XML.") from None
    imp_msg = ("The WSDL imports or includes another document (wsdl/xsd import, include, "
               "redefine, XInclude or schemaLocation). ZAP would fetch it outside the "
               "request guard; refused. Inline the schemas into one WSDL.")
    addresses = []
    for n_el, el in enumerate(root.iter(), 1):
        if n_el > MAX_NODES:
            raise DefinitionError("Definition is too large or too deeply nested.")
        if not n_el & 1023:
            b.tick()
        tag = str(el.tag)
        name = _local(tag)
        attrs = {_local(k): v for k, v in el.attrib.items()}
        if name == "import" and _ns(tag) in _WSDL_NS:
            raise DefinitionError(imp_msg)
        if any(a in _LOCATION_ATTRS for a in attrs) and \
                (name in _IMPORT_TAGS or "schemalocation" in attrs
                 or "nonamespaceschemalocation" in attrs):
            raise DefinitionError(imp_msg)
        is_addr = name in _ADDRESS_TAGS and bool(attrs.get("location")) or \
            name == "endpoint" and bool(attrs.get("address"))
        if is_addr:
            addresses.append(attrs.get("location") or attrs.get("address"))
        for a, v in attrs.items():
            if a in _IDENT_ATTRS:
                continue
            if a in _LOCAL_ONLY_ATTRS:
                for part in str(v).split():
                    if not part.startswith("#"):
                        raise DefinitionError(imp_msg)
                continue
            if is_addr and a in ("location", "address"):
                continue          # scope-checked below
            why = uri_problem(str(v), policy, b)
            if why:
                raise DefinitionError(_URI_MSG.format(what=why, where=f"<{name} {a}>"))
        for t in (el.text, el.tail):
            if t and t.strip():
                why = uri_problem(t, policy, b)
                if why:
                    raise DefinitionError(_URI_MSG.format(what=why, where=f"<{name}> text"))
    for addr in addresses:
        if not _safe_in_scope(str(addr).strip(), policy):
            raise DefinitionError("A WSDL service address is outside the approved scope.")
    return text.encode("utf-8"), {"endpoints_declared": len(addresses),
                                  "endpoints_in_scope": len(addresses)}


def check_graphql_sdl(raw: bytes, policy: Policy,
                      budget: _Budget | None = None) -> tuple[bytes, dict]:
    text = _text(raw)
    why = uri_problem(text, policy, budget or _Budget())
    if why:
        raise DefinitionError(_URI_MSG.format(what=why, where="the GraphQL schema"))
    return text.encode("utf-8"), {"schema_bytes": len(text)}


def check_definition(kind: str, raw: bytes, policy: Policy,
                     target: str | None) -> tuple[bytes, dict, str]:
    """(checked bytes, facts, file suffix) for a definition of ``kind``. Round 6d: one
    work/time budget per definition (R6c-L1); deep nesting refused clearly (I-6c-3)."""
    b = _Budget()
    try:
        if kind == "openapi":
            body, facts = check_openapi(raw, policy, target, b)
            return body, facts, ".json"
        if kind == "soap":
            body, facts = check_wsdl(raw, policy, b)
            return body, facts, ".wsdl"
        if kind == "graphql":
            body, facts = check_graphql_sdl(raw, policy, b)
            return body, facts, ".graphql"
    except RecursionError:
        raise DefinitionError(_DEEP_MSG) from None
    raise ValueError("kind must be openapi, graphql or soap.")


def same_origin(a: str, b: str) -> bool:
    x, y = urlsplit(a), urlsplit(b)
    return (x.scheme, x.hostname, x.port) == (y.scheme, y.hostname, y.port)
