"""Thin client for the ZAP JSON API. It wraps only the calls this server uses.

Endpoint and parameter names were checked against the official generated client
(zaproxy/zap-api-python, src/zapv2) and ZAP's ActiveScanAPI.java, and in round 4
exercised against a live ZAP 2.17.1 daemon (see round4/evidence).
"""
from __future__ import annotations

import json
import re
import threading
from typing import Any

import requests

# Hard cap on any single ZAP response we read into memory (reports can be large).
MAX_RESPONSE_BYTES = 50 * 1024 * 1024


def _as_list(raw: Any) -> list[str]:
    """ZAP returns some lists as JSON arrays and some as a "[a, b]" string."""
    if isinstance(raw, list):
        return [str(x) for x in raw]
    text = str(raw).strip()
    if text.startswith("[") and text.endswith("]"):
        try:
            data = json.loads(text)
            if isinstance(data, list):
                return [str(x) for x in data]
        except ValueError:
            inner = text[1:-1].strip()
            return [x.strip() for x in inner.split(", ")] if inner else []
    return [text] if text else []


class ZapError(RuntimeError):
    """ZAP returned an error or could not be reached."""


class ZapApiError(ZapError):
    """ZAP's own error message (it can quote target content: R5b-L4). ``code`` is ZAP's
    error code word; summary mode returns only that."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code if code.isidentifier() else ""


class ZapClient:
    def __init__(self, base_url: str, api_key: str, timeout: float = 30.0,
                 session: requests.Session | None = None,
                 max_bytes: int = MAX_RESPONSE_BYTES):
        self._base = base_url.rstrip("/")
        self._timeout = timeout
        self._max_bytes = max_bytes
        self._lock = threading.Lock()  # the auto-stop timer calls from another thread
        self._session = session or requests.Session()
        # Ignore HTTP(S)_PROXY / .netrc from the environment: a corporate proxy must never
        # receive requests (and the API key header) meant for the local ZAP API.
        self._session.trust_env = False
        # Send the key in a header so it never appears in URLs, proxy logs or tracebacks.
        self._session.headers["X-ZAP-API-Key"] = api_key

    def _get(self, path: str, timeout: float | None = None, **params: Any) -> str:
        with self._lock:
            try:
                # No redirects: requests only strips Authorization on cross-host redirects,
                # not X-ZAP-API-Key, so a redirect could hand the key to another host.
                r = self._session.get(f"{self._base}{path}", params=params,
                                      timeout=timeout or self._timeout,
                                      allow_redirects=False, stream=True)
            except requests.RequestException as exc:
                raise ZapError(f"ZAP unreachable ({type(exc).__name__}).") from None
            try:
                if r.status_code != 200:
                    raise ZapError(f"ZAP returned HTTP {r.status_code} for {path}"
                                   f"{self._error_code(r)}.")
                chunks, size = [], 0
                for chunk in r.iter_content(chunk_size=65536):
                    size += len(chunk)
                    if size > self._max_bytes:
                        raise ZapError(f"ZAP response for {path} exceeded {self._max_bytes} bytes.")
                    chunks.append(chunk)
            except requests.RequestException as exc:
                raise ZapError(f"ZAP read failed ({type(exc).__name__}).") from None
            finally:
                r.close()
        return b"".join(chunks).decode(r.encoding or "utf-8", errors="replace")

    @staticmethod
    def _error_code(r: requests.Response) -> str:
        """ZAP's error code from a small JSON error body (e.g. ``does_not_exist``); only
        the code word is kept, never the message or other body text."""
        try:
            body = next(r.iter_content(chunk_size=4096), b"")
            code = json.loads(body).get("code", "")
        except (ValueError, AttributeError, requests.RequestException):
            return ""
        return f" ({code})" if isinstance(code, str) and code.isidentifier() else ""

    def _json(self, path: str, timeout: float | None = None, **params: Any) -> dict:
        try:
            data = json.loads(self._get(path, timeout=timeout, **params))
        except ValueError:
            raise ZapError(f"ZAP returned non-JSON for {path}.") from None
        if not isinstance(data, dict):
            raise ZapError(f"Unexpected ZAP response for {path}.")
        if "code" in data and "message" in data:
            raise ZapApiError(str(data["code"]), f"ZAP error {data['code']}: {data['message']}")
        return data

    @staticmethod
    def _field(data: dict, key: str, path: str) -> Any:
        if key not in data:
            raise ZapError(f"ZAP response for {path} has no {key!r} field.")
        return data[key]

    def _value(self, path: str, key: str, **params: Any) -> Any:
        return self._field(self._json(path, **params), key, path)

    # Core
    def version(self) -> str:
        return str(self._value("/JSON/core/view/version/", "version"))

    # Context
    def new_context(self, name: str) -> str:
        return str(self._value("/JSON/context/action/newContext/", "contextId", contextName=name))

    def include_in_context(self, name: str, regex: str) -> None:
        self._json("/JSON/context/action/includeInContext/", contextName=name, regex=regex)

    def exclude_from_context(self, name: str, regex: str) -> None:
        self._json("/JSON/context/action/excludeFromContext/", contextName=name, regex=regex)

    def context_names(self) -> list[str]:
        raw = self._value("/JSON/context/view/contextList/", "contextList")
        return _as_list(raw)

    def context_regexes(self, name: str) -> dict[str, list[str]]:
        """Include/exclude regexes exactly as ZAP holds them (used to verify the context)."""
        inc = self._value("/JSON/context/view/includeRegexs/", "includeRegexs", contextName=name)
        exc = self._value("/JSON/context/view/excludeRegexs/", "excludeRegexs", contextName=name)
        return {"include": _as_list(inc), "exclude": _as_list(exc)}

    # Spiders
    def spider(self, url: str, context_name: str) -> str:
        return str(self._value("/JSON/spider/action/scan/", "scan", url=url,
                               contextName=context_name, recurse="true"))

    def spider_status(self, scan_id: str) -> int:
        return int(self._value("/JSON/spider/view/status/", "status", scanId=scan_id))

    def ajax_spider(self, url: str, context_name: str) -> None:
        self._json("/JSON/ajaxSpider/action/scan/", url=url, contextName=context_name,
                   inScope="true")

    def ajax_status(self) -> str:
        return str(self._value("/JSON/ajaxSpider/view/status/", "status"))

    def stop_spider(self, scan_id: str) -> None:
        self._json("/JSON/spider/action/stop/", scanId=scan_id)

    def stop_ajax(self) -> None:
        self._json("/JSON/ajaxSpider/action/stop/")

    # Active scan
    # Scan policy. Everything below names the policy explicitly, so ZAP's
    # "Default Policy" (used by people scanning from the ZAP UI) is never changed.
    def scan_policy_names(self) -> list[str]:
        return [str(n) for n in self._value("/JSON/ascan/view/scanPolicyNames/",
                                            "scanPolicyNames")]

    def ensure_scan_policy(self, name: str, attack_strength: str, alert_threshold: str,
                           rule_ids: tuple[int, ...] | None = None) -> dict:
        """Create the named policy (or update it), pin levels, then apply the rule allow-list.

        rule_ids None = every rule enabled ('full'). Otherwise all rules are disabled and
        only the listed ids are enabled, then the result is read back from ZAP.
        """
        if name in self.scan_policy_names():
            self._json("/JSON/ascan/action/updateScanPolicy/", scanPolicyName=name,
                       attackStrength=attack_strength, alertThreshold=alert_threshold)
        else:
            self._json("/JSON/ascan/action/addScanPolicy/", scanPolicyName=name,
                       attackStrength=attack_strength, alertThreshold=alert_threshold)
        scanners = self._value("/JSON/ascan/view/scanners/", "scanners", scanPolicyName=name)
        for scanner in scanners:
            sid = scanner["id"]
            self._json("/JSON/ascan/action/setScannerAttackStrength/",
                       id=sid, attackStrength=attack_strength, scanPolicyName=name)
            self._json("/JSON/ascan/action/setScannerAlertThreshold/",
                       id=sid, alertThreshold=alert_threshold, scanPolicyName=name)
        available = {int(s["id"]) for s in scanners}
        if rule_ids is None:
            self._json("/JSON/ascan/action/enableAllScanners/", scanPolicyName=name)
            missing: list[int] = []
        else:
            self._json("/JSON/ascan/action/disableAllScanners/", scanPolicyName=name)
            wanted = [i for i in rule_ids if i in available]
            missing = [i for i in rule_ids if i not in available]
            if wanted:
                self._json("/JSON/ascan/action/enableScanners/",
                           ids=",".join(str(i) for i in wanted), scanPolicyName=name)
        after = self._value("/JSON/ascan/view/scanners/", "scanners", scanPolicyName=name)
        enabled = sorted(int(s["id"]) for s in after if str(s.get("enabled")).lower() == "true")
        if rule_ids is not None and set(enabled) - set(rule_ids):
            raise ZapError("ZAP enabled rules outside the allow-list; refusing to scan.")
        return {"enabled_rules": enabled, "missing_rules": missing}

    # ZAP-side limits (C-8). These are ZAP instance options, so they hold even if this
    # server dies; run a ZAP instance dedicated to zap-mcp so they don't surprise UI users.
    _LIMITS = {
        "ascan_max_scan_minutes": ("ascan", "MaxScanDurationInMins"),
        "ascan_max_rule_minutes": ("ascan", "MaxRuleDurationInMins"),
        "ascan_thread_per_host": ("ascan", "ThreadPerHost"),
        "ascan_delay_ms": ("ascan", "DelayInMs"),
        "spider_max_minutes": ("spider", "MaxDuration"),
        "spider_threads": ("spider", "ThreadCount"),
        "ajax_max_minutes": ("ajaxSpider", "MaxDuration"),
    }

    def apply_limits(self, limits: dict[str, int]) -> dict[str, int]:
        """Set each option, read it back, and fail if ZAP did not take the value."""
        applied = {}
        for key, value in limits.items():
            comp, opt = self._LIMITS[key]
            self._json(f"/JSON/{comp}/action/setOption{opt}/", Integer=str(int(value)))
            got = int(self._value(f"/JSON/{comp}/view/option{opt}/", opt))
            if got != int(value):
                raise ZapError(f"ZAP did not accept {comp}.{opt}={value} (reads {got}).")
            applied[key] = got
        return applied

    # Spider form handling (round 5, Sentinel H-1). ZAP's defaults are ProcessForm=true and
    # PostForm=true: the spider fills in and submits HTML forms, POST included.
    def set_spider_forms(self, process: bool, post: bool) -> dict[str, bool]:
        applied = {}
        for key, opt, value in (("process", "ProcessForm", process), ("post", "PostForm", post)):
            self._json(f"/JSON/spider/action/setOption{opt}/", Boolean=str(value).lower())
            got = str(self._value(f"/JSON/spider/view/option{opt}/", opt)).lower() == "true"
            if got != value:
                raise ZapError(f"ZAP did not accept spider.{opt}={value}.")
            applied[key] = got
        return applied

    # Request guard (round 5, Sentinel H-1/H-3): an HttpSender script, see guard.py.
    def scripts(self) -> list[dict]:
        return [s for s in self._value("/JSON/script/view/listScripts/", "listScripts")
                if isinstance(s, dict)]

    def remove_script(self, name: str) -> None:
        if any(s.get("name") == name for s in self.scripts()):
            self._json("/JSON/script/action/remove/", scriptName=name)

    def _script_live(self, name: str) -> bool:
        return any(s.get("name") == name and str(s.get("enabled")).lower() == "true" and
                   str(s.get("error")).lower() != "true" for s in self.scripts())

    def _load_enable(self, name: str, file_name: str, description: str) -> None:
        self._json("/JSON/script/action/load/", scriptName=name, scriptType="httpsender",
                   scriptEngine="Graal.js", fileName=file_name,
                   scriptDescription=description, charset="UTF-8")
        self._json("/JSON/script/action/enable/", scriptName=name)
        if not self._script_live(name):
            raise ZapError(f"ZAP did not enable the script {name} cleanly.")

    def load_httpsender_script(self, name: str, file_name: str, description: str) -> None:
        """Round 6e (Sentinel R6d-M1): install or replace an HttpSender script with no
        moment at which neither the old nor the new copy is enabled. The new script is
        loaded and enabled under ``<name>.next`` first; only then is the old ``name``
        removed and the new script loaded under ``name``; ``<name>.next`` goes last. While
        both are enabled ZAP runs both on every request (each blocks what it would block, so
        the stricter of the two applies). A failure leaves a live copy in place; the caller's
        health check then refuses to scan until the install succeeds."""
        nxt = f"{name}.next"
        if self._script_live(name):
            self.remove_script(nxt)                 # a stale copy; ``name`` is live
            self._load_enable(nxt, file_name, description + " (swap)")
            self.remove_script(name)                # ``nxt`` is live
            self._load_enable(name, file_name, description)
            self.remove_script(nxt)                 # ``name`` is live
        elif self._script_live(nxt):                # an interrupted earlier swap
            self.remove_script(name)                # not live (disabled or in error)
            self._load_enable(name, file_name, description)
            self.remove_script(nxt)
        else:                                       # nothing live: nothing to keep
            self.remove_script(name)
            self.remove_script(nxt)
            self._load_enable(name, file_name, description)

    def sending_now(self) -> list[str]:
        """Round 6e (R6d-M1): what in ZAP is sending requests right now (active scans,
        spiders, the AJAX spider). A ZAP error is reported as busy (fail closed)."""
        busy: list[str] = []
        try:
            for kind, path in (("active scan", "/JSON/ascan/view/scans/"),
                               ("spider", "/JSON/spider/view/scans/")):
                for s in self._value(path, "scans") or []:
                    if isinstance(s, dict) and str(s.get("state", "")).upper() in (
                            "RUNNING", "PAUSED", "NOT_STARTED"):
                        busy.append(f"{kind} {s.get('id')} {str(s.get('state')).lower()}")
        except (ZapError, ValueError, TypeError):
            busy.append("unknown (ZAP did not report its scans)")
        try:
            if str(self._value("/JSON/ajaxSpider/view/status/", "status")).lower() == "running":
                busy.append("ajax spider running")
        except ZapError as exc:
            if not any(k in str(exc) for k in ("no_implementor", "bad_view", "bad_component")):
                busy.append("unknown (ZAP did not report the AJAX spider)")
        except (ValueError, TypeError):
            busy.append("unknown (ZAP did not report the AJAX spider)")
        return busy

    def set_global_var(self, key: str, value: str) -> None:
        self._json("/JSON/script/action/setGlobalVar/", varKey=key, varValue=value)

    def global_var(self, key: str) -> str | None:
        try:
            return str(self._value("/JSON/script/view/globalVar/", "globalVar", varKey=key))
        except ZapError as exc:
            if "does_not_exist" in str(exc):
                return None
            raise

    def send_raw_request(self, request: str) -> None:
        """Manual request through ZAP's HttpSender (used only for the guard self-test, to a
        .invalid host that never resolves). The ZAP error for the failed send is expected."""
        try:
            self._json("/JSON/core/action/sendRequest/", request=request,
                       followRedirects="false")
        except ZapError:
            pass

    def active_scan(self, url: str, context_id: str, scan_policy: str) -> str:
        return str(self._value("/JSON/ascan/action/scan/", "scan", url=url, recurse="true",
                               inScopeOnly="true", contextId=context_id,
                               scanPolicyName=scan_policy))

    def active_status(self, scan_id: str) -> int:
        # ZAP reports 100 for a stopped scan as well as a finished one.
        return int(self._value("/JSON/ascan/view/status/", "status", scanId=scan_id))

    def stop_active(self, scan_id: str) -> None:
        self._json("/JSON/ascan/action/stop/", scanId=scan_id)

    # Results
    def alerts(self, baseurl: str = "", start: int = 0, count: int = 5000) -> list[dict]:
        params: dict[str, Any] = {"start": start, "count": count}
        if baseurl:
            params["baseurl"] = baseurl
        return self._value("/JSON/core/view/alerts/", "alerts", **params)

    def rule_names(self) -> dict[str, str]:
        """ZAP's static rule names by plugin id (active and passive scanners). R5c-L2."""
        out: dict[str, str] = {}
        for path in ("/JSON/pscan/view/scanners/", "/JSON/ascan/view/scanners/"):
            for sc in self._value(path, "scanners"):
                if isinstance(sc, dict) and str(sc.get("id", "")).isdigit():
                    out[str(sc["id"])] = str(sc.get("name") or "")
        return out

    def active_scan_alert_ids(self, scan_id: str) -> list[str]:
        """Ids of the alerts raised by one active scan (used for per-user alert access)."""
        return [str(i) for i in _as_list(self._value("/JSON/ascan/view/alertsIds/",
                                                     "alertsIds", scanId=scan_id))]

    def alert(self, alert_id: str) -> dict:
        return self._value("/JSON/core/view/alert/", "alert", id=alert_id)

    def installed_addons(self) -> list[dict]:
        return [a for a in self._value("/JSON/autoupdate/view/installedAddons/",
                                       "installedAddons") if isinstance(a, dict)]

    def generate_report(self, *, template: str, title: str, sites: str, contexts: str,
                        report_dir: str, file_name: str) -> str:
        """Reports add-on: ZAP renders the template and writes the file into report_dir.

        Returns the path ZAP reports. ZAP filters alerts by context (Context.isIncluded on
        the alert URI) and by site (alert URI startsWith one of the '|'-separated sites).
        """
        return str(self._value("/JSON/reports/action/generate/", "generate", timeout=300,
                               title=title, template=template, sites=sites,
                               contexts=contexts, reportDir=report_dir,
                               reportFileName=file_name, display="false"))

    # ------------------------------------------------------------------ round 6
    def _post_json(self, path: str, timeout: float | None = None, **form: Any) -> dict:
        """POST form body: used for calls that carry credentials, so they never appear in
        a URL (ZAP or proxy logs, tracebacks). Error text never includes the body."""
        with self._lock:
            try:
                r = self._session.post(f"{self._base}{path}", data=form,
                                       timeout=timeout or self._timeout, allow_redirects=False)
            except requests.RequestException as exc:
                raise ZapError(f"ZAP unreachable ({type(exc).__name__}).") from None
            try:
                if r.status_code != 200:
                    raise ZapError(f"ZAP returned HTTP {r.status_code} for {path}"
                                   f"{self._error_code(r)}.")
                if len(r.content) > self._max_bytes:
                    raise ZapError(f"ZAP response for {path} exceeded {self._max_bytes} bytes.")
                data = json.loads(r.content.decode("utf-8", errors="replace"))
            except ValueError:
                raise ZapError(f"ZAP returned non-JSON for {path}.") from None
            finally:
                r.close()
        if not isinstance(data, dict):
            raise ZapError(f"Unexpected ZAP response for {path}.")
        if "code" in data and "message" in data:
            # The message could echo submitted values: keep only the code word.
            raise ZapApiError(str(data["code"]), f"ZAP error {data['code']}.")
        return data

    def set_auth_method(self, context_id: str, method: str, params: str) -> None:
        self._post_json("/JSON/authentication/action/setAuthenticationMethod/",
                        contextId=context_id, authMethodName=method,
                        authMethodConfigParams=params)

    def set_logged_in_indicator(self, context_id: str, regex: str) -> None:
        self._json("/JSON/authentication/action/setLoggedInIndicator/", contextId=context_id,
                   loggedInIndicatorRegex=regex)

    def set_logged_out_indicator(self, context_id: str, regex: str) -> None:
        self._json("/JSON/authentication/action/setLoggedOutIndicator/", contextId=context_id,
                   loggedOutIndicatorRegex=regex)

    def set_session_management(self, context_id: str, method: str, params: str = "") -> None:
        self._post_json("/JSON/sessionManagement/action/setSessionManagementMethod/",
                        contextId=context_id, methodName=method, methodConfigParams=params)

    def users(self, context_id: str) -> list[dict]:
        return [u for u in self._value("/JSON/users/view/usersList/", "usersList",
                                       contextId=context_id) if isinstance(u, dict)]

    def new_user(self, context_id: str, name: str) -> str:
        return str(self._value("/JSON/users/action/newUser/", "userId", contextId=context_id,
                               name=name))

    def remove_user(self, context_id: str, user_id: str) -> None:
        self._json("/JSON/users/action/removeUser/", contextId=context_id, userId=user_id)

    def set_user_credentials(self, context_id: str, user_id: str, params: str) -> None:
        self._post_json("/JSON/users/action/setAuthenticationCredentials/",
                        contextId=context_id, userId=user_id, authCredentialsConfigParams=params)

    def set_user_enabled(self, context_id: str, user_id: str, enabled: bool) -> None:
        self._json("/JSON/users/action/setUserEnabled/", contextId=context_id, userId=user_id,
                   enabled=str(enabled).lower())

    def authenticate_as_user(self, context_id: str, user_id: str, logged_in_regex: str,
                             logged_out_regex: str = "") -> dict:
        """ZAP logs the user in. Returns ONLY status facts (HTTP status, logged-in /
        logged-out indicator matched); the raw message, which holds the session token,
        is checked and dropped inside this method and never returned."""
        import re as _re
        data = self._post_json("/JSON/users/action/authenticateAsUser/", timeout=120,
                               contextId=context_id, userId=user_id)
        head = str(data.get("responseHeader") or "")
        body = str(data.get("responseBody") or "")
        status = head.split(" ", 2)[1] if head.startswith("HTTP/") and " " in head else ""
        msg = head + "\n" + body
        out = {"status": int(status) if status.isdigit() else 0,
               "logged_in": bool(_re.search(logged_in_regex, msg)),
               "logged_out": bool(logged_out_regex and _re.search(logged_out_regex, msg)),
               # Round 6b (R6-I4): opaque session values, ONLY for the caller's redaction
               # list (never returned to a client or written anywhere).
               "session_values": session_values(head, body)}
        del data, head, body, msg
        return out

    def spider_as_user(self, url: str, context_id: str, user_id: str) -> str:
        return str(self._value("/JSON/spider/action/scanAsUser/", "scanAsUser",
                               contextId=context_id, userId=user_id, url=url,
                               subtreeOnly="true"))

    def ajax_spider_as_user(self, url: str, context_name: str, user_name: str) -> None:
        self._json("/JSON/ajaxSpider/action/scanAsUser/", contextName=context_name,
                   userName=user_name, url=url, subtreeOnly="true")

    def active_scan_as_user(self, url: str, context_id: str, user_id: str,
                            scan_policy: str) -> str:
        return str(self._value("/JSON/ascan/action/scanAsUser/", "scanAsUser", url=url,
                               contextId=context_id, userId=user_id, recurse="true",
                               scanPolicyName=scan_policy))

    def urls(self, baseurl: str) -> list[str]:
        return [str(u) for u in _as_list(self._value("/JSON/core/view/urls/", "urls",
                                                     baseurl=baseurl))]

    def import_openapi_file(self, file: str, target: str, context_id: str) -> list:
        return self._value("/JSON/openapi/action/importFile/", "importFile", timeout=300,
                           file=file, target=target, contextId=context_id)

    def import_graphql_file(self, endpoint: str, file: str) -> None:
        self._json("/JSON/graphql/action/importFile/", timeout=300, endurl=endpoint, file=file)

    def import_soap_file(self, file: str) -> None:
        self._json("/JSON/soap/action/importFile/", timeout=300, file=file)

    # Round 6b (Sentinel R6-M1): ZAP's importUrl actions are never used - their parsers
    # fetch referenced documents outside HttpSender. zap-mcp fetches the definition itself
    # through ZAP's HttpSender (guarded), checks it and imports it as a file.
    def fetch_definition(self, url: str, host_header: str, max_bytes: int) -> bytes:
        """GET url through ZAP's HttpSender (the request guard applies; no redirects).
        Returns the body of a 200 response; raises ZapError otherwise."""
        if any(ch in url for ch in "\r\n \t") or any(ch in host_header for ch in "\r\n"):
            raise ZapError("Invalid definition URL.")
        req = (f"GET {url} HTTP/1.1\r\nHost: {host_header}\r\n"
               "Accept: application/json, application/xml, text/plain, */*\r\n\r\n")
        data = self._json("/JSON/core/action/sendRequest/", timeout=120, request=req,
                          followRedirects="false")
        msgs = data.get("sendRequest") if isinstance(data, dict) else None
        msg = msgs[0] if isinstance(msgs, list) and msgs and isinstance(msgs[0], dict) else {}
        head = str(msg.get("responseHeader") or "")
        parts = head.split(" ", 2)
        if len(parts) < 2 or parts[1] != "200":
            raise ZapError("The definition URL did not return 200 (redirects are not "
                           "followed; a blocked request never reaches the target).")
        body = str(msg.get("responseBody") or "").encode("utf-8")
        if len(body) > max_bytes:
            raise ZapError(f"The definition is larger than {max_bytes} bytes.")
        return body

    def set_scan_delay(self, delay_ms: int) -> int:
        self._json("/JSON/ascan/action/setOptionDelayInMs/", Integer=str(int(delay_ms)))
        return int(self._value("/JSON/ascan/view/optionDelayInMs/", "DelayInMs"))

    def passive_records(self) -> int:
        return int(self._value("/JSON/pscan/view/recordsToScan/", "recordsToScan"))


_TOKEN_KEY = re.compile(r"(?i)token|session|jwt|auth|bearer|secret|key|sid")
_OPAQUE = re.compile(r"[A-Za-z0-9._~+/=-]{12,4096}")


def session_values(head: str, body: str) -> list[str]:
    """Opaque session values in a login response: Set-Cookie values, and JSON string
    values under token-like keys (any depth). Used only to extend the redaction list."""
    vals: list[str] = []
    for line in head.splitlines():
        if line.lower().startswith("set-cookie:"):
            v = line.split(":", 1)[1].split(";", 1)[0].partition("=")[2].strip()
            if _OPAQUE.fullmatch(v):
                vals.append(v)
    try:
        doc = json.loads(body) if body.lstrip().startswith(("{", "[")) else None
    except ValueError:
        doc = None

    def walk(node, depth=0):
        if depth > 20:
            return
        if isinstance(node, dict):
            for k, v in node.items():
                if isinstance(v, str) and _TOKEN_KEY.search(str(k)) and _OPAQUE.fullmatch(v):
                    vals.append(v)
                else:
                    walk(v, depth + 1)
        elif isinstance(node, list):
            for x in node[:200]:
                walk(x, depth + 1)

    walk(doc)
    return sorted(set(vals))
