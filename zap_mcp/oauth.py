"""OAuth 2.x resource-server checks for server (http) mode (vetting conditions C-1, C-4).

zap-mcp is an MCP *resource server* only (MCP authorization spec, 2025-06-18):

* It publishes RFC 9728 protected resource metadata at
  /.well-known/oauth-protected-resource (and .../mcp) naming the enterprise IdP
  (Entra ID) as the authorization server.
* The MCP client runs the OAuth 2.1 authorization-code flow with PKCE against the IdP
  itself. This server never sees a password, a redirect or an authorization code, so
  redirect-URI matching and "no implicit grant" are IdP app-registration settings.
* Every request must carry an access token (JWT) that passes: signature against the
  IdP's JWKS (RS256/PS256 only, never "none"/HS*), issuer, audience, exp, nbf, iat,
  tenant id (mandatory), required delegated scopes (mandatory), no app-only tokens, an
  oid claim (the stable identity used for scan ownership), and an app role that maps to
  zap-mcp's "admin", "scanner" or "viewer" role. A valid token without the scope or role
  gets 403 insufficient_scope; an invalid one gets 401. Tokens expire per the IdP's lifetime (Entra:
  60-90 minutes by default) and zap-mcp refuses any token issued for longer
  than max_lifetime_minutes (default 60, round 6f); revocation = remove the user's app
  role / disable the account.
"""
from __future__ import annotations

import contextvars
import ipaddress
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import anyio
import jwt
from mcp.server.auth.provider import AccessToken

ROLE_ADMIN = "admin"      # round 5 (H-2): may read and stop other users' scans
ROLE_SCANNER = "scanner"
ROLE_VIEWER = "viewer"
# Granted only when scope AND role checks pass. AuthSettings.required_scopes names it, so
# the SDK answers a valid token that lacks the scope or role with 403 insufficient_scope
# (RFC 6750 section 3.1) instead of 401 (Sentinel L-3).
ACCESS_SCOPE = "zap-mcp:access"
# Round 6f (audit item MAU-05): 60 minutes, so removing a user's app role takes effect within
# one hour (tokens are not revoked before exp). Entra's default access token lives 60-90
# minutes; set the tenant's token lifetime (or CAE) to 60 minutes or less.
MAX_LIFETIME_DEFAULT = 60
ROLE_PREFIX = "zap-mcp-role:"
ALLOWED_ALGS = frozenset({"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256"})

# Per-request holder the edge middleware creates; the verifier writes the denial reason.
denial_reason: contextvars.ContextVar[dict | None] = contextvars.ContextVar(
    "zap_mcp_denial", default=None)


def _note(reason: str) -> None:
    holder = denial_reason.get()
    if holder is not None:
        holder["reason"] = reason


def _https_or_loopback(url: str, what: str) -> str:
    parts = urlsplit(url)
    host = parts.hostname or ""
    loopback = host == "localhost"
    try:
        loopback = loopback or ipaddress.ip_address(host).is_loopback
    except ValueError:
        pass
    if parts.scheme == "https" or (parts.scheme == "http" and loopback):
        return url
    raise ValueError(f"oauth {what} must be https (http only to loopback for testing): {url!r}")


@dataclass(frozen=True)
class OAuthSettings:
    issuer: str
    jwks_url: str
    audiences: tuple[str, ...]
    resource_server_url: str
    scanner_roles: tuple[str, ...] = ("ZapMcp.Scanner",)
    viewer_roles: tuple[str, ...] = ("ZapMcp.Viewer",)
    admin_roles: tuple[str, ...] = ("ZapMcp.Admin",)
    required_scopes: tuple[str, ...] = ()       # as they appear in the token's scp claim
    scopes_supported: tuple[str, ...] = ()      # as clients request them (api://.../Scan)
    role_claim: str = "roles"
    # Display name only (audit readability). Identity and scan ownership use oid@tid,
    # which users cannot change; e-mail is never used (Sentinel M-3).
    user_claims: tuple[str, ...] = ("preferred_username", "upn")
    tenant_id: str = ""
    algorithms: tuple[str, ...] = ("RS256",)
    leeway_seconds: int = 60
    max_lifetime_minutes: int = MAX_LIFETIME_DEFAULT
    extra: dict[str, Any] = field(default_factory=dict)

    @staticmethod
    def from_config(raw: dict) -> OAuthSettings:
        def tup(key, default=()):
            v = raw.get(key, default)
            return tuple([v] if isinstance(v, str) else v)
        issuer = _https_or_loopback(str(raw["issuer"]), "issuer")
        jwks = _https_or_loopback(str(raw["jwks_url"]), "jwks_url")
        resource = _https_or_loopback(str(raw["resource_server_url"]), "resource_server_url")
        audiences = tup("audience")
        if not audiences:
            raise ValueError("oauth.audience is required (Entra: the API app's client id "
                             "and/or Application ID URI).")
        algs = tup("algorithms", ("RS256",))
        bad = set(algs) - ALLOWED_ALGS
        if bad:
            raise ValueError(f"oauth.algorithms may only use asymmetric algorithms; got {bad}.")
        scanner, viewer = tup("scanner_roles", ("ZapMcp.Scanner",)), tup("viewer_roles",
                                                                         ("ZapMcp.Viewer",))
        if not scanner:
            raise ValueError("oauth.scanner_roles must not be empty.")
        tenant = str(raw.get("tenant_id") or "").strip()
        if not tenant:
            raise ValueError("oauth.tenant_id is required (tokens from other tenants must be "
                             "refused).")
        required = tup("required_scopes")
        if not required:
            raise ValueError("oauth.required_scopes is required (e.g. [\"Scan.Access\"]); "
                             "without it app-only tokens with a role would be accepted.")
        user_claims = tup("user_claims", OAuthSettings.user_claims)
        if "email" in user_claims:
            raise ValueError("oauth.user_claims must not include 'email' (user-influenced).")
        lifetime = int(raw.get("max_lifetime_minutes", MAX_LIFETIME_DEFAULT))
        if not 5 <= lifetime <= 1440:
            raise ValueError("oauth.max_lifetime_minutes must be between 5 and 1440.")
        return OAuthSettings(
            issuer=issuer, jwks_url=jwks, audiences=audiences, resource_server_url=resource,
            scanner_roles=scanner, viewer_roles=viewer,
            admin_roles=tup("admin_roles", ("ZapMcp.Admin",)),
            required_scopes=required, scopes_supported=tup("scopes_supported"),
            role_claim=str(raw.get("role_claim", "roles")),
            user_claims=user_claims, tenant_id=tenant, algorithms=algs,
            leeway_seconds=int(raw.get("leeway_seconds", 60)),
            max_lifetime_minutes=lifetime,
        )

    def metadata(self) -> dict:
        """RFC 9728 protected resource metadata."""
        doc: dict[str, Any] = {
            "resource": self.resource_server_url,
            "authorization_servers": [self.issuer],
            "bearer_methods_supported": ["header"],
            "resource_name": "zap-mcp",
        }
        if self.scopes_supported:
            doc["scopes_supported"] = list(self.scopes_supported)
        return doc


class JwtTokenVerifier:
    """mcp SDK TokenVerifier: validates IdP-issued JWT access tokens."""

    def __init__(self, settings: OAuthSettings, jwk_client: Any = None):
        self.s = settings
        self._jwks = jwk_client or jwt.PyJWKClient(settings.jwks_url, cache_keys=True,
                                                   lifespan=3600, timeout=10)

    async def verify_token(self, token: str) -> AccessToken | None:
        # JWKS fetches and RSA checks are blocking: keep them off the event loop.
        return await anyio.to_thread.run_sync(self.verify_sync, token)

    def verify_sync(self, token: str) -> AccessToken | None:
        s = self.s
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError:
            _note("malformed_token")
            return None
        if header.get("alg") not in s.algorithms:
            _note("algorithm_not_allowed")
            return None
        try:
            key = self._jwks.get_signing_key_from_jwt(token).key
        except jwt.PyJWKClientError:
            _note("unknown_signing_key")
            return None
        except jwt.PyJWTError:
            _note("malformed_token")
            return None
        try:
            claims = jwt.decode(
                token, key, algorithms=list(s.algorithms), audience=list(s.audiences),
                issuer=s.issuer, leeway=s.leeway_seconds,
                options={"require": ["exp", "iat", "nbf", "iss", "aud"],
                         "verify_signature": True, "verify_exp": True, "verify_nbf": True,
                         "verify_iat": True, "verify_aud": True, "verify_iss": True},
            )
        except jwt.ExpiredSignatureError:
            _note("token_expired")
            return None
        except jwt.ImmatureSignatureError:
            _note("token_not_yet_valid")
            return None
        except jwt.InvalidAudienceError:
            _note("wrong_audience")
            return None
        except jwt.InvalidIssuerError:
            _note("wrong_issuer")
            return None
        except jwt.MissingRequiredClaimError as exc:
            _note(f"missing_claim:{exc.claim}")
            return None
        except jwt.InvalidSignatureError:
            _note("bad_signature")
            return None
        except jwt.PyJWTError:
            _note("invalid_token")
            return None

        if int(claims["exp"]) - int(claims["iat"]) > s.max_lifetime_minutes * 60:
            _note("lifetime_too_long")
            return None
        if claims.get("tid") != s.tenant_id:
            _note("wrong_tenant")
            return None
        if str(claims.get("idtyp", "")).lower() == "app":
            _note("app_only_token")
            return None
        oid = str(claims.get("oid") or "")
        if not oid:
            _note("missing_claim:oid")
            return None
        owner = f"{oid}@{claims['tid']}"
        user = next((str(claims[c]) for c in s.user_claims if claims.get(c)), oid)
        client_id = str(claims.get("azp") or claims.get("appid") or claims.get("client_id")
                        or "unknown-client")
        scp = claims.get("scp", "")
        scopes = scp.split() if isinstance(scp, str) else [str(x) for x in scp or []]
        roles_raw = claims.get(s.role_claim, [])
        roles = [roles_raw] if isinstance(roles_raw, str) else [str(r) for r in roles_raw or []]
        role = None
        if any(r in s.admin_roles for r in roles):
            role = ROLE_ADMIN
        elif any(r in s.scanner_roles for r in roles):
            role = ROLE_SCANNER
        elif any(r in s.viewer_roles for r in roles):
            role = ROLE_VIEWER
        granted = list(scopes)
        if any(req not in scopes for req in s.required_scopes):
            _note("insufficient_scope:missing_scope")
        elif role is None:
            _note("insufficient_scope:no_zap_mcp_role")
        else:
            granted += [ACCESS_SCOPE, f"{ROLE_PREFIX}{role}"]
        return AccessToken(
            # A fixed placeholder, not a credential: the raw bearer token is never retained.
            token="[not-retained]",  # noqa: S106  # nosec B106
            client_id=client_id,
            scopes=granted,
            expires_at=int(claims["exp"]),
            subject=str(claims.get("sub", "")) or None,
            claims={"iss": claims.get("iss"), "oid": claims.get("oid"),
                    "tid": claims.get("tid"), "zap_mcp_user": user, "zap_mcp_owner": owner,
                    "zap_mcp_role": role if ACCESS_SCOPE in granted else None,
                    "roles": roles},
        )
