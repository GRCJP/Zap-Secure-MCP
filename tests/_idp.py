"""Local test IdP for unit tests: RSA keys, JWKS, token minting (no network)."""
import time

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

ISSUER = "https://login.microsoftonline.com/test-tenant/v2.0"
AUDIENCE = "api://zap-mcp-test"
RESOURCE = "http://127.0.0.1:8765/mcp"
TENANT = "test-tenant"


class Key:
    def __init__(self, kid="k1"):
        self.kid = kid
        self.private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.public = self.private.public_key()


class FakeJwks:
    """Stands in for PyJWKClient: resolves the kid in the token header."""

    def __init__(self, *keys):
        self.keys = {k.kid: k for k in keys}

    def get_signing_key_from_jwt(self, token):
        kid = jwt.get_unverified_header(token).get("kid")
        if kid not in self.keys:
            raise jwt.PyJWKClientError("Unable to find a signing key that matches")

        class _K:
            key = self.keys[kid].public
        return _K()


def mint(key, *, roles=("ZapMcp.Scanner",), aud=AUDIENCE, iss=ISSUER, exp_in=3600,
         nbf_in=0, scp="Scan.Access", user="alice@agency.example", tid=TENANT, extra=None,
         alg="RS256", drop=()):
    now = int(time.time())
    claims = {"iss": iss, "aud": aud, "iat": now, "nbf": now + nbf_in, "exp": now + exp_in,
              "sub": f"sub-{user}", "oid": f"oid-{user}", "tid": tid,
              "preferred_username": user, "azp": "client-app", "scp": scp,
              "roles": list(roles)}
    claims.update(extra or {})
    for d in drop:
        claims.pop(d, None)
    return jwt.encode(claims, key.private, algorithm=alg, headers={"kid": key.kid})


OAUTH_RAW = {"issuer": ISSUER, "jwks_url": "https://login.microsoftonline.com/x/keys",
             "audience": [AUDIENCE], "resource_server_url": RESOURCE, "tenant_id": TENANT,
             "required_scopes": ["Scan.Access"],
             "scopes_supported": ["api://zap-mcp-test/Scan.Access"]}
