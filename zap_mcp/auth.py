"""LEGACY per-user static bearer tokens for the HTTP transport.

Round 4: OAuth (zap_mcp.oauth) is the server-mode authentication. Static tokens are
kept only behind the explicit config flag legacy_static_tokens: true, which is refused
unless the server binds to loopback (a single-user test setup). Tokens are stored only
as SHA-256 hashes in the config file. They do not expire; rotate them by editing the
config and restarting.
"""
from __future__ import annotations

import hashlib
import hmac
import logging
import re

from .audit import audit_log, emit  # noqa: F401 - audit_log re-exported for callers

# ASGI scope key the middleware sets; tools read it for per-call attribution.
USER_SCOPE_KEY = "zap_mcp.user"

_HASH_RE = re.compile(r"^[0-9a-f]{64}$")


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def validate_token_hashes(user_token_hashes: dict[str, str]) -> dict[str, str]:
    cleaned = {}
    for user, digest in user_token_hashes.items():
        if not isinstance(user, str) or not re.fullmatch(r"[A-Za-z0-9._@-]{1,64}", user):
            raise ValueError(f"Invalid user name in user_token_hashes: {user!r}")
        digest = digest.strip().lower() if isinstance(digest, str) else ""
        if not _HASH_RE.match(digest):
            raise ValueError(f"Token hash for {user!r} is not a 64-character SHA-256 hex digest.")
        cleaned[user] = digest
    return cleaned


class TokenAuth:
    """Pure ASGI middleware. Only lifespan passes through without a token."""

    def __init__(self, app, user_token_hashes: dict[str, str]):
        self.app = app
        self._hashes = validate_token_hashes(user_token_hashes)

    def _match(self, token: str) -> str | None:
        if not token:
            return None
        digest = hash_token(token).encode("ascii")
        found = None
        for user, expected in self._hashes.items():
            # Compare against every entry so timing does not depend on which user matched.
            if hmac.compare_digest(digest, expected.encode("ascii")) and found is None:
                found = user
        return found

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            return await self.app(scope, receive, send)
        if scope["type"] != "http":
            # Fail closed for websocket or any future scope type.
            emit({"event": "scope_denied", "type": str(scope.get("type"))}, logging.WARNING)
            if scope["type"] == "websocket":
                await send({"type": "websocket.close", "code": 1008})
            return

        auth = ""
        for name, value in scope.get("headers", []):
            if name.lower() == b"authorization":
                auth = value.decode("latin-1")
        scheme, _, token = auth.partition(" ")
        user = self._match(token.strip()) if scheme.lower() == "bearer" else None
        client = scope.get("client") or ("", 0)

        if user is None:
            emit({"event": "auth_denied", "auth": "legacy_static_token",
                  "path": scope.get("path"), "client": client[0]}, logging.WARNING)
            await send({
                "type": "http.response.start", "status": 401,
                "headers": [(b"content-type", b"application/json"),
                            (b"www-authenticate", b"Bearer")],
            })
            await send({"type": "http.response.body", "body": b'{"error":"unauthorized"}'})
            return

        scope[USER_SCOPE_KEY] = user
        emit({"event": "request", "auth": "legacy_static_token", "user": user,
              "client": client[0], "method": scope.get("method"), "path": scope.get("path")})
        return await self.app(scope, receive, send)
