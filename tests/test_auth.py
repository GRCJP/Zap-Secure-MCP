import asyncio

from zap_mcp.auth import TokenAuth, hash_token


async def _ok_app(scope, receive, send):
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": b"ok"})


def _call(app, headers):
    scope = {"type": "http", "method": "POST", "path": "/mcp", "headers": headers}
    sent = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(msg):
        sent.append(msg)

    asyncio.run(app(scope, receive, send))
    return sent[0]["status"]


def _app():
    return TokenAuth(_ok_app, {"alice": hash_token("alice-secret-token")})


def test_missing_token_is_rejected():
    assert _call(_app(), []) == 401


def test_wrong_token_is_rejected():
    headers = [(b"authorization", b"Bearer nope")]
    assert _call(_app(), headers) == 401


def test_valid_token_passes_through():
    headers = [(b"authorization", b"Bearer alice-secret-token")]
    assert _call(_app(), headers) == 200


def test_non_bearer_scheme_is_rejected():
    headers = [(b"authorization", b"Basic YWxpY2U6eA==")]
    assert _call(_app(), headers) == 401


def test_lifespan_passes_through_without_auth():
    seen = []

    async def inner(scope, receive, send):
        seen.append(scope["type"])

    app = TokenAuth(inner, {"alice": hash_token("x")})
    asyncio.run(app({"type": "lifespan"}, None, None))
    assert seen == ["lifespan"]
