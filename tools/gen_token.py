"""Create a per-user token. Give the token to the user once; put only the hash in config.json.

Usage: python tools/gen_token.py <username>
"""
import secrets
import sys

from zap_mcp.auth import hash_token


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("usage: gen_token.py <username>")
    user = sys.argv[1]
    token = secrets.token_urlsafe(32)
    print(f"Token for {user} (give to user once, do not store): {token}")
    print(f'Add to config.json user_token_hashes: "{user}": "{hash_token(token)}"')


if __name__ == "__main__":
    main()
