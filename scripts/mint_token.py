"""Mint a local development service token. Do not use this in production."""

from __future__ import annotations

import argparse
import os
import sys

from app.security.auth import AuthService
from app.security.crypto import CryptoService


def main() -> int:
    parser = argparse.ArgumentParser(description="Mint a local service token")
    parser.add_argument("--subject", required=True)
    parser.add_argument("--scope", action="append", required=True)
    parser.add_argument("--audience", default=os.environ.get("TOKEN_AUDIENCE", "zero-trust-agent-security"))
    parser.add_argument("--ttl", type=int, default=int(os.environ.get("TOKEN_TTL_SECONDS", "300")))
    args = parser.parse_args()

    key = os.environ.get("SERVICE_SIGNING_KEY", "").strip()
    if not key:
        print("SERVICE_SIGNING_KEY is required", file=sys.stderr)
        return 1

    auth = AuthService(
        crypto=CryptoService.from_secret_material(key),
        audience=args.audience,
        ttl_seconds=args.ttl,
    )
    print(auth.issue_token(subject=args.subject, scopes=args.scope))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
