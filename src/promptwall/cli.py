"""Command line: new-key, serve, scan."""

from __future__ import annotations

import argparse
import hashlib
import secrets
import sys
from collections.abc import Sequence
from pathlib import Path

from .config import load_config
from .injection import score
from .privacy import Vault


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="promptwall", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("new-key", help="create a key for a team")
    serve = commands.add_parser("serve", help="start the gateway")
    serve.add_argument("config", type=Path)
    serve.add_argument("--port", type=int, default=8003)
    commands.add_parser("scan", help="show what would be hidden in the text on stdin")
    args = parser.parse_args(argv)
    if args.command == "new-key":
        key = f"pw-{secrets.token_urlsafe(32)}"
        print(f"key (shown once): {key}")
        print(f"key_sha256:       {hashlib.sha256(key.encode()).hexdigest()}")
        return 0
    if args.command == "scan":
        text = sys.stdin.read()
        risk, signals = score(text)
        print(Vault().hide(text), end="")
        print(f"injection score {risk} {signals}", file=sys.stderr)
        return 0
    try:
        config = load_config(args.config)
    except (OSError, ValueError) as error:
        print(f"promptwall: {error}", file=sys.stderr)
        return 2
    import uvicorn

    from .app import Gateway, create_app

    uvicorn.run(create_app(Gateway(config)), host="127.0.0.1", port=args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
