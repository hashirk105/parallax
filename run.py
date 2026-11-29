#!/usr/bin/env python3
"""Start Parallax: python run.py [--host 127.0.0.1] [--port 8765] [--no-browser]"""
from __future__ import annotations

import argparse
import sys
import threading
import webbrowser

if sys.version_info < (3, 10):
    sys.exit("Parallax requires Python 3.10+")


def main() -> None:
    ap = argparse.ArgumentParser(description="Parallax")
    ap.add_argument("--host", default="127.0.0.1", help="Bind address (default 127.0.0.1 — keep it local)")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--no-browser", action="store_true")
    args = ap.parse_args()
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print("WARNING: binding to a non-loopback address exposes stored API keys' usage to the network. "
              "Set OSINTWB_ALLOWED_HOSTS and put authentication in front of it.", file=sys.stderr)
    import uvicorn

    url = f"http://{'127.0.0.1' if args.host in ('0.0.0.0', '::') else args.host}:{args.port}/"
    if not args.no_browser:
        threading.Timer(1.2, lambda: webbrowser.open(url)).start()
    print(f"Parallax running at {url}")
    uvicorn.run("osintwb.app:app", host=args.host, port=args.port, log_level="info")


if __name__ == "__main__":
    main()
