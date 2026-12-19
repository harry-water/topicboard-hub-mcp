"""Minimal stdin/stdout <-> AF_UNIX socket relay invoked over SSH.

Runs as the SSH user who only has access to the Hub's Unix socket (e.g. via SocketGroup),
never to the DynamicUser-owned SQLite database or auth hash store.
"""
from __future__ import annotations

import argparse
import os
import socket
import sys
from pathlib import Path
from typing import List, Optional

MAX_REQUEST_BYTES = 16384
MAX_RESPONSE_BYTES = 524288
DEFAULT_SOCKET = "/run/topicboard-hub/hub.sock"


def relay_once(socket_path: str, payload: bytes, *, timeout: float = 5.0) -> bytes:
    if not payload or not payload.endswith(b"\n") or len(payload) > MAX_REQUEST_BYTES:
        raise ValueError("invalid frame")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect(socket_path)
        sock.sendall(payload)
        with sock.makefile("rb") as fh:
            reply = fh.readline(MAX_RESPONSE_BYTES + 1)
    if not reply or len(reply) > MAX_RESPONSE_BYTES or not reply.endswith(b"\n"):
        raise ValueError("invalid response frame")
    return reply


def main(argv: Optional[List[str]] = None) -> None:
    parser = argparse.ArgumentParser(
        prog="topicboard-hub relay",
        description="Forward one newline-framed JSON request from stdin to the TopicBoard Hub Unix socket.",
        allow_abbrev=False,
    )
    parser.add_argument(
        "--socket",
        default=os.environ.get("TOPICBOARD_HUB_SOCKET", DEFAULT_SOCKET),
        help=f"Path to Hub AF_UNIX socket (default: {DEFAULT_SOCKET})",
    )
    parser.add_argument("--timeout", type=float, default=5.0, help="Socket timeout in seconds")
    args = parser.parse_args(argv)
    socket_path = str(Path(args.socket).expanduser())
    payload = sys.stdin.buffer.readline(MAX_REQUEST_BYTES + 1)
    try:
        reply = relay_once(socket_path, payload, timeout=args.timeout)
    except (ValueError, OSError):
        sys.exit(2)
    sys.stdout.buffer.write(reply)
    sys.stdout.buffer.flush()


if __name__ == "__main__":
    main()
