"""Minimal stdin/stdout <-> AF_UNIX socket relay invoked over SSH.

Runs as the SSH user (ideally restricted via authorized_keys `restrict,command=...`) who
only has access to the Hub's Unix socket via SocketGroup, never to the DynamicUser-owned
SQLite database or auth hash store.
"""
from __future__ import annotations

import argparse
import errno
import os
import socket
import sys
from pathlib import Path
from typing import List, Optional

MAX_REQUEST_BYTES = 16384
MAX_RESPONSE_BYTES = 524288
DEFAULT_SOCKET = "/run/topicboard-hub/hub.sock"


def classify_relay_oserror(exc: OSError) -> str:
    if isinstance(exc, socket.timeout):
        return "RELAY_SOCKET_TIMEOUT"
    if isinstance(exc, FileNotFoundError) or exc.errno == errno.ENOENT:
        return "RELAY_SOCKET_MISSING"
    if isinstance(exc, PermissionError) or exc.errno in (errno.EACCES, errno.EPERM):
        return "RELAY_SOCKET_PERMISSION"
    if isinstance(exc, ConnectionRefusedError) or exc.errno == errno.ECONNREFUSED:
        return "RELAY_SOCKET_REFUSED"
    return f"RELAY_IO_{exc.errno or 0}"


def relay_once(socket_path: str, payload: bytes, *, timeout: float = 10.0) -> bytes:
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
    parser.add_argument("--timeout", type=float, default=10.0, help="Socket timeout in seconds")
    args = parser.parse_args(argv)
    socket_path = str(Path(args.socket).expanduser())
    payload = sys.stdin.buffer.readline(MAX_REQUEST_BYTES + 1)
    try:
        reply = relay_once(socket_path, payload, timeout=args.timeout)
    except ValueError:
        print("RELAY_BAD_FRAME", file=sys.stderr)
        sys.exit(2)
    except OSError as exc:
        print(f"{classify_relay_oserror(exc)} socket={socket_path}", file=sys.stderr)
        sys.exit(2)
    sys.stdout.buffer.write(reply)
    sys.stdout.buffer.flush()


if __name__ == "__main__":
    main()
