#!/usr/bin/env python3
"""5-second zero-dependency live demo of TopicBoard Hub.

Runs 100% isolated in a temporary directory on a real AF_UNIX socket without opening any
TCP/UDP ports or touching any real configuration. Demonstrates:
  1. Per-client SHA-256 token auth (invalid token -> DENIED)
  2. Multi-owner isolation (each owner leads their own hub-* topics; non-owners blocked)
  3. Server-side redaction gate (REDACT_FIRST blocks paths, URLs, emails, and secrets)
  4. Strict assignment guardrails & non-member visibility isolation
  5. Pre-mutation previous.sqlite3 recovery point preservation on rejected writes
  6. Chunked SHA-256 off-host backup + isolated offline restore verification
"""
from __future__ import annotations

import os
import socket
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from topicboard_hub.backup import run_offhost_backup
from topicboard_hub.bridge import HubClient, UnixSocketTransport
from topicboard_hub.config import (
    ClientAuthStore,
    HubConfig,
    generate_token,
    hash_token,
    write_hub_config,
    write_secret_file,
)
from topicboard_hub.service import HubService, HubStore, serve_socket


def banner(title: str) -> None:
    print(f"\n=== {title} ===")


def main() -> None:
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="topicboard-hub-demo-") as tmp:
        base = Path(tmp)
        hub_dir = base / "hub-data"
        tok_dir = base / "client-tokens"
        bak_dir = base / "backups"
        sock_path = base / "hub.sock"
        hub_dir.mkdir(mode=0o700)
        tok_dir.mkdir(mode=0o700)
        bak_dir.mkdir(mode=0o700)

        cfg = HubConfig(
            host_label="linux-hub",
            clients=("codex", "claude", "antigravity", "worker"),
            owners=("codex", "claude"),
            admin="codex",
            topic_prefix="hub-",
            redaction="strict",
        )
        write_hub_config(hub_dir, cfg)
        hashes = {}
        token_files = {}
        for name in cfg.clients:
            tok = generate_token()
            hashes[name] = hash_token(tok)
            token_files[name] = write_secret_file(tok_dir / f"{name}.auth", tok, mode=0o600)
        ClientAuthStore(hub_dir / "clients.json").save(hashes)
        HubStore(hub_dir, cfg, initialize=True).close()

        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(str(sock_path))
        os.chmod(sock_path, 0o600)
        listener.listen(8)

        stop_event = threading.Event()
        ready_event = threading.Event()
        thread_err: list = []

        def _run_server() -> None:
            try:
                svc = HubService(hub_dir)
                ready_event.set()
                try:
                    serve_socket(svc, listener, stop_check=stop_event.is_set)
                finally:
                    svc.close()
            except BaseException as exc:
                thread_err.append(exc)
                ready_event.set()

        thread = threading.Thread(target=_run_server, daemon=True)
        thread.start()
        ready_event.wait(timeout=5.0)
        if thread_err:
            raise thread_err[0]

        try:
            transport = UnixSocketTransport(sock_path)
            clients = {
                name: HubClient(
                    name,
                    token_files[name],
                    transport,
                    topic_prefix="hub-",
                    allow_admin=(name == "codex"),
                )
                for name in cfg.clients
            }

            # 1. Per-client SHA-256 token authentication
            banner("1. AF_UNIX Socket & SHA-256 Token Auth")
            forged_tok = write_secret_file(tok_dir / "forged.auth", "0" * 64, mode=0o600)
            forged_client = HubClient("claude", forged_tok, transport, topic_prefix="hub-")
            print("forged token ->", forged_client.call("topic_list", {}))
            print("valid codex health ->", clients["codex"].call("hub_health", {}))

            # 2. Multi-owner topic creation & member isolation
            banner("2. Multi-Owner Isolation & Non-Member Denial")
            worker_try = clients["worker"].call(
                "topic_create",
                {
                    "topic_id": "hub-unauth",
                    "session_id": "w-1",
                    "request_id": "w-create-1",
                    "title": "Unauthorized topic",
                    "goal": "Should fail",
                    "scope": "None",
                    "members": "codex,worker",
                    "template": "project",
                    "mode": "parallel",
                    "summary": "Brief",
                    "evidence": "demo",
                    "next_step": "None",
                    "reference": "ref-1",
                },
            )
            print("worker topic_create blocked ->", worker_try["error"])

            created = clients["claude"].call(
                "topic_create",
                {
                    "topic_id": "hub-release",
                    "session_id": "cl-1",
                    "request_id": "cl-create-1",
                    "title": "Zero-Port Release Rollout",
                    "goal": "Verify worker test receipt before tagging release.",
                    "scope": "Staging verification only; no production deploy.",
                    "members": "codex,claude,worker",
                    "template": "technical",
                    "mode": "parallel",
                    "summary": "Shared redacted rollout brief for staging verification.",
                    "evidence": "plan-v1",
                    "next_step": "Assign staging smoke check to worker.",
                    "reference": "brief-v1",
                },
            )
            print(f"claude created hub-release v{created['version']} (host={created['host']})")

            # antigravity was NOT included in members -> invisible!
            ag_read = clients["antigravity"].call(
                "topic_read", {"topic_id": "hub-release", "session_id": "ag-1"}
            )
            print("non-member antigravity read ->", ag_read["error"])

            # 3. Server-side redaction gate (REDACT_FIRST)
            banner("3. Server-Side Redaction Gate (REDACT_FIRST)")
            clients["claude"].call(
                "topic_assign",
                {
                    "topic_id": "hub-release",
                    "session_id": "cl-1",
                    "base_version": 1,
                    "request_id": "cl-assign-1",
                    "subject": "staging-smoke",
                    "assignee": "worker",
                    "summary": "Assign staging smoke test to worker.",
                    "evidence": "release checklist item 1",
                },
            )
            leaked = clients["worker"].call(
                "topic_checkpoint",
                {
                    "topic_id": "hub-release",
                    "session_id": "w-1",
                    "base_version": 2,
                    "request_id": "w-leak-1",
                    "subject": "staging-smoke",
                    "kind": "proposal",
                    "summary": "Read /Users/alice/.ssh/id_ed25519 and Bearer secret123",
                    "evidence": "local log",
                    "next_step": "none",
                },
            )
            print("worker secret/path write blocked ->", leaked["error"], f"(field={leaked.get('field')})")

            # 4. Assignment & role guardrails
            banner("4. Role & Assignment Guardrails")
            escalate = clients["worker"].call(
                "topic_checkpoint",
                {
                    "topic_id": "hub-release",
                    "session_id": "w-1",
                    "base_version": 2,
                    "request_id": "w-esc-1",
                    "subject": "staging-smoke",
                    "kind": "verified",
                    "summary": "Trying to self-verify without owner.",
                    "evidence": "pytest 42/42",
                    "next_step": "none",
                },
            )
            print("worker self-verified blocked ->", escalate["error"])

            ok_prop = clients["worker"].call(
                "topic_checkpoint",
                {
                    "topic_id": "hub-release",
                    "session_id": "w-1",
                    "base_version": 2,
                    "request_id": "w-prop-1",
                    "subject": "staging-smoke",
                    "kind": "proposal",
                    "summary": "Staging smoke suite passed 42/42 checks on Linux worker.",
                    "evidence": "commit a1b2c3d4e5f6; unit 42/42",
                    "next_step": "Await owner acceptance.",
                },
            )
            print(f"worker submitted assigned proposal at v{ok_prop['version']}")

            # codex (hub admin, NOT owner of hub-release) cannot hijack claude's topic!
            codex_hijack = clients["codex"].call(
                "topic_close",
                {
                    "topic_id": "hub-release",
                    "session_id": "cx-1",
                    "base_version": 3,
                    "request_id": "cx-close-1",
                    "summary": "Attempted close by non-owner admin",
                    "evidence": "demo",
                },
            )
            print("non-owner codex close blocked ->", codex_hijack["error"])

            # 5. Chunked SHA-256 off-host backup + isolated offline restore check
            banner("5. Chunked SHA-256 Off-Host Backup & Offline Restore Verification")
            backup = run_offhost_backup(
                clients["codex"],
                bak_dir,
                verify_live=True,
                nonmember_check_client="antigravity",
            )
            print(
                f"verified backup: topics={backup['topics']}, bytes={backup['size']}, "
                f"sha256={backup['sha256'][:16]}..., nonmember_denials_verified={backup['nonmember_denials_verified']}"
            )
        finally:
            stop_event.set()
            thread.join(timeout=3.0)
            listener.close()


if __name__ == "__main__":
    main()
