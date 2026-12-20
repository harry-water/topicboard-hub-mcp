"""Comprehensive unit and end-to-end test suite for TopicBoard Hub."""
from __future__ import annotations

import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from topicboard_hub import backup as backup_mod
from topicboard_hub import cli as cli_mod
from topicboard_hub import service as service_mod
from topicboard_hub.bridge import (
    DualRouter,
    HubClient,
    SSHTransport,
    UnixSocketTransport,
    classify_ssh_error,
    serve_mcp,
)
from topicboard_hub.config import (
    ClientAuthStore,
    HubConfig,
    generate_token,
    hash_token,
    write_hub_config,
    write_secret_file,
)
from topicboard_hub.policy import Problem, sha256_file
from topicboard_hub.relay import classify_relay_oserror, relay_once
from topicboard_hub.service import HubService, HubStore, serve_socket
from topicboard_hub.storage import Store
from topicboard_hub.systemd import SystemdSpec, render_authorized_keys_line, render_units


def _make_hub(
    base: Path,
    *,
    clients=("codex", "claude", "antigravity", "worker"),
    owners=("codex", "claude"),
    admin="codex",
    topic_prefix="hub-",
    redaction="strict",
):
    hub_dir = base / "hub-data"
    tok_dir = base / "tokens"
    hub_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    tok_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    cfg = HubConfig(
        host_label="test-hub",
        clients=tuple(clients),
        owners=tuple(owners),
        admin=admin,
        topic_prefix=topic_prefix,
        redaction=redaction,
    )
    write_hub_config(hub_dir, cfg)
    hashes = {}
    tokens = {}
    token_files = {}
    for c in cfg.clients:
        tok = generate_token()
        tokens[c] = tok
        hashes[c] = hash_token(tok)
        token_files[c] = write_secret_file(tok_dir / f"{c}.auth", tok, mode=0o600)
    ClientAuthStore(hub_dir / "clients.json").save(hashes)
    HubStore(hub_dir, cfg, initialize=True).close()
    svc = HubService(hub_dir)
    return hub_dir, tok_dir, svc, tokens, token_files


class HubCoreTests(unittest.TestCase):
    def setUp(self) -> None:
        os.umask(0o077)
        self.tmp = Path(tempfile.mkdtemp(prefix="tbh-test-"))
        os.chmod(self.tmp, 0o700)
        self.hub_dir, self.tok_dir, self.svc, self.tokens, self.token_files = _make_hub(self.tmp)

    def tearDown(self) -> None:
        self.svc.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def req(self, client: str, tool: str, args: dict) -> dict:
        try:
            return self.svc.handle_request({"auth": self.tokens[client], "tool": tool, "args": args})
        except Problem as exc:
            return exc.body

    def _create_sample(self, owner: str = "claude", tid: str = "hub-alpha", members: str = "codex,claude,worker") -> dict:
        return self.req(
            owner,
            "topic_create",
            {
                "topic_id": tid,
                "session_id": f"{owner}-s1",
                "request_id": f"{owner}-create-{tid}",
                "title": "Alpha Rollout",
                "goal": "Coordinate cross-host smoke checks.",
                "scope": "Staging verification only.",
                "members": members,
                "template": "project",
                "mode": "parallel",
                "summary": "Approved redacted brief for staging checks.",
                "evidence": "plan-v1",
                "next_step": "Assign worker smoke task.",
                "reference": "brief-v1",
            },
        )

    def test_01_auth_and_envelope_validation(self) -> None:
        for bad_tok in ("", "short", "A" * 64, "0" * 64, 12345):
            with self.assertRaises(Problem) as ctx:
                self.svc.handle_request({"auth": bad_tok, "tool": "topic_list", "args": {}})
            self.assertEqual(ctx.exception.body["error"], "DENIED")

        with self.assertRaises(Problem) as ctx:
            self.svc.handle_request({"auth": self.tokens["codex"], "tool": "topic_list"})
        self.assertEqual(ctx.exception.body["error"], "BAD_REQUEST")

        h = self.req("codex", "hub_health", {})
        self.assertTrue(h["ok"])
        self.assertEqual(h["host"], "test-hub")
        self.assertEqual(h["admin"], "codex")

    def test_02_multi_owner_rbac_isolation_and_replay(self) -> None:
        # Non-owner blocked from creating topics
        bad = self._create_sample(owner="worker", tid="hub-bad", members="codex,worker")
        self.assertFalse(bad["ok"])
        self.assertEqual(bad["error"], "OWNER_ONLY")

        # Missing admin in members rejected
        no_admin = self._create_sample(owner="claude", tid="hub-noadmin", members="claude,worker")
        self.assertFalse(no_admin["ok"])
        self.assertEqual(no_admin["error"], "BAD_MEMBERS")

        # Missing creator in members rejected
        no_self = self._create_sample(owner="claude", tid="hub-noself", members="codex,worker")
        self.assertFalse(no_self["ok"])
        self.assertEqual(no_self["error"], "BAD_MEMBERS")

        # Prefix mismatch rejected
        bad_prefix = self._create_sample(owner="claude", tid="local-topic", members="codex,claude")
        self.assertFalse(bad_prefix["ok"])
        self.assertEqual(bad_prefix["error"], "NOT_FOUND")

        # Valid creation by claude (second owner)
        created = self._create_sample(owner="claude", tid="hub-alpha", members="codex,claude,worker")
        self.assertTrue(created["ok"])
        self.assertEqual(created["version"], 1)
        self.assertFalse(created["replayed"])

        # Exact replay returns replayed=True
        replayed = self._create_sample(owner="claude", tid="hub-alpha", members="codex,claude,worker")
        self.assertTrue(replayed["ok"])
        self.assertTrue(replayed["replayed"])

        # Cross-owner replay spoof by codex rejected
        spoof = self.req(
            "codex",
            "topic_create",
            {
                "topic_id": "hub-alpha",
                "session_id": "claude-s1",
                "request_id": "claude-create-hub-alpha",
                "title": "Alpha Rollout",
                "goal": "Coordinate cross-host smoke checks.",
                "scope": "Staging verification only.",
                "members": "codex,claude,worker",
                "template": "project",
                "mode": "parallel",
                "summary": "Approved redacted brief for staging checks.",
                "evidence": "plan-v1",
                "next_step": "Assign worker smoke task.",
                "reference": "brief-v1",
            },
        )
        self.assertFalse(spoof["ok"])
        self.assertEqual(spoof["error"], "ALREADY_EXISTS")

        # Non-member antigravity cannot see or read hub-alpha
        ag_list = self.req("antigravity", "topic_list", {})
        self.assertEqual(ag_list["topics"], [])
        ag_read = self.req("antigravity", "topic_read", {"topic_id": "hub-alpha", "session_id": "ag-1"})
        self.assertEqual(ag_read["error"], "NOT_FOUND")

        # Full read includes members and brief_sha256
        cl_read = self.req("claude", "topic_read", {"topic_id": "hub-alpha", "session_id": "cl-1"})
        self.assertTrue(cl_read["ok"])
        self.assertEqual(cl_read["members"], ["claude", "codex", "worker"])
        self.assertEqual(len(cl_read["brief_sha256"]), 64)

        # Codex (admin, NOT owner of hub-alpha) cannot assign or close claude's topic
        cx_assign = self.req(
            "codex",
            "topic_assign",
            {
                "topic_id": "hub-alpha",
                "session_id": "cx-1",
                "base_version": 1,
                "request_id": "cx-a1",
                "subject": "smoke",
                "assignee": "worker",
                "summary": "Trying to assign on another owner's topic",
                "evidence": "test",
            },
        )
        self.assertEqual(cx_assign["error"], "OWNER_ONLY")

        # Worker cannot post before assignment
        w_early = self.req(
            "worker",
            "topic_checkpoint",
            {
                "topic_id": "hub-alpha",
                "session_id": "w-1",
                "base_version": 1,
                "request_id": "w-early",
                "subject": "smoke",
                "kind": "proposal",
                "summary": "Unassigned write",
                "evidence": "test",
                "next_step": "none",
            },
        )
        self.assertEqual(w_early["error"], "NOT_ASSIGNED")

        # Claude assigns smoke -> worker (v2)
        a1 = self.req(
            "claude",
            "topic_assign",
            {
                "topic_id": "hub-alpha",
                "session_id": "cl-1",
                "base_version": 1,
                "request_id": "cl-a1",
                "subject": "smoke",
                "assignee": "worker",
                "summary": "Assign smoke check to worker.",
                "evidence": "plan-v1",
            },
        )
        self.assertTrue(a1["ok"])
        self.assertEqual(a1["version"], 2)

        # Owner cannot overwrite subject assigned to worker (ASSIGNED_ELSEWHERE)
        cl_steal = self.req(
            "claude",
            "topic_checkpoint",
            {
                "topic_id": "hub-alpha",
                "session_id": "cl-1",
                "base_version": 2,
                "request_id": "cl-steal",
                "subject": "smoke",
                "kind": "verified",
                "summary": "Owner trying to overwrite active assignment",
                "evidence": "test",
                "next_step": "none",
            },
        )
        self.assertEqual(cl_steal["error"], "ASSIGNED_ELSEWHERE")

        # Worker cannot post verified or attach reference
        w_ver = self.req(
            "worker",
            "topic_checkpoint",
            {
                "topic_id": "hub-alpha",
                "session_id": "w-1",
                "base_version": 2,
                "request_id": "w-ver",
                "subject": "smoke",
                "kind": "verified",
                "summary": "Self verified",
                "evidence": "test",
                "next_step": "none",
            },
        )
        self.assertEqual(w_ver["error"], "REVIEW_ONLY")

        w_ref = self.req(
            "worker",
            "topic_checkpoint",
            {
                "topic_id": "hub-alpha",
                "session_id": "w-1",
                "base_version": 2,
                "request_id": "w-ref",
                "subject": "smoke",
                "kind": "proposal",
                "summary": "With reference",
                "evidence": "test",
                "next_step": "none",
                "reference": "r1",
            },
        )
        self.assertEqual(w_ref["error"], "OWNER_ONLY")

        # Worker submits valid proposal (v3)
        w_prop_args = {
            "topic_id": "hub-alpha",
            "session_id": "w-1",
            "base_version": 2,
            "request_id": "w-prop-1",
            "subject": "smoke",
            "kind": "proposal",
            "summary": "Smoke checks passed 15/15.",
            "evidence": "commit 1234567890ab",
            "next_step": "Await owner sign-off.",
        }
        w_ok = self.req("worker", "topic_checkpoint", w_prop_args)
        self.assertTrue(w_ok["ok"])
        self.assertEqual(w_ok["version"], 3)

        # Owner releases assignment (v4), verifies with pinned reference (v5), tries to mutate ref (PINNED_REFERENCE)
        rel = self.req(
            "claude",
            "topic_assign",
            {
                "topic_id": "hub-alpha",
                "session_id": "cl-1",
                "base_version": 3,
                "request_id": "cl-rel-1",
                "subject": "smoke",
                "assignee": "release",
                "summary": "Accepted worker proposal and released assignment.",
                "evidence": "v3",
            },
        )
        self.assertEqual(rel["version"], 4)

        # Even AFTER assignment release, exact worker replay still returns replayed=True!
        w_replay = self.req("worker", "topic_checkpoint", w_prop_args)
        self.assertTrue(w_replay["ok"])
        self.assertTrue(w_replay["replayed"])
        self.assertEqual(w_replay["version"], 3)

        # Re-assigning the same subject ID 'smoke' requires a fresh subject ID
        reassign = self.req(
            "claude",
            "topic_assign",
            {
                "topic_id": "hub-alpha",
                "session_id": "cl-1",
                "base_version": 4,
                "request_id": "cl-a2",
                "subject": "smoke",
                "assignee": "codex",
                "summary": "Reuse old subject",
                "evidence": "test",
            },
        )
        self.assertEqual(reassign["error"], "NEW_ASSIGNMENT_ID_REQUIRED")

        # Owner pins reference on 'smoke' (v5) and cannot change it later (PINNED_REFERENCE)
        v5 = self.req(
            "claude",
            "topic_checkpoint",
            {
                "topic_id": "hub-alpha",
                "session_id": "cl-1",
                "base_version": 4,
                "request_id": "cl-v5",
                "subject": "smoke",
                "kind": "verified",
                "summary": "Verified smoke run.",
                "evidence": "v3 receipt",
                "next_step": "Close topic.",
                "reference": "smoke-v1",
            },
        )
        self.assertEqual(v5["version"], 5)

        bad_ref = self.req(
            "claude",
            "topic_checkpoint",
            {
                "topic_id": "hub-alpha",
                "session_id": "cl-1",
                "base_version": 5,
                "request_id": "cl-v6-badref",
                "subject": "smoke",
                "kind": "verified",
                "summary": "Verified smoke run.",
                "evidence": "v5",
                "next_step": "Close.",
                "reference": "smoke-v2",
            },
        )
        self.assertEqual(bad_ref["error"], "PINNED_REFERENCE")

        # Owner closing topic cannot mutate pinned 'topic' reference (brief-v1 -> brief-v2)
        bad_close_ref = self.req(
            "claude",
            "topic_close",
            {
                "topic_id": "hub-alpha",
                "session_id": "cl-1",
                "base_version": 5,
                "request_id": "cl-close-badref",
                "summary": "Attempt to alter brief ref on close.",
                "evidence": "v5",
                "reference": "brief-v2",
            },
        )
        self.assertEqual(bad_close_ref["error"], "PINNED_REFERENCE")

        # Owner closes topic (v6); post-close write rejected
        closed = self.req(
            "claude",
            "topic_close",
            {
                "topic_id": "hub-alpha",
                "session_id": "cl-1",
                "base_version": 5,
                "request_id": "cl-close",
                "summary": "Staging smoke verified and closed.",
                "evidence": "v5",
            },
        )
        self.assertEqual(closed["version"], 6)
        post = self.req(
            "claude",
            "topic_checkpoint",
            {
                "topic_id": "hub-alpha",
                "session_id": "cl-1",
                "base_version": 6,
                "request_id": "cl-post",
                "subject": "late",
                "kind": "progress",
                "summary": "Late update",
                "evidence": "none",
                "next_step": "none",
            },
        )
        self.assertEqual(post["error"], "CLOSED")

    def test_03_redaction_policies(self) -> None:
        self._create_sample(owner="codex", tid="hub-redact", members="codex,worker")
        for bad_text in (
            "Check /Users/alice/secret.txt",
            "Look at /home/bob/data",
            "Read /etc/shadow now",
            "Check ~/private-notes",
            r"Open C:\Users\alice\keys.pem",
            "Visit https://internal.example.com/admin",
            "Clone ssh://git@internal/repo.git",
            "Email alice@example.com for access",
            "-----BEGIN PRIVATE KEY-----",
            "Authorization: Bearer tok12345",
            "password=hunter2",
            "ghp_1234567890abcdefghijklmnop",
            "sk-proj-1234567890abcdefghijklmnop",
            "AKIAIOSFODNN7EXAMPLE",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456",
            "digest " + "a" * 48,
        ):
            res = self.req(
                "codex",
                "topic_checkpoint",
                {
                    "topic_id": "hub-redact",
                    "session_id": "cx-1",
                    "base_version": 1,
                    "request_id": "r-" + str(abs(hash(bad_text)) % 100000),
                    "subject": "sec",
                    "kind": "progress",
                    "summary": bad_text,
                    "evidence": "test",
                    "next_step": "none",
                },
            )
            self.assertFalse(res["ok"], f"Expected REDACT_FIRST for: {bad_text}")
            self.assertEqual(res["error"], "REDACT_FIRST")

        # Relaxed mode allows https:// URLs while still blocking /Users/ and secrets
        relaxed_base = self.tmp / "relaxed"
        _, _, rsvc, rtoks, _ = _make_hub(relaxed_base, redaction="relaxed")
        try:
            rsvc.handle_request(
                {
                    "auth": rtoks["codex"],
                    "tool": "topic_create",
                    "args": {
                        "topic_id": "hub-pr",
                        "session_id": "cx-1",
                        "request_id": "c1",
                        "title": "PR Review",
                        "goal": "Review PR",
                        "scope": "Repo only",
                        "members": "codex",
                        "template": "technical",
                        "mode": "parallel",
                        "summary": "See https://github.com/org/repo/pull/42",
                        "evidence": "pr-42",
                        "next_step": "Review",
                        "reference": "pr-42",
                    },
                }
            )
            with self.assertRaises(Problem) as ctx:
                rsvc.handle_request(
                    {
                        "auth": rtoks["codex"],
                        "tool": "topic_checkpoint",
                        "args": {
                            "topic_id": "hub-pr",
                            "session_id": "cx-1",
                            "base_version": 1,
                            "request_id": "c2",
                            "subject": "leak",
                            "kind": "progress",
                            "summary": "Path /Users/alice/private",
                            "evidence": "test",
                            "next_step": "none",
                        },
                    }
                )
            self.assertEqual(ctx.exception.body["error"], "REDACT_FIRST")
        finally:
            rsvc.close()

    def test_04_previous_recovery_point_preserved_on_reject_and_replay(self) -> None:
        self._create_sample(owner="codex", tid="hub-rec", members="codex,worker")
        prev_file = self.hub_dir / "previous.sqlite3"
        self.assertTrue(prev_file.is_file())
        snap_before_v2 = sha256_file(prev_file)

        # Commit v2 -> previous.sqlite3 updates to pre-v2 state
        v2_args = {
            "topic_id": "hub-rec",
            "session_id": "cx-1",
            "base_version": 1,
            "request_id": "cx-v2",
            "subject": "step1",
            "kind": "progress",
            "summary": "Step 1 complete.",
            "evidence": "ok",
            "next_step": "Step 2",
        }
        r2 = self.req("codex", "topic_checkpoint", v2_args)
        self.assertEqual(r2["version"], 2)
        snap_after_v2 = sha256_file(prev_file)
        self.assertNotEqual(snap_before_v2, snap_after_v2)

        # Rejected write (stale base_version=1) MUST NOT clobber previous.sqlite3 or call snapshot_db
        with mock.patch.object(service_mod, "snapshot_db", wraps=service_mod.snapshot_db) as spy:
            bad = self.req(
                "codex",
                "topic_checkpoint",
                {**v2_args, "request_id": "cx-stale"},
            )
            self.assertEqual(bad["error"], "VERSION_CONFLICT")
            self.assertEqual(spy.call_count, 0)
        self.assertEqual(sha256_file(prev_file), snap_after_v2)
        self.assertFalse((self.hub_dir / "previous.tmp").exists())

        # Exact replay MUST NOT clobber previous.sqlite3 or call snapshot_db
        with mock.patch.object(service_mod, "snapshot_db", wraps=service_mod.snapshot_db) as spy:
            rep = self.req("codex", "topic_checkpoint", v2_args)
            self.assertTrue(rep["replayed"])
            self.assertEqual(spy.call_count, 0)
        self.assertEqual(sha256_file(prev_file), snap_after_v2)
        self.assertFalse((self.hub_dir / "previous.tmp").exists())

        # Startup fails fast if clients.json is missing
        missing_auth = self.tmp / "missing-clients.json"
        with self.assertRaises(Problem) as ctx:
            HubService(self.hub_dir, auth_path=missing_auth)
        self.assertEqual(ctx.exception.body["error"], "NOT_INITIALIZED")


class SocketRelayMCPAndBackupTests(unittest.TestCase):
    def setUp(self) -> None:
        os.umask(0o077)
        self.tmp = Path(tempfile.mkdtemp(prefix="tbh-e2e-"))
        os.chmod(self.tmp, 0o700)
        self.hub_dir, self.tok_dir, init_svc, self.tokens, self.token_files = _make_hub(self.tmp)
        init_svc.close()
        self.sock_path = self.tmp / "hub.sock"
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(str(self.sock_path))
        os.chmod(self.sock_path, 0o600)
        self.listener.listen(8)
        self.stop_event = threading.Event()
        self.ready_event = threading.Event()
        self._thread_err: list = []

        def _run_server() -> None:
            try:
                svc = HubService(self.hub_dir)
                self.ready_event.set()
                try:
                    serve_socket(svc, self.listener, stop_check=self.stop_event.is_set)
                finally:
                    svc.close()
            except BaseException as exc:
                self._thread_err.append(exc)
                self.ready_event.set()

        self.thread = threading.Thread(target=_run_server, daemon=True)
        self.thread.start()
        self.ready_event.wait(timeout=5.0)
        if self._thread_err:
            raise self._thread_err[0]
        self.transport = UnixSocketTransport(self.sock_path)

    def tearDown(self) -> None:
        self.stop_event.set()
        self.thread.join(timeout=3.0)
        self.listener.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _client(self, name: str, *, allow_admin: bool = False) -> HubClient:
        return HubClient(
            name,
            self.token_files[name],
            self.transport,
            topic_prefix="hub-",
            allow_admin=allow_admin,
        )

    def test_01_relay_and_token_file_permission_guards(self) -> None:
        # Bad frame rejected by relay_once
        with self.assertRaises(ValueError):
            relay_once(str(self.sock_path), b"no-newline")

        # Machine-readable relay error classification
        self.assertEqual(classify_relay_oserror(FileNotFoundError("no sock")), "RELAY_SOCKET_MISSING")
        self.assertEqual(classify_relay_oserror(PermissionError("denied")), "RELAY_SOCKET_PERMISSION")
        self.assertEqual(classify_relay_oserror(ConnectionRefusedError("refused")), "RELAY_SOCKET_REFUSED")
        self.assertEqual(classify_relay_oserror(socket.timeout("slow")), "RELAY_SOCKET_TIMEOUT")
        self.assertEqual(classify_ssh_error("relay_socket_permission socket=/run/x"), "RELAY_SOCKET_PERMISSION")
        self.assertEqual(classify_ssh_error("relay_socket_missing socket=/run/x"), "RELAY_SOCKET_MISSING")

        # Human read-only board viewer (`topicboard-hub view`) over Unix socket (stdout + 0400 export)
        cx = self._client("codex")
        self.assertTrue(
            cx.call(
                "topic_create",
                {
                    "topic_id": "hub-view-test",
                    "session_id": "cx-1",
                    "request_id": "cx-view-1",
                    "title": "Human View Topic",
                    "goal": "Render board cleanly for humans.",
                    "scope": "Read-only test.",
                    "members": "codex,claude",
                    "template": "project",
                    "mode": "parallel",
                    "summary": "Brief for human view.",
                    "evidence": "unit-test",
                    "next_step": "Run view.",
                    "reference": "view-v1",
                },
            )["ok"]
        )
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            cli_mod.main(
                [
                    "view",
                    "--client",
                    "codex",
                    "--socket",
                    str(self.sock_path),
                    "--token-file",
                    str(self.token_files["codex"]),
                    "--log",
                ]
            )
        rendered_md = buf.getvalue()
        self.assertIn("Human View Topic", rendered_md)
        self.assertIn("Checkpoint Log", rendered_md)

        export_dir = self.tmp / "exported-view"
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            cli_mod.main(
                [
                    "view",
                    "--client",
                    "codex",
                    "--socket",
                    str(self.sock_path),
                    "--token-file",
                    str(self.token_files["codex"]),
                    "--out-dir",
                    str(export_dir),
                ]
            )
        exp_out = json.loads(buf.getvalue())
        self.assertTrue(exp_out["ok"])
        self.assertEqual(exp_out["exported"], 1)
        self.assertEqual(os.stat(export_dir / "INDEX.md").st_mode & 0o777, 0o400)
        self.assertEqual(os.stat(export_dir / "hub-view-test.md").st_mode & 0o777, 0o400)

        # Loose token permissions (0644) rejected by HubClient
        loose = self.tok_dir / "loose.auth"
        loose.write_text(self.tokens["codex"], encoding="utf-8")
        os.chmod(loose, 0o644)
        bad_client = HubClient("codex", loose, self.transport)
        res = bad_client.call("topic_list", {})
        self.assertEqual(res["error"], "CLIENT_CONFIG")

        # Symlink token rejected
        sym = self.tok_dir / "sym.auth"
        sym.symlink_to(self.token_files["codex"])
        sym_client = HubClient("codex", sym, self.transport)
        self.assertEqual(sym_client.call("topic_list", {})["error"], "CLIENT_CONFIG")

    def test_02_mcp_stdio_end_to_end_and_dual_router(self) -> None:
        # Prepare a local store for --dual mode
        local_data = self.tmp / "local-data"
        local_views = self.tmp / "local-views"
        local_store = Store(local_data, local_views, initialize=True)
        local_store.create(
            topic_id="local-notes",
            title="Local Notes",
            goal="Local only work.",
            scope="Local workspace.",
            template="project",
            mode="parallel",
            visibility="shared",
            owner="claude",
            summary="Local starter topic.",
            evidence="unit-test",
            next_step="Read.",
            members=("claude", "codex"),
        )
        local_store.flush()

        router = DualRouter(self._client("claude"), local_store, can_render=True)
        messages = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "topic_create",
                    "arguments": {
                        "topic_id": "hub-dual-1",
                        "session_id": "cl-1",
                        "request_id": "cl-c1",
                        "title": "Remote Dual Topic",
                        "goal": "Verify dual router.",
                        "scope": "Test only.",
                        "members": "codex,claude",
                        "template": "technical",
                        "mode": "parallel",
                        "summary": "Remote brief via MCP stdio.",
                        "evidence": "mcp-e2e",
                        "next_step": "List merged topics.",
                        "reference": "dual-v1",
                    },
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "topic_list", "arguments": {}},
            },
        ]
        stdin = io.BytesIO(b"".join((json.dumps(m) + "\n").encode("utf-8") for m in messages))
        stdout = io.BytesIO()
        try:
            serve_mcp(router, "claude", stdin, stdout, can_create=True)
        finally:
            local_store.close()

        lines = [json.loads(line) for line in stdout.getvalue().decode("utf-8").splitlines()]
        self.assertEqual(len(lines), 4)
        tool_names = [t["name"] for t in lines[1]["result"]["tools"]]
        self.assertIn("topic_create", tool_names)
        create_res = json.loads(lines[2]["result"]["content"][0]["text"])
        self.assertTrue(create_res["ok"])
        self.assertEqual(create_res["host"], "test-hub")

        list_res = json.loads(lines[3]["result"]["content"][0]["text"])
        self.assertTrue(list_res["ok"])
        by_id = {row["topic_id"]: row for row in list_res["topics"]}
        self.assertIn("local-notes", by_id)
        self.assertNotIn("host", by_id["local-notes"])
        self.assertIn("hub-dual-1", by_id)
        self.assertEqual(by_id["hub-dual-1"]["host"], "test-hub")

    def test_03_dual_router_collision_and_offline_degradation(self) -> None:
        local_store = Store(self.tmp / "ld2", self.tmp / "lv2", initialize=True)
        local_store.create(
            topic_id="hub-collision",
            title="Colliding Local Topic",
            goal="Trigger ROUTE_COLLISION.",
            scope="Test.",
            template="project",
            mode="parallel",
            visibility="shared",
            owner="claude",
            summary="Should trigger collision.",
            evidence="test",
            next_step="None",
            members=("claude",),
        )
        try:
            router = DualRouter(self._client("claude"), local_store)
            res = router.call("claude", "topic_list", {})
            self.assertEqual(res["error"], "ROUTE_COLLISION")
            # Direct read/write/create on colliding local topic MUST also return ROUTE_COLLISION
            direct_read = router.call("claude", "topic_read", {"topic_id": "hub-collision", "session_id": "s1"})
            self.assertEqual(direct_read["error"], "ROUTE_COLLISION")
            direct_create = router.call(
                "claude",
                "topic_create",
                {
                    "topic_id": "hub-collision",
                    "session_id": "s1",
                    "request_id": "c1",
                    "title": "t",
                    "goal": "g",
                    "scope": "s",
                    "members": "codex,claude",
                    "template": "project",
                    "mode": "parallel",
                    "summary": "b",
                    "evidence": "e",
                    "next_step": "n",
                    "reference": "r1",
                },
            )
            self.assertEqual(direct_create["error"], "ROUTE_COLLISION")
        finally:
            local_store.close()

        # Graceful offline degradation when Hub socket is unreachable
        local_ok = Store(self.tmp / "ld3", self.tmp / "lv3", initialize=True)
        local_ok.create(
            topic_id="local-only",
            title="Local Still Works",
            goal="Survive Hub outage.",
            scope="Local.",
            template="project",
            mode="parallel",
            visibility="shared",
            owner="claude",
            summary="Always available.",
            evidence="test",
            next_step="None",
            members=("claude",),
        )
        dead_hub = HubClient("claude", self.token_files["claude"], UnixSocketTransport(self.tmp / "missing.sock"))
        try:
            router = DualRouter(dead_hub, local_ok)
            res = router.call("claude", "topic_list", {})
            self.assertTrue(res["ok"])
            self.assertEqual(len(res["topics"]), 1)
            self.assertEqual(res["hub_status"], "HUB_UNAVAILABLE")
        finally:
            local_ok.close()

    def test_04_chunked_offhost_backup_and_tamper_detection(self) -> None:
        # Non-admin denied admin_snapshot
        cl = self._client("claude", allow_admin=True)
        self.assertEqual(cl.call("admin_snapshot", {"offset": 0, "digest": ""})["error"], "DENIED")

        # Create two topics (one owned by codex, one by claude; antigravity excluded from hub-cl)
        cx = self._client("codex", allow_admin=True)
        self.assertTrue(
            cl.call(
                "topic_create",
                {
                    "topic_id": "hub-cl",
                    "session_id": "cl-1",
                    "request_id": "cl-1",
                    "title": "Claude Topic",
                    "goal": "Backup multi-owner coverage.",
                    "scope": "Test.",
                    "members": "codex,claude",
                    "template": "project",
                    "mode": "parallel",
                    "summary": "Brief for claude topic.",
                    "evidence": "test",
                    "next_step": "Backup.",
                    "reference": "ref-1",
                },
            )["ok"]
        )
        self.assertTrue(
            cx.call(
                "topic_create",
                {
                    "topic_id": "hub-cx",
                    "session_id": "cx-1",
                    "request_id": "cx-1",
                    "title": "Codex Topic",
                    "goal": "Backup multi-owner coverage.",
                    "scope": "Test.",
                    "members": "codex,antigravity",
                    "template": "technical",
                    "mode": "parallel",
                    "summary": "Brief for codex topic.",
                    "evidence": "test",
                    "next_step": "Backup.",
                    "reference": "ref-2",
                },
            )["ok"]
        )

        # Force multi-chunk export (4096 bytes per chunk) to exercise chunked pagination & digest lock
        bak_root = self.tmp / "backups"
        with mock.patch.object(service_mod, "EXPORT_CHUNK_BYTES", 4096):
            res = backup_mod.run_offhost_backup(
                cx,
                bak_root,
                verify_live=True,
                nonmember_check_client="antigravity",
            )
        self.assertTrue(res["ok"])
        self.assertEqual(res["topics"], 2)
        self.assertIn("hub-cl", res["verified"])
        self.assertIn("hub-cx", res["verified"])
        out_dir = Path(res["path"])
        # Verify 0400 read-only artifact permissions
        self.assertEqual(os.stat(out_dir / "snapshot.sqlite3").st_mode & 0o777, 0o400)

        # Standalone offline verify works even on a read-only (0500) backup directory
        os.chmod(out_dir, 0o500)
        try:
            vreport = backup_mod.verify_backup_dir(
                out_dir, admin_client="codex", nonmember_check_client="antigravity"
            )
        finally:
            os.chmod(out_dir, 0o700)
        self.assertGreaterEqual(vreport["nonmember_denials_verified"], 1)
        verified = vreport["topics"]
        self.assertEqual(verified["hub-cl"]["owner"], "claude")
        self.assertEqual(verified["hub-cx"]["owner"], "codex")

        # Tampered snapshot is caught by SHA-256 verification
        tampered = self.tmp / "tampered"
        shutil.copytree(out_dir, tampered)
        snap = tampered / "snapshot.sqlite3"
        os.chmod(snap, 0o600)
        raw = bytearray(snap.read_bytes())
        raw[-1] ^= 0xFF
        snap.write_bytes(bytes(raw))
        with self.assertRaises(Problem) as ctx:
            backup_mod.verify_backup_dir(tampered)
        self.assertEqual(ctx.exception.body["error"], "BAD_BACKUP")


class SSHTransportAndCLITests(unittest.TestCase):
    def setUp(self) -> None:
        os.umask(0o077)
        self.tmp = Path(tempfile.mkdtemp(prefix="tbh-ssh-"))
        os.chmod(self.tmp, 0o700)
        self.tok = write_secret_file(self.tmp / "codex.auth", "a" * 64, mode=0o600)

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_01_ssh_fallback_only_on_preconnect_or_reads_never_uncertain_writes(self) -> None:
        calls = []

        def fake_run_preconnect(cmd, **kwargs):
            calls.append(cmd)
            if len(calls) == 1:
                return subprocess.CompletedProcess(
                    cmd,
                    255,
                    b"",
                    b"ssh: connect to host hub-lan port 22: Connection refused\n",
                )
            reply = json.dumps(
                {"ok": True, "client": "codex", "service": "topicboard-hub", "host": "hub", "topics": []}
            ).encode("utf-8") + b"\n"
            return subprocess.CompletedProcess(cmd, 0, reply, b"")

        tr = SSHTransport("hub-lan", fallback_host="hub-tail", runner=fake_run_preconnect)
        client = HubClient("codex", self.tok, tr)
        res = client.call("topic_list", {})
        self.assertTrue(res["ok"])
        self.assertEqual(len(calls), 2)
        self.assertIn("--", calls[0])
        self.assertIn("ControlMaster=auto", calls[0])
        self.assertIn("hub-lan", calls[0])
        self.assertIn("hub-tail", calls[1])

        # Disabling SSH multiplexing omits ControlMaster flags
        nomux_calls = []

        def fake_nomux(cmd, **kwargs):
            nomux_calls.append(cmd)
            reply = json.dumps(
                {"ok": True, "client": "codex", "service": "topicboard-hub", "host": "hub", "topics": []}
            ).encode("utf-8") + b"\n"
            return subprocess.CompletedProcess(cmd, 0, reply, b"")

        tr_nm = SSHTransport("hub-lan", multiplex=False, runner=fake_nomux)
        self.assertTrue(HubClient("codex", self.tok, tr_nm).call("topic_list", {})["ok"])
        self.assertNotIn("ControlMaster=auto", nomux_calls[0])

        # Option-shaped host injection rejected
        with self.assertRaises(Problem) as ctx:
            SSHTransport("-oProxyCommand=evil")
        self.assertEqual(ctx.exception.body["error"], "BAD_CONFIG")

        # Mutating writes NEVER fallback on stderr (even with exit=255 + Connection refused)
        write_calls = []

        def fake_run_write_fail(cmd, **kwargs):
            write_calls.append(cmd)
            return subprocess.CompletedProcess(
                cmd,
                255,
                b"",
                b"ssh: connect to host hub-lan port 22: Connection refused\n",
            )

        tr_write = SSHTransport("hub-lan", fallback_host="hub-tail", runner=fake_run_write_fail)
        wclient = HubClient("codex", self.tok, tr_write)
        wres = wclient.call(
            "topic_checkpoint",
            {
                "topic_id": "hub-x",
                "session_id": "s1",
                "base_version": 1,
                "request_id": "r1",
                "subject": "k",
                "kind": "progress",
                "summary": "hi",
                "evidence": "ok",
                "next_step": "next",
            },
        )
        self.assertFalse(wres["ok"])
        self.assertEqual(wres["error"], "CHECK_RECEIPT")
        self.assertEqual(len(write_calls), 1)

        # Auth/HostKey failure MUST NOT fallback even on reads
        hk_calls = []

        def fake_run_hostkey(cmd, **kwargs):
            hk_calls.append(cmd)
            return subprocess.CompletedProcess(cmd, 255, b"", b"Host key verification failed.\n")

        tr_hk = SSHTransport("hub-lan", fallback_host="hub-tail", runner=fake_run_hostkey)
        hclient = HubClient("codex", self.tok, tr_hk)
        hres = hclient.call("topic_list", {})
        self.assertFalse(hres["ok"])
        self.assertEqual(hres["error"], "HUB_UNAVAILABLE")
        self.assertIn("HOST_KEY", hres["detail"])
        self.assertEqual(len(hk_calls), 1)

    def test_02_systemd_rendering_and_cli_smoke(self) -> None:
        units = render_units(
            SystemdSpec(
                service_name="topicboard-hub",
                python_bin="/opt/topicboard-hub/venv/bin/python3",
                socket_path="/run/topicboard-hub/hub.sock",
                socket_group="devs",
                config_file="/etc/topicboard-hub/hub.json",
                auth_file="/etc/topicboard-hub/clients.json",
            )
        )
        self.assertIn("topicboard-hub.service", units)
        self.assertIn("topicboard-hub.socket", units)
        svc_body = units["topicboard-hub.service"]
        sock_body = units["topicboard-hub.socket"]
        for expected in (
            "DynamicUser=yes",
            "PrivateNetwork=yes",
            "IPAddressDeny=any",
            "RestrictAddressFamilies=AF_UNIX",
            "SystemCallFilter=@system-service",
            "SystemCallArchitectures=native",
            "RestrictNamespaces=yes",
            "ProtectProc=invisible",
            "MemoryDenyWriteExecute=yes",
            "ProtectSystem=strict",
            "ProtectHome=yes",
            "MemoryMax=128M",
            "CPUQuota=25%",
            "--config-file /etc/topicboard-hub/hub.json",
            "--auth-file /etc/topicboard-hub/clients.json",
            "--auto-init",
        ):
            self.assertIn(expected, svc_body)
        self.assertIn("SocketGroup=devs", sock_body)
        self.assertIn("DirectoryMode=0755", sock_body)
        self.assertIn("ListenStream=/run/topicboard-hub/hub.sock", sock_body)

        auth_line = render_authorized_keys_line()
        self.assertTrue(auth_line.startswith('restrict,command="'))
        self.assertIn("topicboard-hub relay", auth_line)

        # Bootstrap dry-run plan smoke
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            cli_mod.main(
                [
                    "bootstrap",
                    "linux-hub",
                    "--ssh-user",
                    "ops",
                    "--clients",
                    "codex,claude,worker",
                    "--owners",
                    "codex,claude",
                    "--admin",
                    "codex",
                ]
            )
        boot = json.loads(buf.getvalue())
        self.assertTrue(boot["ok"])
        self.assertIn('restrict,command="', boot["step_5_optional_forced_command_authorized_keys"])

        # Config-dir mode (split /etc/topicboard-hub + auto-init data_dir)
        cfg_dir = self.tmp / "etc-hub"
        state_dir = self.tmp / "state-hub"
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            cli_mod.main(
                [
                    "init",
                    "--config-dir",
                    str(cfg_dir),
                    "--clients",
                    "codex,claude",
                    "--owners",
                    "codex,claude",
                    "--admin",
                    "codex",
                ]
            )
        cfg_init = json.loads(buf.getvalue())
        self.assertTrue(cfg_init["ok"])
        svc_split = HubService(
            state_dir,
            config_path=cfg_dir / "hub.json",
            auth_path=cfg_dir / "clients.json",
            auto_initialize=True,
        )
        try:
            self.assertTrue((state_dir / "topics.sqlite3").is_file())
        finally:
            svc_split.close()

        # CLI init + token lifecycle + status + snippet
        data_dir = self.tmp / "cli-hub"
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            cli_mod.main(
                [
                    "init",
                    "--data-dir",
                    str(data_dir),
                    "--clients",
                    "codex,claude,worker",
                    "--owners",
                    "codex,claude",
                    "--admin",
                    "codex",
                    "--with-example",
                ]
            )
        init_out = json.loads(buf.getvalue())
        self.assertTrue(init_out["ok"])
        self.assertEqual(sorted(init_out["tokens_written"].keys()), ["claude", "codex", "worker"])

        # Add, rotate, revoke token
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            cli_mod.main(["token", "--data-dir", str(data_dir), "add", "reviewer"])
        self.assertTrue(json.loads(buf.getvalue())["ok"])

        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            cli_mod.main(["token", "--data-dir", str(data_dir), "rotate", "reviewer"])
        self.assertTrue(json.loads(buf.getvalue())["ok"])

        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            cli_mod.main(["token", "--data-dir", str(data_dir), "revoke", "reviewer"])
        self.assertTrue(json.loads(buf.getvalue())["ok"])

        # Status check
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            cli_mod.main(["status", "--data-dir", str(data_dir)])
        st = json.loads(buf.getvalue())
        self.assertTrue(st["ok"])
        self.assertEqual(st["integrity"]["topics"], 1)

        # Snippet formats
        for fmt in ("json", "toml", "claude"):
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                cli_mod.main(
                    [
                        "snippet",
                        "--client",
                        "claude",
                        "--host",
                        "linux-hub",
                        "--fallback-host",
                        "linux-hub-tail",
                        "--owner",
                        "--dual",
                        "--format",
                        fmt,
                    ]
                )
            text = buf.getvalue()
            self.assertIn("linux-hub", text)
            self.assertIn("--dual", text)


if __name__ == "__main__":
    unittest.main()
