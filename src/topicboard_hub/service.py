"""Hardened Unix-socket Hub daemon for multi-machine TopicBoard collaboration.

Security design:
- Listens ONLY on an AF_UNIX domain socket (systemd socket activation or explicit --socket).
- Zero open TCP/UDP ports, zero caller-supplied paths/SQL/identities.
- Per-client 64-hex token authenticated in constant time against SHA-256 hashes (clients.json).
- Server-side redaction gate (REDACT_FIRST), per-topic RBAC, and pre-mutation previous.sqlite3 recovery.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import re
import signal
import socket
import sqlite3
import stat
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from topicboard_hub.config import (
    CLIENTS_AUTH_FILENAME,
    ClientAuthStore,
    HubConfig,
    load_hub_config,
)
from topicboard_hub.policy import (
    MEMBER_ALLOWED_KINDS,
    PUBLIC,
    REF_ID,
    RELEASE,
    SHAREABLE,
    Problem,
    check,
    matches_remote_topic,
    redact_payload,
    sha256_file,
    unique_pairs,
    validate,
)
from topicboard_hub.storage import Store, append_event, authorize, fingerprint

MAX_REQUEST_BYTES = 16384
EXPORT_CHUNK_BYTES = 262144
MAX_PREV_SNAPSHOT_BYTES = 8 * 1024 * 1024  # Skip per-write full copy above 8 MiB to prevent timeout coupling


class HubStore(Store):
    """Store subclass enforcing multi-owner hub RBAC, assignment isolation, and redaction."""

    def __init__(self, data_dir: Path, config: HubConfig, *, initialize: bool = False) -> None:
        self.hub_config = config
        super().__init__(
            data_dir,
            data_dir / "views",
            initialize=initialize,
            lang=config.lang,
            tz=config.tz,
        )

    def mutate(
        self,
        conn: sqlite3.Connection,
        topic: sqlite3.Row,
        client: str,
        tool: str,
        args: Dict[str, Any],
    ) -> Dict[str, Any]:
        tid = topic["topic_id"]
        owner = topic["owner"]
        cfg = self.hub_config
        check(matches_remote_topic(tid, cfg.topic_prefix, cfg.legacy_topics), "NOT_FOUND")

        # Check idempotent replay first so exact retries after assignment release or close still succeed.
        digest = fingerprint(tool, args)
        old = conn.execute(
            """SELECT e.fingerprint, f.version FROM events e JOIN feed f ON e.event_id=f.event_id
               WHERE e.topic_id=? AND e.client=? AND e.request_id=? AND f.branch=?""",
            (tid, client, args["request_id"], client),
        ).fetchone()
        if old is not None:
            check(old[0] == digest, "REQUEST_REUSED")
            ver = int(
                conn.execute(
                    "SELECT version FROM branches WHERE topic_id=? AND branch=?", (tid, client)
                ).fetchone()[0]
            )
            return {"ok": True, "replayed": True, "version": int(old[1]), "current_version": ver}

        sub = args.get("subject", "topic")
        if tool == "topic_checkpoint":
            if client != owner:
                check(args["kind"] in MEMBER_ALLOWED_KINDS, "REVIEW_ONLY")
                check("reference" not in args, "OWNER_ONLY")
                assigned = conn.execute(
                    "SELECT assignee FROM assignments WHERE topic_id=? AND subject=?",
                    (tid, sub),
                ).fetchone()
                check(assigned is not None and assigned[0] == client, "NOT_ASSIGNED")
            elif "review_status" not in args and conn.execute(
                "SELECT 1 FROM assignments WHERE topic_id=? AND subject=? AND assignee<>?",
                (tid, sub, client),
            ).fetchone():
                raise Problem("ASSIGNED_ELSEWHERE")

        if tool == "topic_assign" and args.get("assignee") != "release":
            prev = conn.execute(
                "SELECT 1 FROM events WHERE topic_id=? AND subject=? AND kind='assignment' AND request_id<>?",
                (tid, sub, args["request_id"]),
            ).fetchone()
            check(prev is None, "NEW_ASSIGNMENT_ID_REQUIRED")

        if "reference" in args:
            ref = args["reference"]
            if cfg.redaction == "strict":
                check(bool(re.fullmatch(REF_ID, ref)) and ".." not in ref, "REF_ID_ONLY")
            pinned = conn.execute(
                "SELECT 1 FROM events WHERE topic_id=? AND subject=? AND reference<>'' AND reference<>?",
                (tid, sub, ref),
            ).fetchone()
            check(pinned is None, "PINNED_REFERENCE")

        redact_payload(args, policy=cfg.redaction)
        # Validate closed + base_version CAS before taking the pre-mutation recovery snapshot
        # so rejected writes/spam never waste CPU/IO copying the database.
        check(not topic["closed"], "CLOSED")
        ver = int(
            conn.execute(
                "SELECT version FROM branches WHERE topic_id=? AND branch=?", (tid, client)
            ).fetchone()[0]
        )
        check(args["base_version"] == ver, "VERSION_CONFLICT", version=ver)
        out = super().mutate(conn, topic, client, tool, args)
        return out

    def create_hub_topic(self, client: str, args: Dict[str, Any]) -> Dict[str, Any]:
        cfg = self.hub_config
        check(client in cfg.owners, "OWNER_ONLY")
        tid = args["topic_id"]
        if cfg.topic_prefix:
            check(
                tid.startswith(cfg.topic_prefix) and len(tid) > len(cfg.topic_prefix),
                "BAD_TOPIC",
                expected_prefix=cfg.topic_prefix,
            )
        members = [part.strip() for part in args["members"].split(",")]
        check(
            all(bool(m) for m in members)
            and len(members) == len(set(members))
            and cfg.admin in members
            and client in members
            and set(members) <= set(cfg.clients),
            "BAD_MEMBERS",
        )
        if cfg.redaction == "strict":
            ref = args["reference"]
            check(bool(re.fullmatch(REF_ID, ref)) and ".." not in ref, "REF_ID_ONLY")
        redact_payload(args, policy=cfg.redaction)
        digest = fingerprint("topic_create", args)

        with self.tx() as conn:
            existing = conn.execute(
                "SELECT version, owner FROM topics WHERE topic_id=?", (tid,)
            ).fetchone()
            if existing is not None:
                old = conn.execute(
                    "SELECT fingerprint, client FROM events WHERE topic_id=? AND kind='created'",
                    (tid,),
                ).fetchone()
                check(
                    old is not None
                    and old[0] == digest
                    and old[1] == client
                    and existing[1] == client,
                    "ALREADY_EXISTS",
                )
                return {
                    "ok": True,
                    "client": client,
                    "version": 1,
                    "current_version": int(existing[0]),
                    "replayed": True,
                }
            conn.execute(
                """INSERT INTO topics(topic_id,title,goal,scope,template,mode,visibility,owner)
                   VALUES(?,?,?,?,?,?,?,?)""",
                (
                    tid,
                    args["title"],
                    args["goal"],
                    args["scope"],
                    args["template"],
                    args["mode"],
                    "shared",
                    client,
                ),
            )
            conn.executemany(
                "INSERT INTO branches(topic_id,branch) VALUES(?,?)",
                [(tid, b) for b in [*members, PUBLIC]],
            )
            append_event(conn, tid, PUBLIC, client, args, "created", digest, self.tz)

        return {
            "ok": True,
            "client": client,
            "version": 1,
            "current_version": 1,
            "replayed": False,
            "projection": self.flush(),
        }

    def precheck_mutation(self, client: str, tool: str, args: Dict[str, Any]) -> bool:
        """Cheap read-only preflight before taking a pre-mutation recovery snapshot.

        Returns False if the request is an exact idempotent replay (no snapshot needed),
        raises Problem immediately on any rejected write, and returns True only when a
        new mutation is ready to commit.
        """
        cfg = self.hub_config
        tid = args["topic_id"]
        if tool == "topic_create":
            check(client in cfg.owners, "OWNER_ONLY")
            if cfg.topic_prefix:
                check(
                    tid.startswith(cfg.topic_prefix) and len(tid) > len(cfg.topic_prefix),
                    "BAD_TOPIC",
                    expected_prefix=cfg.topic_prefix,
                )
            members = [part.strip() for part in args["members"].split(",")]
            check(
                all(bool(m) for m in members)
                and len(members) == len(set(members))
                and cfg.admin in members
                and client in members
                and set(members) <= set(cfg.clients),
                "BAD_MEMBERS",
            )
            if cfg.redaction == "strict":
                ref = args["reference"]
                check(bool(re.fullmatch(REF_ID, ref)) and ".." not in ref, "REF_ID_ONLY")
            redact_payload(args, policy=cfg.redaction)
            existing = self.c.execute(
                "SELECT owner FROM topics WHERE topic_id=?", (tid,)
            ).fetchone()
            if existing is not None:
                digest = fingerprint("topic_create", args)
                old = self.c.execute(
                    "SELECT fingerprint, client FROM events WHERE topic_id=? AND kind='created'",
                    (tid,),
                ).fetchone()
                check(
                    old is not None
                    and old[0] == digest
                    and old[1] == client
                    and existing[0] == client,
                    "ALREADY_EXISTS",
                )
                return False
            return True

        topic = authorize(self.c, tid, client)
        owner = topic["owner"]
        check(matches_remote_topic(tid, cfg.topic_prefix, cfg.legacy_topics), "NOT_FOUND")
        digest = fingerprint(tool, args)
        old = self.c.execute(
            """SELECT e.fingerprint FROM events e JOIN feed f ON e.event_id=f.event_id
               WHERE e.topic_id=? AND e.client=? AND e.request_id=? AND f.branch=?""",
            (tid, client, args["request_id"], client),
        ).fetchone()
        if old is not None:
            check(old[0] == digest, "REQUEST_REUSED")
            return False

        check(not topic["closed"], "CLOSED")
        ver = int(
            self.c.execute(
                "SELECT version FROM branches WHERE topic_id=? AND branch=?", (tid, client)
            ).fetchone()[0]
        )
        check(args["base_version"] == ver, "VERSION_CONFLICT", version=ver)

        sub = args.get("subject", "topic")
        if tool == "topic_checkpoint":
            if client != owner:
                check(args["kind"] in MEMBER_ALLOWED_KINDS, "REVIEW_ONLY")
                check("reference" not in args, "OWNER_ONLY")
                assigned = self.c.execute(
                    "SELECT assignee FROM assignments WHERE topic_id=? AND subject=?",
                    (tid, sub),
                ).fetchone()
                check(assigned is not None and assigned[0] == client, "NOT_ASSIGNED")
            elif "review_status" not in args and self.c.execute(
                "SELECT 1 FROM assignments WHERE topic_id=? AND subject=? AND assignee<>?",
                (tid, sub, client),
            ).fetchone():
                raise Problem("ASSIGNED_ELSEWHERE")
        else:
            check(owner == client, "OWNER_ONLY")
            if tool == "topic_assign" and args.get("assignee") != "release":
                prev = self.c.execute(
                    "SELECT 1 FROM events WHERE topic_id=? AND subject=? AND kind='assignment' AND request_id<>?",
                    (tid, sub, args["request_id"]),
                ).fetchone()
                check(prev is None, "NEW_ASSIGNMENT_ID_REQUIRED")

        if "reference" in args:
            ref = args["reference"]
            if cfg.redaction == "strict":
                check(bool(re.fullmatch(REF_ID, ref)) and ".." not in ref, "REF_ID_ONLY")
            pinned = self.c.execute(
                "SELECT 1 FROM events WHERE topic_id=? AND subject=? AND reference<>'' AND reference<>?",
                (tid, sub, ref),
            ).fetchone()
            check(pinned is None, "PINNED_REFERENCE")

        redact_payload(args, policy=cfg.redaction)
        return True

    def describe_topic(self, topic_id: str) -> Dict[str, Any]:
        """Return membership list and SHA-256 digest of the approved initial brief."""
        members = [
            row[0]
            for row in self.c.execute(
                "SELECT branch FROM branches WHERE topic_id=? AND branch<>? ORDER BY branch",
                (topic_id, PUBLIC),
            ).fetchall()
        ]
        row = self.c.execute(
            "SELECT summary, reference FROM events WHERE topic_id=? AND kind='created'",
            (topic_id,),
        ).fetchone()
        brief_text = row[0] if row else ""
        brief_id = row[1] if row else ""
        return {
            "members": members,
            "brief_text": brief_text,
            "brief_id": brief_id,
            "brief_sha256": hashlib.sha256(brief_text.encode("utf-8")).hexdigest(),
        }


def snapshot_db(store: Store, filename: str, *, verify_quick: bool = True) -> Path:
    path = store.data / filename
    if path.exists():
        path.unlink()
    with contextlib.closing(sqlite3.connect(str(path))) as snap:
        store.c.backup(snap)
        snap.execute("PRAGMA journal_mode=DELETE")
        if verify_quick:
            check(snap.execute("PRAGMA quick_check").fetchone()[0] == "ok", "BACKUP_FAILED")
    os.chmod(path, 0o600)
    return path


class HubService:
    """Authoritative request dispatcher for a TopicBoard Hub instance."""

    def __init__(
        self,
        data_dir: Path,
        *,
        auth_path: Optional[Path] = None,
        config_path: Optional[Path] = None,
        config: Optional[HubConfig] = None,
        auto_initialize: bool = False,
    ) -> None:
        os.umask(0o077)
        self.data_dir = data_dir.resolve()
        self.config_path = config_path.resolve() if config_path is not None else None
        self.config = (
            config
            if config is not None
            else load_hub_config(self.data_dir, config_path=self.config_path)
        )
        self.config.validate()
        self.auth = ClientAuthStore(auth_path or (self.data_dir / CLIENTS_AUTH_FILENAME))
        # Fail fast at startup if clients.json is missing, unreadable, or malformed.
        self.auth.load()
        self._export_cache: Optional[Tuple[int, int, int, str]] = None
        self.store = HubStore(self.data_dir, self.config, initialize=auto_initialize)
        check(
            self.store.c.execute("PRAGMA quick_check").fetchone()[0] == "ok",
            "RECOVERY_REQUIRED",
        )
        self.store.flush()

    def close(self) -> None:
        self.store.close()

    def _export_piece(self, args: Dict[str, Any]) -> Dict[str, Any]:
        """Admin-only chunked frozen SQLite export (256 KiB pages with cached SHA-256 verification)."""
        check(
            set(args) == {"offset", "digest"}
            and type(args["offset"]) is int
            and args["offset"] >= 0
            and type(args["digest"]) is str,
            "BAD_REQUEST",
        )
        cfg = self.config
        share_placeholders = ",".join("?" for _ in SHAREABLE)
        # Require only that admin is a member of every shareable non-blind topic so removing a
        # historical owner from hub.json never blocks off-host backups.
        invalid = self.store.c.execute(
            f"""SELECT 1 FROM topics t
                WHERE mode='blind'
                   OR visibility NOT IN ({share_placeholders})
                   OR NOT EXISTS(
                       SELECT 1 FROM branches b WHERE b.topic_id=t.topic_id AND b.branch=?
                   )""",
            (*SHAREABLE, cfg.admin),
        ).fetchone()
        check(invalid is None, "DENIED")

        export_file = self.store.data / "export.sqlite3"
        if args["offset"] == 0:
            tmp_snap = snapshot_db(self.store, "export.tmp", verify_quick=True)
            os.replace(tmp_snap, export_file)
            st = export_file.stat()
            digest = sha256_file(export_file)
            self._export_cache = (st.st_ino, st.st_size, st.st_mtime_ns, digest)
        else:
            check(export_file.is_file() and not export_file.is_symlink(), "BAD_REQUEST")
            st = export_file.stat()
            if (
                self._export_cache is not None
                and self._export_cache[:3] == (st.st_ino, st.st_size, st.st_mtime_ns)
            ):
                digest = self._export_cache[3]
            else:
                digest = sha256_file(export_file)
                self._export_cache = (st.st_ino, st.st_size, st.st_mtime_ns, digest)

        expected_digest = "" if args["offset"] == 0 else digest
        check(args["digest"] == expected_digest, "EXPORT_CHANGED")
        size = st.st_size
        check(args["offset"] < size, "INVALID_CURSOR")
        with export_file.open("rb") as fh:
            fh.seek(args["offset"])
            chunk = fh.read(EXPORT_CHUNK_BYTES)
        return {
            "ok": True,
            "client": cfg.admin,
            "digest": digest,
            "size": size,
            "offset": args["offset"],
            "block": base64.b64encode(chunk).decode("ascii"),
        }

    def apply(self, client: str, tool: str, args: Any) -> Dict[str, Any]:
        cfg = self.config
        if tool == "admin_snapshot":
            check(client == cfg.admin and type(args) is dict, "DENIED")
            return self._export_piece(args)
        if tool == "hub_health":
            check(client in cfg.clients and type(args) is dict and len(args) == 0, "BAD_REQUEST")
            return {
                "ok": True,
                "client": client,
                "clients": list(cfg.clients),
                "owners": list(cfg.owners),
                "admin": cfg.admin,
                "topic_prefix": cfg.topic_prefix,
                "redaction": cfg.redaction,
            }

        validate(tool, args)
        if tool == "topic_list":
            return self.store.call(client, tool, args)

        tid = args["topic_id"]
        check(matches_remote_topic(tid, cfg.topic_prefix, cfg.legacy_topics), "NOT_FOUND")
        if tool == "topic_create":
            check(client in cfg.owners, "OWNER_ONLY")
        else:
            authorize(self.store.c, tid, client)

        if tool == "topic_read":
            out = self.store.call(client, tool, args)
            if not ("since_version" in args or args.get("use_cursor")):
                out.update(self.store.describe_topic(tid))
            return out

        # Run cheap read-only preflight before copying the database so rejected writes
        # and exact replays never waste CPU/IO or risk clobbering previous.sqlite3.
        # Bound per-write snapshots to MAX_PREV_SNAPSHOT_BYTES to avoid timeout coupling on large DBs.
        needs_snapshot = (
            self.store.precheck_mutation(client, tool, args)
            and self.store.path.stat().st_size <= MAX_PREV_SNAPSHOT_BYTES
        )
        tmp_prev = snapshot_db(self.store, "previous.tmp", verify_quick=False) if needs_snapshot else None
        committed = False
        replaced = False
        try:
            if tool == "topic_create":
                out = self.store.create_hub_topic(client, args)
            else:
                out = self.store.call(client, tool, args)
            if out.get("ok") and not out.get("replayed") and tmp_prev is not None:
                committed = True
                os.replace(tmp_prev, self.store.data / "previous.sqlite3")
                replaced = True
            if out.get("projection") == "pending":
                out["projection"] = self.store.flush()
            return out
        finally:
            if tmp_prev is not None and not replaced and not committed and tmp_prev.exists():
                with contextlib.suppress(OSError):
                    tmp_prev.unlink()

    def handle_request(self, message: Any) -> Dict[str, Any]:
        check(type(message) is dict and set(message) == {"auth", "tool", "args"}, "BAD_REQUEST")
        client = self.auth.authenticate(message["auth"], self.config.clients)
        result = self.apply(client, message["tool"], message["args"])
        return {
            **result,
            "host": self.config.host_label,
            "service": self.config.service_name,
            "release": RELEASE,
        }


def _read_bounded_line(conn: socket.socket, *, max_bytes: int = MAX_REQUEST_BYTES, deadline_sec: float = 3.0) -> bytes:
    """Read a single newline-delimited frame under a strict total wall-clock deadline."""
    deadline = time.monotonic() + deadline_sec
    buf = bytearray()
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise socket.timeout("frame deadline exceeded")
        conn.settimeout(remaining)
        chunk = conn.recv(min(4096, max_bytes + 1 - len(buf)))
        if not chunk:
            break
        nl = chunk.find(b"\n")
        if nl != -1:
            buf.extend(chunk[: nl + 1])
            break
        buf.extend(chunk)
        if len(buf) > max_bytes:
            break
    return bytes(buf)


def serve_socket(
    service: HubService,
    listener: socket.socket,
    *,
    stop_check: Optional[Callable[[], bool]] = None,
) -> None:
    """Accept single-line JSON requests over AF_UNIX and write single-line JSON responses."""
    listener.settimeout(0.5 if stop_check else None)
    while True:
        if stop_check and stop_check():
            return
        try:
            conn, _ = listener.accept()
        except socket.timeout:
            continue
        except OSError:
            if stop_check and stop_check():
                return
            raise
        with conn:
            try:
                raw = _read_bounded_line(conn, max_bytes=MAX_REQUEST_BYTES, deadline_sec=3.0)
                check(0 < len(raw) <= MAX_REQUEST_BYTES and raw.endswith(b"\n"), "BAD_REQUEST")
                req = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_pairs)
                out = service.handle_request(req)
            except Problem as exc:
                out = {
                    **exc.body,
                    "host": service.config.host_label,
                    "service": service.config.service_name,
                    "release": RELEASE,
                }
            except (ValueError, TypeError, UnicodeDecodeError, socket.timeout):
                out = {
                    "ok": False,
                    "error": "BAD_REQUEST",
                    "host": service.config.host_label,
                    "service": service.config.service_name,
                    "release": RELEASE,
                }
            except Exception as exc:
                print(
                    f"TopicBoard Hub internal error: {type(exc).__name__}: {exc}",
                    file=sys.stderr,
                )
                out = {
                    "ok": False,
                    "error": "CHECK_RECEIPT",
                    "host": service.config.host_label,
                    "service": service.config.service_name,
                    "release": RELEASE,
                }
            try:
                conn.settimeout(3.0)
                payload = json.dumps(out, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"
                conn.sendall(payload)
            except OSError:
                pass


def open_listener(socket_path: Optional[Path], socket_mode: int = 0o600) -> Tuple[socket.socket, bool]:
    """Open either a systemd-passed socket (LISTEN_FDS=1) or bind a new AF_UNIX socket."""
    listen_pid = os.environ.get("LISTEN_PID")
    listen_fds = os.environ.get("LISTEN_FDS")
    if listen_pid and listen_fds == "1" and int(listen_pid) == os.getpid():
        if os.getuid() == 0:
            raise RuntimeError("Hub daemon must not run as root under systemd activation")
        sock = socket.socket(fileno=3)
        if socket_path is not None:
            actual = sock.getsockname()
            if str(actual) != str(socket_path):
                sock.close()
                raise RuntimeError(f"systemd socket mismatch: expected {socket_path}, got {actual}")
        return sock, False

    if socket_path is None:
        raise RuntimeError("Either systemd LISTEN_FDS=1 or --socket path is required")
    resolved = socket_path.expanduser().resolve()
    resolved.parent.mkdir(mode=0o750, parents=True, exist_ok=True)
    if resolved.exists() or resolved.is_symlink():
        st = resolved.lstat()
        if not stat.S_ISSOCK(st.st_mode):
            raise RuntimeError(f"Refusing to remove non-socket path: {resolved}")
        resolved.unlink()
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.bind(str(resolved))
    os.chmod(resolved, socket_mode)
    sock.listen(16)
    return sock, True


def run_daemon(
    data_dir: Path,
    *,
    auth_path: Optional[Path] = None,
    config_path: Optional[Path] = None,
    socket_path: Optional[Path] = None,
    socket_mode: int = 0o600,
    auto_initialize: bool = False,
) -> None:
    os.umask(0o077)
    service = HubService(
        data_dir,
        auth_path=auth_path,
        config_path=config_path,
        auto_initialize=auto_initialize,
    )
    listener, owned = open_listener(socket_path, socket_mode=socket_mode)
    stopping = False

    def _on_signal(_signum: int, _frame: Any) -> None:
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)
    try:
        serve_socket(service, listener, stop_check=lambda: stopping)
    finally:
        listener.close()
        if owned and socket_path is not None:
            with contextlib.suppress(OSError):
                socket_path.expanduser().resolve().unlink()
        service.close()
