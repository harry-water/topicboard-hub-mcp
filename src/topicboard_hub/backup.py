"""Chunked SHA-256 off-host backup and isolated offline restore verifier."""
from __future__ import annotations

import base64
import datetime
import hashlib
import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from topicboard_hub.bridge import HubClient
from topicboard_hub.config import ClientAuthStore, HubConfig, generate_token, hash_token, write_hub_config
from topicboard_hub.policy import RELEASE, Problem, check, private_dir, sha256_file
from topicboard_hub.service import HubService
from topicboard_hub.storage import verify_integrity


def assignments_from_history(events):
    """Reconstruct all active owners from the complete, ordered project history."""
    active = {}
    for event in events:
        if event["kind"] == "assignment":
            subject, owner = event["subject"], event["assignee"]
            if owner == "release":
                active.pop(subject, None)
            else:
                active[subject] = owner
    return active


def verify_backup_dir(
    backup_dir: Path,
    *,
    admin_client: str = "codex",
    topic_prefix: str = "hub-",
    legacy_topics: Optional[List[str]] = None,
    nonmember_check_client: Optional[str] = None,
) -> Dict[str, Any]:
    """Validate a downloaded snapshot inside an isolated temporary Hub instance.

    Never touches any live database. Verifies:
    - SHA-256 and byte-size match receipt.json
    - SQLite PRAGMA integrity_check, foreign_key_check, branch/feed version continuity
    - Full event history readability and deterministic SHA-256 event hash per topic
    - Optional non-member isolation check (non-member must receive NOT_FOUND)
    """
    folder = backup_dir.resolve(strict=True)
    snap = folder / "snapshot.sqlite3"
    receipt_path = folder / "receipt.json"
    check(snap.is_file() and not snap.is_symlink(), "BAD_BACKUP", reason="missing snapshot.sqlite3")
    check(receipt_path.is_file() and not receipt_path.is_symlink(), "BAD_BACKUP", reason="missing receipt.json")
    meta = json.loads(receipt_path.read_text(encoding="utf-8"))
    check(snap.stat().st_size == meta["size"], "BAD_BACKUP", reason="size mismatch")
    actual_digest = sha256_file(snap)
    check(actual_digest == meta["digest"], "BAD_BACKUP", reason="digest mismatch")

    eff_admin = str(meta.get("admin", admin_client))
    eff_prefix = str(meta.get("topic_prefix", topic_prefix))
    eff_legacy = tuple(meta.get("legacy_topics", legacy_topics or []))

    summary: Dict[str, Any] = {}
    nonmember_denials = 0
    with tempfile.TemporaryDirectory(prefix="tbh-verify-") as td:
        root = Path(td)
        os.chmod(root, 0o700)
        shutil.copyfile(snap, root / "topics.sqlite3")
        os.chmod(root / "topics.sqlite3", 0o600)

        # Discover all clients/owners present in the snapshot to construct an accurate read-only HubConfig.
        import sqlite3

        probe = sqlite3.connect(str(root / "topics.sqlite3"))
        try:
            branches = {
                row[0]
                for row in probe.execute("SELECT DISTINCT branch FROM branches WHERE branch<>'@'").fetchall()
            }
            owners = {
                row[0] for row in probe.execute("SELECT DISTINCT owner FROM topics").fetchall()
            }
            topic_ids = [row[0] for row in probe.execute("SELECT topic_id FROM topics ORDER BY topic_id").fetchall()]
        finally:
            probe.close()

        owners.add(eff_admin)
        clients = sorted(branches | owners | ({nonmember_check_client} if nonmember_check_client else set()))
        cfg = HubConfig(
            host_label=str(meta.get("host", "verify")),
            clients=tuple(clients),
            owners=tuple(sorted(owners)),
            admin=eff_admin,
            topic_prefix=eff_prefix,
            legacy_topics=tuple(sorted(set(eff_legacy) | {t for t in topic_ids if eff_prefix and not t.startswith(eff_prefix)})),
        )
        write_hub_config(root, cfg)
        ClientAuthStore(root / "clients.json").save({c: hash_token(generate_token()) for c in cfg.clients})

        svc = HubService(root, config=cfg)
        try:
            integrity = verify_integrity(svc.store.c)
            overview = svc.apply(eff_admin, "topic_list", {"include_closed": True})["topics"]
            check(len(overview) == integrity["topics"], "BAD_BACKUP", reason="topic list count mismatch")

            for row in overview:
                tid = row["topic_id"]
                key = {"topic_id": tid, "session_id": "verify-restore"}
                info = svc.apply(eff_admin, "topic_read", key)
                events: List[Dict[str, Any]] = []
                cursor = 0
                while True:
                    page = svc.apply(eff_admin, "topic_read", {**key, "since_version": cursor, "limit": 20})
                    events.extend(page["events"])
                    cursor = page["next_since_version"]
                    if not page["has_more"]:
                        break
                check(
                    [e["version"] for e in events] == list(range(1, int(row["version"]) + 1)),
                    "BAD_BACKUP",
                    reason=f"version gap in {tid}",
                )
                if nonmember_check_client and nonmember_check_client not in info["members"]:
                    denied = False
                    try:
                        svc.apply(nonmember_check_client, "topic_read", key)
                    except Problem as exc:
                        check(exc.body.get("error") == "NOT_FOUND", "BAD_BACKUP", reason="wrong nonmember error")
                        denied = True
                    check(denied, "BAD_BACKUP", reason=f"nonmember {nonmember_check_client} accessed {tid}")
                    nonmember_denials += 1

                event_hash = hashlib.sha256(
                    json.dumps(events, sort_keys=True, ensure_ascii=False).encode("utf-8")
                ).hexdigest()
                active = assignments_from_history(events)
                check(not info["state"].get("omitted", {}).get("assignments")
                      and active == info["state"]["assignments"],
                      "BAD_BACKUP", reason=f"assignment mismatch in {tid}")
                summary[tid] = {
                    "version": cursor,
                    "closed": bool(row["closed"]),
                    "owner": info["topic"]["owner"],
                    "members": info["members"],
                    "brief_sha256": info["brief_sha256"],
                    "assignments": active,
                    "contributors": sorted({e["client"] for e in events}),
                    "event_hash": event_hash,
                }
        finally:
            svc.close()

    if nonmember_check_client is not None:
        return {"topics": summary, "nonmember_denials_verified": nonmember_denials}
    return {"topics": summary, "nonmember_denials_verified": 0}


def run_offhost_backup(
    hub: HubClient,
    backup_root: Path,
    *,
    verify_live: bool = True,
    nonmember_check_client: Optional[str] = None,
) -> Dict[str, Any]:
    """Download a frozen Hub SQLite snapshot in 256 KiB chunks, verify SHA-256 and restore offline."""
    os.umask(0o077)
    base = private_dir(backup_root.expanduser().resolve(), create=True)
    stamp = datetime.datetime.now().astimezone().strftime("%Y%m%d-%H%M%S")
    out_dir = Path(tempfile.mkdtemp(prefix=f"{stamp}-", dir=str(base)))
    os.chmod(out_dir, 0o700)

    offset = 0
    digest = ""
    size = 0
    host_label = "hub"
    hasher = hashlib.sha256()
    part_path = out_dir / "snapshot.part"
    try:
        with part_path.open("xb") as fh:
            while True:
                resp = hub.query("admin_snapshot", {"offset": offset, "digest": digest})
                check(resp.get("ok"), resp.get("error", "BACKUP_FAILED"))
                if offset == 0:
                    size = int(resp["size"])
                    digest = str(resp["digest"])
                    host_label = str(resp.get("host", "hub"))
                check(
                    int(resp["size"]) == size
                    and resp["digest"] == digest
                    and int(resp["offset"]) == offset,
                    "EXPORT_CHANGED",
                )
                block = base64.b64decode(resp["block"], validate=True)
                check(bool(block) and offset + len(block) <= size, "BAD_BACKUP")
                fh.write(block)
                hasher.update(block)
                offset += len(block)
                if offset == size:
                    break
            fh.flush()
            os.fsync(fh.fileno())

        check(hasher.hexdigest() == digest, "DIGEST_MISMATCH")
        part_path.replace(out_dir / "snapshot.sqlite3")
    except BaseException:
        shutil.rmtree(out_dir, ignore_errors=True)
        raise

    receipt = {
        "host": host_label,
        "service": hub.expected_service,
        "release": RELEASE,
        "admin": hub.client,
        "topic_prefix": hub.topic_prefix,
        "legacy_topics": list(hub.legacy_topics),
        "size": size,
        "digest": digest,
        "created": stamp,
    }
    (out_dir / "receipt.json").write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    verify_report = verify_backup_dir(
        out_dir,
        admin_client=hub.client,
        topic_prefix=hub.topic_prefix,
        legacy_topics=list(hub.legacy_topics),
        nonmember_check_client=nonmember_check_client,
    )
    restored = verify_report["topics"]
    nonmember_denials = int(verify_report["nonmember_denials_verified"])

    if verify_live:
        try:
            listed = hub.query("topic_list", {"include_closed": True})
            check(listed.get("ok"), listed.get("error", "VERIFY_FAILED"))
            live_versions = {row["topic_id"]: int(row["version"]) for row in listed["topics"]}
            snap_versions = {tid: int(info["version"]) for tid, info in restored.items()}
            check(live_versions == snap_versions, "LIVE_DRIFT", live=live_versions, snapshot=snap_versions)
            for tid, copy in restored.items():
                key = {"topic_id": tid, "session_id": "backup-verify"}
                full = hub.query("topic_read", key)
                check(
                    full.get("ok")
                    and full["members"] == copy["members"]
                    and not full["state"].get("omitted", {}).get("assignments")
                    and full["state"]["assignments"] == copy["assignments"]
                    and bool(full["topic"]["closed"]) == copy["closed"]
                    and full["brief_sha256"] == copy["brief_sha256"],
                    "LIVE_MISMATCH",
                    topic_id=tid,
                )
                events: List[Dict[str, Any]] = []
                cursor = 0
                while True:
                    page = hub.query("topic_read", {**key, "since_version": cursor, "limit": 20})
                    check(page.get("ok") and int(page["version"]) == copy["version"], "LIVE_DRIFT")
                    events.extend(page["events"])
                    cursor = int(page["next_since_version"])
                    if not page["has_more"]:
                        break
                live_hash = hashlib.sha256(
                    json.dumps(events, sort_keys=True, ensure_ascii=False).encode("utf-8")
                ).hexdigest()
                check(live_hash == copy["event_hash"], "HISTORY_MISMATCH", topic_id=tid)
        except Problem as exc:
            # Snapshot itself passed offline verification, but live Hub moved concurrently; mark clearly.
            (out_dir / "unverified.json").write_text(
                json.dumps({"error": exc.body, "snapshot_topics": restored}, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
            for item in out_dir.iterdir():
                if item.is_file():
                    os.chmod(item, 0o400)
            raise

    (out_dir / "verified.json").write_text(
        json.dumps(restored, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    for item in out_dir.iterdir():
        if item.is_file():
            os.chmod(item, 0o400)

    return {
        "ok": True,
        "path": str(out_dir),
        "host": host_label,
        "sha256": digest,
        "size": size,
        "topics": len(restored),
        "nonmember_denials_verified": nonmember_denials,
        "verified": restored,
    }
