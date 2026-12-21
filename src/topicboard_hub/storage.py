"""Single-authority SQLite WAL event-sourced topic store.

Every mutation verifies authorization, idempotency, and base_version CAS inside a single
BEGIN IMMEDIATE transaction. Events are append-only (UPDATE/DELETE blocked by triggers).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import sys
import tempfile
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

from topicboard_hub.policy import (
    BASE,
    DEFAULT_CLIENTS,
    ID,
    LANGUAGES,
    MODES,
    PUBLIC,
    SHAREABLE,
    TEMPLATES,
    VISIBILITIES,
    Problem,
    check,
    check_client_name,
    private_dir,
    validate,
)


def clock(tz_mode: str = "local") -> str:
    if tz_mode == "utc":
        return datetime.now(timezone.utc).isoformat(timespec="seconds")
    return datetime.now().astimezone().isoformat(timespec="seconds")


def fingerprint(tool: str, args: Dict[str, Any]) -> str:
    payload = json.dumps([tool, args], sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def is_blind(topic: sqlite3.Row) -> bool:
    return topic["mode"] == "blind" and not topic["revealed"]


def head(conn: sqlite3.Connection, topic_id: str, branch: str) -> int:
    row = conn.execute(
        "SELECT version FROM branches WHERE topic_id=? AND branch=?", (topic_id, branch)
    ).fetchone()
    check(row is not None, "NOT_FOUND")
    return int(row[0])


def authorize(conn: sqlite3.Connection, topic_id: str, branch: str) -> sqlite3.Row:
    topic = conn.execute("SELECT * FROM topics WHERE topic_id=?", (topic_id,)).fetchone()
    check(
        topic is not None
        and topic["visibility"] in SHAREABLE
        and conn.execute(
            "SELECT 1 FROM branches WHERE topic_id=? AND branch=?", (topic_id, branch)
        ).fetchone()
        is not None,
        "NOT_FOUND",
    )
    return topic


def topic_info(topic: sqlite3.Row) -> Dict[str, Any]:
    return {
        k: topic[k]
        for k in (
            "topic_id",
            "title",
            "goal",
            "scope",
            "template",
            "mode",
            "visibility",
            "owner",
            "closed",
            "revealed",
        )
    }


def fetch_events(
    conn: sqlite3.Connection,
    topic_id: str,
    branch: str,
    after: int = 0,
    limit: Optional[int] = None,
    last: bool = False,
    canonical: bool = False,
) -> List[Dict[str, Any]]:
    sql = (
        "SELECT f.version, e.branch, e.client, e.created, e.kind, e.subject, e.summary, "
        "e.evidence, e.next_step, e.reference, e.assignee, e.review_status, e.submission_version "
        "FROM feed f JOIN events e ON e.event_id=f.event_id AND f.topic_id=e.topic_id "
        "WHERE f.topic_id=? AND f.branch=? AND f.version>? ORDER BY "
    )
    order_col = "f.event_id" if canonical else "f.version"
    direction = "DESC" if last else "ASC"
    rows = conn.execute(
        f"{sql}{order_col} {direction} LIMIT ?",
        (topic_id, branch, after, limit if limit is not None else -1),
    ).fetchall()
    return [{k: v for k, v in dict(row).items() if v not in ('', None)} for row in rows]


# Only normalize complete duration measurements. Do not infer equivalence
# from arbitrary prose, evidence strings, similar spelling or unit conversions.
_DURATION = re.compile(
    r"(?:(?P<label>[A-Za-z][A-Za-z0-9_.-]*)"
    r"(?: +is +| *[=:] *))?"
    r"(?P<value>[+-]?[0-9]+(?:\.[0-9]+)?) *(?P<unit>ms|毫秒|s|秒)"
)


def claim_key(summary: str) -> tuple:
    match = _DURATION.fullmatch(summary)
    if match is None:
        return ("text", summary)
    unit = match["unit"]
    return ("duration", match["label"], match["value"], {"毫秒": "ms", "秒": "s"}.get(unit, unit))


def ensure_review_columns(conn):
    """Extend v1 in place. Existing immutable events keep both fields NULL."""
    def columns():
        return {row[1] for row in conn.execute("PRAGMA table_info(events)")}

    required = {"review_status", "submission_version"}
    if required <= columns():
        return
    conn.execute("BEGIN IMMEDIATE")
    try:
        present = columns()
        if "review_status" not in present:
            conn.execute("ALTER TABLE events ADD COLUMN review_status TEXT")
        if "submission_version" not in present:
            conn.execute("ALTER TABLE events ADD COLUMN submission_version INTEGER")
        conn.execute("COMMIT")
    except BaseException:
        conn.execute("ROLLBACK")
        raise


def reviewed_event(conn, topic, client, tool, args, version):
    """Check against the owner's visible feed inside the event write transaction."""
    if not ("review_status" in args or "submission_version" in args):
        if (topic["mode"] != "blind" and client != topic["owner"]
                and args.get("kind") == "proposal"):
            # Server metadata only. Do not change the caller's retry fingerprint.
            return dict(args, review_status="pending", submission_version=version + 1)
        return args

    check(client == topic["owner"], "OWNER_ONLY")
    check(topic["mode"] != "blind", "BLIND_LOCKED")
    check("review_status" in args and "submission_version" in args, "REVIEW_PAIR_REQUIRED")
    releasing = tool == "topic_assign" and args.get("assignee") == "release"
    check(releasing or (tool == "topic_checkpoint" and args.get("kind") == "decision"),
          "INVALID_REVIEW_ACTION")
    item = conn.execute(
        """SELECT e.event_id, e.client FROM feed f JOIN events e
           ON e.topic_id=f.topic_id AND e.event_id=f.event_id
           WHERE f.topic_id=? AND f.branch=? AND f.version=? AND e.subject=?
           AND e.branch=? AND e.kind IN ('proposal','progress') AND e.client<>?""",
        (topic["topic_id"], client, args["submission_version"], args["subject"], PUBLIC, client),
    ).fetchone()
    check(item is not None, "INVALID_SUBMISSION")
    if releasing:
        # Local stores may reuse a subject. Never release another round's work.
        active = conn.execute(
            "SELECT assignee, event_id FROM assignments WHERE topic_id=? AND subject=?",
            (topic["topic_id"], args["subject"]),
        ).fetchone()
        check(active is not None and active[0] == item[1] and active[1] < item[0],
              "INVALID_SUBMISSION")
    return args



def compute_state(conn: sqlite3.Connection, topic: sqlite3.Row, branch: str) -> Dict[str, Any]:
    topic_id = topic["topic_id"]
    # facts is a compact display. Never discard a second client's agreement
    # when checking later revisions by the first (or second) client.
    claims: Dict[str, Dict[str, Dict[str, Any]]] = {}
    facts: Dict[str, Any] = {}
    decisions: Dict[str, Any] = {}
    blocks: Dict[str, Any] = {}
    conflicts: Dict[str, List[Dict[str, Any]]] = {}
    refs: Dict[str, str] = {}
    latest = None
    brief = None

    reviews = {}
    for event in fetch_events(conn, topic_id, branch, canonical=True):
        subject = event["subject"]
        kind = event["kind"]
        if "review_status" in event:
            # Each revision has its own disposition. A later decision supersedes
            # only this submission's display, never the earlier immutable event.
            reviews[str(event["submission_version"])] = {
                key: event[key] for key in ("subject", "submission_version", "review_status",
                                             "version", "client", "created", "summary", "evidence")
            }
        if kind == "brief":
            brief = event
        if "review_status" not in event and kind in ("verified", "decision", "resolution", "blocker", "conflict"):
            item = {k: event[k] for k in ("version", "created", "client", "summary", "evidence")}
            if kind == "resolution":
                conflicts.pop(subject, None)
                blocks.pop(subject, None)
                facts.pop(subject, None)
                claims.pop(subject, None)
                decisions[subject] = item
            elif kind == "blocker":
                blocks[subject] = item
            elif kind == "conflict":
                group = conflicts.setdefault(subject, [])
                old = facts.get(subject) or decisions.get(subject)
                if old and not group:
                    group.append(old)
                group.append(item)
            else:
                # A resolution resets earlier claims and becomes the new
                # baseline. Only a resolution clears a pending disagreement.
                current = claims.setdefault(subject, {})
                if kind == "verified":
                    current[item["client"]] = item
                    facts[subject] = item
                else:
                    decisions[subject] = item
                if subject in conflicts:
                    conflicts[subject].append(item)
                else:
                    others = list(current.values())
                    if subject in decisions:
                        others.append(decisions[subject])
                    key = claim_key(item["summary"])
                    different = [v for v in others if claim_key(v["summary"]) != key]
                    if different:
                        conflicts[subject] = [*different, item]
        if "reference" in event:
            refs[subject] = event["reference"]
        latest = event

    for subject in conflicts:
        facts.pop(subject, None)
        decisions.pop(subject, None)

    assignments = (
        {}
        if is_blind(topic)
        else dict(
            conn.execute(
                "SELECT subject, assignee FROM assignments WHERE topic_id=? ORDER BY subject",
                (topic_id,),
            ).fetchall()
        )
    )
    return {
        "latest": latest,
        "brief": brief,
        "verified": facts,
        "decisions": decisions,
        "blockers": blocks,
        "conflicts": conflicts,
        "assignments": assignments,
        "references": refs,
        **({"reviews": reviews} if reviews else {}),
    }


def compact_state(raw: Dict[str, Any]) -> Dict[str, Any]:
    out: Dict[str, Any] = {"latest": raw["latest"]}
    if raw["brief"]:
        out["brief"] = raw["brief"]
    omitted: Dict[str, int] = {}
    for name, values in raw.items():
        if name in ("latest", "brief"):
            continue
        if name == "assignments":
            # Assignment ownership must never be inferred from a truncated list.
            out[name] = dict(values)
            continue
        pairs = list(values.items())
        if name in ("verified", "decisions", "blockers", "reviews"):
            pairs.sort(key=lambda p: p[1]["version"])
        if len(pairs) > 6:
            omitted[name] = len(pairs) - 6
        out[name] = dict(pairs[-6:])
        if name == "conflicts":
            for key, group in out[name].items():
                if len(group) > 2:
                    omitted["conflicts." + key] = len(group) - 2
                    out[name][key] = [group[0], group[-1]]
    if omitted:
        out["omitted"] = omitted
    return out


def fanout(conn: sqlite3.Connection, topic_id: str, branch: str, event_id: int) -> int:
    ver = head(conn, topic_id, branch) + 1
    conn.execute("INSERT INTO feed VALUES(?,?,?,?)", (topic_id, branch, ver, event_id))
    conn.execute(
        "UPDATE branches SET version=? WHERE topic_id=? AND branch=?", (ver, topic_id, branch)
    )
    return ver


def append_event(
    conn: sqlite3.Connection,
    topic_id: str,
    branch: str,
    client: str,
    args: Dict[str, Any],
    kind: str,
    digest: str,
    tz_mode: str = "local",
) -> Tuple[int, int]:
    cur = conn.execute(
        """INSERT INTO events(topic_id,branch,client,session_id,request_id,fingerprint,
           created,kind,subject,summary,evidence,next_step,reference,assignee,review_status,submission_version)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            topic_id,
            branch,
            client,
            args["session_id"],
            args["request_id"],
            digest,
            clock(tz_mode),
            kind,
            args.get("subject", "topic"),
            args["summary"],
            args["evidence"],
            args.get("next_step", ""),
            args.get("reference", ""),
            args.get("assignee", ""),
            args.get("review_status"),
            args.get("submission_version"),
        ),
    )
    event_id = int(cur.lastrowid)
    if branch == PUBLIC:
        for row in conn.execute(
            "SELECT branch FROM branches WHERE topic_id=? ORDER BY branch", (topic_id,)
        ).fetchall():
            fanout(conn, topic_id, row[0], event_id)
        ver = head(conn, topic_id, PUBLIC)
        conn.execute("UPDATE topics SET version=?, dirty=1 WHERE topic_id=?", (ver, topic_id))
    else:
        ver = fanout(conn, topic_id, branch, event_id)
    return ver, event_id


def verify_integrity(conn: sqlite3.Connection) -> Dict[str, Any]:
    """Run SQLite integrity, foreign-key, and branch/feed continuity checks."""
    ic = conn.execute("PRAGMA integrity_check").fetchall()
    check(len(ic) == 1 and ic[0][0] == "ok", "INTEGRITY_FAILED", detail=[r[0] for r in ic])
    fk = conn.execute("PRAGMA foreign_key_check").fetchall()
    check(len(fk) == 0, "FOREIGN_KEY_FAILED", count=len(fk))
    bad_branches = conn.execute(
        """SELECT b.topic_id, b.branch, b.version,
                  (SELECT COUNT(*) FROM feed f WHERE f.topic_id=b.topic_id AND f.branch=b.branch) AS cnt
           FROM branches b
           WHERE b.version <> (SELECT COUNT(*) FROM feed f WHERE f.topic_id=b.topic_id AND f.branch=b.branch)"""
    ).fetchall()
    check(len(bad_branches) == 0, "FEED_MISMATCH", count=len(bad_branches))
    topic_count = int(conn.execute("SELECT COUNT(*) FROM topics").fetchone()[0])
    event_count = int(conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])
    return {"ok": True, "topics": topic_count, "events": event_count}


class Store:
    def __init__(
        self,
        data_dir: Path,
        views_dir: Path,
        *,
        initialize: bool = False,
        lang: str = "en",
        tz: str = "local",
    ) -> None:
        check(lang in LANGUAGES, "BAD_CONFIG", field="lang")
        check(tz in ("local", "utc"), "BAD_CONFIG", field="tz")
        self.data = private_dir(data_dir, create=initialize)
        self.views = views_dir
        self.lang = lang
        self.tz = tz
        self.path = self.data / "topics.sqlite3"
        for suffix in ("", "-wal", "-shm", "-journal"):
            candidate = self.data / (self.path.name + suffix)
            check(not candidate.is_symlink(), "UNSAFE_FILE")
            if candidate.exists():
                st = candidate.stat()
                check(
                    candidate.is_file()
                    and st.st_uid == os.getuid()
                    and (st.st_mode & 0o077) == 0
                    and st.st_nlink == 1,
                    "UNSAFE_FILE",
                )
        existed = self.path.exists()
        check(existed or initialize, "NOT_INITIALIZED", data_dir=str(self.data))
        uri = self.path.as_uri() + ("?mode=rw" if existed else "?mode=rwc")
        self.c = sqlite3.connect(uri, uri=True, isolation_level=None, timeout=8)
        self.c.row_factory = sqlite3.Row
        self.c.execute("PRAGMA foreign_keys=ON")
        self.c.execute("PRAGMA trusted_schema=OFF")
        if not existed:
            self.c.execute("PRAGMA journal_mode=WAL")
            self.c.executescript((BASE / "schema.sql").read_text(encoding="utf-8"))
            os.chmod(self.path, 0o600)
        check(self.c.execute("PRAGMA user_version").fetchone()[0] == 1, "SCHEMA_MISMATCH")
        tables = {
            row[0]
            for row in self.c.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        check(
            {"topics", "branches", "events", "feed", "assignments", "client_cursors"} <= tables,
            "SCHEMA_MISMATCH",
        )
        self.c.execute("PRAGMA synchronous=FULL")
        ensure_review_columns(self.c)

    def close(self) -> None:
        self.c.close()

    @contextmanager
    def tx(self, write: bool = True) -> Iterator[sqlite3.Connection]:
        self.c.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        try:
            yield self.c
            self.c.commit()
        except BaseException:
            self.c.rollback()
            raise

    def create(
        self,
        topic_id: str,
        title: str,
        goal: str,
        scope: str,
        template: str,
        mode: str,
        visibility: str,
        owner: str,
        summary: str,
        evidence: str,
        next_step: str,
        members: Sequence[str] = DEFAULT_CLIENTS,
        reference: str = "",
    ) -> None:
        check(bool(re.fullmatch(ID, topic_id)) and ".." not in topic_id, "BAD_TOPIC", field="topic_id")
        check(template in TEMPLATES, "BAD_TOPIC", field="template")
        check(mode in MODES, "BAD_TOPIC", field="mode")
        check(visibility in VISIBILITIES, "BAD_TOPIC", field="visibility")
        unique_members: List[str] = []
        for m in members:
            check_client_name(m)
            if m not in unique_members:
                unique_members.append(m)
        check_client_name(owner)
        check(owner in unique_members, "BAD_TOPIC", field="owner")
        for fname, val in (
            ("title", title),
            ("goal", goal),
            ("scope", scope),
            ("summary", summary),
            ("evidence", evidence),
            ("next_step", next_step),
        ):
            check(
                isinstance(val, str) and bool(val.strip()) and len(val) <= 300 and len(val.splitlines()) == 1,
                "BAD_TOPIC",
                field=fname,
            )
        with self.tx() as conn:
            check(
                conn.execute("SELECT 1 FROM topics WHERE topic_id=?", (topic_id,)).fetchone() is None,
                "ALREADY_EXISTS",
            )
            conn.execute(
                """INSERT INTO topics(topic_id,title,goal,scope,template,mode,visibility,owner)
                   VALUES(?,?,?,?,?,?,?,?)""",
                (topic_id, title, goal, scope, template, mode, visibility, owner),
            )
            for branch in [*unique_members, PUBLIC]:
                conn.execute("INSERT INTO branches(topic_id,branch) VALUES(?,?)", (topic_id, branch))
            payload = {
                "session_id": "local-admin",
                "request_id": "local-create",
                "summary": summary.strip(),
                "evidence": evidence.strip(),
                "next_step": next_step.strip(),
                "reference": reference.strip(),
            }
            append_event(
                conn,
                topic_id,
                PUBLIC,
                "local-admin",
                payload,
                "created",
                fingerprint("create", payload),
                self.tz,
            )

    def list_topics(self, conn: sqlite3.Connection, client: str, args: Dict[str, Any]) -> Dict[str, Any]:
        rows = conn.execute(
            """SELECT t.* FROM topics t JOIN branches b ON t.topic_id=b.topic_id
               WHERE b.branch=? AND (? OR NOT t.closed) ORDER BY t.topic_id""",
            (client, bool(args.get("include_closed", False))),
        ).fetchall()
        items = []
        for topic in rows:
            if topic["visibility"] not in SHAREABLE:
                continue
            last = fetch_events(conn, topic["topic_id"], client, limit=1, last=True)[0]
            items.append(
                {
                    **{k: topic[k] for k in ("topic_id", "title", "mode", "owner", "closed", "revealed")},
                    "version": last["version"],
                    "summary": last["summary"],
                    "updated": last["created"],
                }
            )
        return {"ok": True, "client": client, "topics": items}

    def read_topic(
        self, conn: sqlite3.Connection, topic: sqlite3.Row, client: str, args: Dict[str, Any]
    ) -> Dict[str, Any]:
        topic_id = topic["topic_id"]
        key = (topic_id, client, args["session_id"])
        ver = head(conn, topic_id, client)
        delta = "since_version" in args or bool(args.get("use_cursor", False))
        prev = conn.execute(
            "SELECT version FROM client_cursors WHERE topic_id=? AND client=? AND session_id=?",
            key,
        ).fetchone()
        since = int(args.get("since_version", prev[0] if prev else 0))
        check(0 <= since <= ver, "INVALID_CURSOR", version=ver)
        limit = int(args.get("limit", 5))
        if delta:
            history = fetch_events(conn, topic_id, client, after=since, limit=limit)
            end = int(history[-1]["version"]) if history else since
        else:
            history = fetch_events(conn, topic_id, client, limit=limit, last=True)[::-1]
            end = ver
        conn.execute(
            """INSERT INTO client_cursors VALUES(?,?,?,?)
               ON CONFLICT(topic_id,client,session_id)
               DO UPDATE SET version=max(client_cursors.version,excluded.version)""",
            (*key, end),
        )
        out: Dict[str, Any] = {
            "ok": True,
            "client": client,
            "topic": topic_info(topic),
            "version": ver,
            "events": history,
            "next_since_version": end,
            "has_more": end < ver,
        }
        if "receipt_request_id" in args:
            row = conn.execute(
                """SELECT f.version FROM feed f JOIN events e
                   ON e.event_id=f.event_id AND e.topic_id=f.topic_id
                   WHERE f.topic_id=? AND f.branch=? AND e.client=? AND e.request_id=?""",
                (topic_id, client, client, args["receipt_request_id"]),
            ).fetchone()
            out["receipt"] = {"found": False} if row is None else {"found": True, "version": row[0]}
        if not delta:
            out["state"] = compact_state(compute_state(conn, topic, client))
        return out

    def mutate(
        self, conn: sqlite3.Connection, topic: sqlite3.Row, client: str, tool: str, args: Dict[str, Any]
    ) -> Dict[str, Any]:
        topic_id = topic["topic_id"]
        ver = head(conn, topic_id, client)
        digest = fingerprint(tool, args)
        old = conn.execute(
            """SELECT e.fingerprint, f.version FROM events e JOIN feed f ON e.event_id=f.event_id
               WHERE e.topic_id=? AND e.client=? AND e.request_id=? AND f.branch=?""",
            (topic_id, client, args["request_id"], client),
        ).fetchone()
        if old is not None:
            check(old[0] == digest, "REQUEST_REUSED")
            return {"ok": True, "replayed": True, "version": int(old[1]), "current_version": ver}

        check(not topic["closed"], "CLOSED")
        check(args["base_version"] == ver, "VERSION_CONFLICT", version=ver)

        who = ""
        sub = args.get("subject", "")
        if tool == "topic_checkpoint":
            kind = args["kind"]
            if kind == "brief":
                check(topic["owner"] == client, "OWNER_ONLY")
                check(is_blind(topic) and sub == "brief", "INVALID_BRIEF")
                check(
                    conn.execute(
                        "SELECT 1 FROM events WHERE topic_id=? AND branch<>? LIMIT 1",
                        (topic_id, PUBLIC),
                    ).fetchone()
                    is None,
                    "BRIEF_LOCKED",
                )
            elif is_blind(topic):
                has_brief = (
                    conn.execute(
                        "SELECT 1 FROM events WHERE topic_id=? AND kind='brief' LIMIT 1",
                        (topic_id,),
                    ).fetchone()
                    is not None
                )
                check(has_brief, "BRIEF_REQUIRED")
            if kind in ("decision", "resolution"):
                check(topic["owner"] == client and not is_blind(topic), "OWNER_ONLY")
            if kind == "resolution":
                current = compute_state(conn, topic, client)
                check(sub in current["conflicts"] or sub in current["blockers"], "NO_OPEN_ISSUE")
        else:
            check(topic["owner"] == client, "OWNER_ONLY")
            check(not is_blind(topic), "BLIND_LOCKED")
            if tool == "topic_assign":
                kind = "assignment"
                who = args["assignee"]
                existing = conn.execute(
                    "SELECT assignee FROM assignments WHERE topic_id=? AND subject=?",
                    (topic_id, sub),
                ).fetchone()
                if who == "release":
                    check(existing is not None, "NOT_ASSIGNED")
                else:
                    check(existing is None, "ALREADY_ASSIGNED")
                    authorize(conn, topic_id, who)
            else:
                kind = "closed"
                current = compute_state(conn, topic, client)
                check(not current["conflicts"] and not current["blockers"], "OPEN_ISSUES")
                check(not current["assignments"], "ACTIVE_ASSIGNMENTS")

        args = reviewed_event(conn, topic, client, tool, args, ver)
        target_branch = client if is_blind(topic) and kind != "brief" else PUBLIC
        new_ver, event_id = append_event(
            conn, topic_id, target_branch, client, args, kind, digest, self.tz
        )
        if kind == "assignment":
            if who == "release":
                conn.execute(
                    "DELETE FROM assignments WHERE topic_id=? AND subject=?", (topic_id, sub)
                )
            else:
                conn.execute(
                    "INSERT INTO assignments VALUES(?,?,?,?)", (topic_id, sub, who, event_id)
                )
        if kind == "closed":
            conn.execute("UPDATE topics SET closed=1 WHERE topic_id=?", (topic_id,))

        out: Dict[str, Any] = {
            "ok": True,
            "replayed": False,
            "version": new_ver,
            "current_version": new_ver,
        }
        if kind in ("verified", "conflict", "decision"):
            out["conflict"] = sub in compute_state(conn, topic, client)["conflicts"]
        return out

    def call(
        self, client: str, tool: str, args: Dict[str, Any], *, can_render: bool = True
    ) -> Dict[str, Any]:
        check_client_name(client)
        validate(tool, args)
        is_read = tool in ("topic_list", "topic_read")
        private_write = False
        with self.tx(write=tool != "topic_list") as conn:
            if tool == "topic_list":
                result = self.list_topics(conn, client, args)
                dirty = any(
                    conn.execute(
                        "SELECT dirty FROM topics WHERE topic_id=?", (row["topic_id"],)
                    ).fetchone()[0]
                    for row in result["topics"]
                )
            else:
                topic = authorize(conn, args["topic_id"], client)
                if tool == "topic_read":
                    result = self.read_topic(conn, topic, client, args)
                    dirty = bool(topic["dirty"])
                else:
                    result = self.mutate(conn, topic, client, tool, args)
                    private_write = is_blind(topic) and args.get("kind") != "brief"
                    dirty = not private_write and bool(
                        conn.execute(
                            "SELECT dirty FROM topics WHERE topic_id=?", (topic["topic_id"],)
                        ).fetchone()[0]
                    )
        result["client"] = client
        if not is_read and private_write:
            result["projection"] = "private"
        elif not dirty:
            result["projection"] = "ready"
        elif can_render:
            result["projection"] = self.flush()
        else:
            result["projection"] = "pending"
        return result

    def flush(self, force: bool = False) -> str:
        try:
            from topicboard_hub.renderer import publish

            with self.tx() as conn:
                if force:
                    conn.execute("UPDATE topics SET dirty=1")
                publish(conn, self.views, lang=self.lang)
                conn.execute("UPDATE topics SET dirty=0")
            return "ready"
        except Problem as exc:
            print(
                f"TopicBoard Hub render pending ({exc.body.get('error')}): {exc.body}",
                file=sys.stderr,
            )
            return "pending"
        except Exception as exc:
            print(
                f"TopicBoard Hub render pending ({type(exc).__name__}): {exc}",
                file=sys.stderr,
            )
            return "pending"

    def backup_local(self) -> Path:
        target = private_dir(self.data / "backups")
        prefix = clock(self.tz)[:19].replace(":", "-") + "-"
        fd, raw_path = tempfile.mkstemp(prefix=prefix, suffix=".partial", dir=target)
        os.close(fd)
        dest_conn = sqlite3.connect(raw_path)
        try:
            self.c.backup(dest_conn)
            dest_conn.execute("PRAGMA journal_mode=DELETE")
            verify_integrity(dest_conn)
        except BaseException:
            dest_conn.close()
            for suffix in ("", "-wal", "-shm", "-journal"):
                orphan = raw_path + suffix
                if os.path.lexists(orphan):
                    os.unlink(orphan)
            raise
        else:
            dest_conn.close()
            for suffix in ("-wal", "-shm", "-journal"):
                orphan = raw_path + suffix
                if os.path.lexists(orphan):
                    os.unlink(orphan)
        dest = Path(raw_path).with_suffix(".sqlite3")
        os.chmod(raw_path, 0o400)
        os.rename(raw_path, dest)
        return dest
