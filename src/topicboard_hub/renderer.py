"""Non-authoritative, rebuildable read-only Markdown views (0400 atomic snapshots)."""
from __future__ import annotations

import html
import os
import re
import sqlite3
import tempfile
from pathlib import Path
from typing import Any, Dict, List

from topicboard_hub.policy import ID, PUBLIC, SHAREABLE, check, private_dir
from topicboard_hub.storage import compact_state, compute_state, fetch_events, is_blind

MARK = "<!-- topicboard-hub/1 managed view -->"

STRINGS: Dict[str, Dict[str, Any]] = {
    "en": {
        "kinds": {
            "brief": "Shared Brief",
            "created": "Created",
            "verified": "Verified",
            "conflict": "Conflict",
            "resolution": "Resolved",
            "progress": "Progress",
            "decision": "Decision",
            "blocker": "Blocker",
            "proposal": "Proposal",
            "assignment": "Assignment",
            "revealed": "Revealed",
            "closed": "Closed",
        },
        "modes": {"relay": "Relay", "parallel": "Parallel", "blind": "Blind Eval"},
        "templates": {
            "technical": "Technical",
            "project": "Project",
            "writing": "Writing",
            "research": "Research",
        },
        "status_closed": "Closed",
        "status_blind": "Unrevealed (shared brief only)",
        "status_active": "Active",
        "h_goal": "## Goal & Authorized Scope",
        "h_owner": "## Owner, Members & Assignments",
        "owner_line": "Owner: `{owner}` · Members: {members}. Assignments record ownership only and never auto-dispatch.",
        "h_brief": "## Shared Brief",
        "h_verified": "## Verified Facts & Recorded Decisions",
        "none": "None yet.",
        "h_open": "## Open Blockers & Conflicts",
        "blocker_tag": "Blocker",
        "conflict_tag": "Conflict",
        "none_open": "None open.",
        "h_next": "## Next Step",
        "next_closed": "Review `REVIEW.md` before publishing or archiving.",
        "next_default": "Check latest events and coordinate with the topic owner.",
        "h_refs": "## Evidence & References",
        "omitted": "Older entries folded in summary; see full log for complete history.",
        "footer": "[Checkpoint Log](LOG.md) · [Topic Index](../INDEX.md) · Read-only snapshot; verify live state before taking action.",
        "log_suffix": " · Checkpoint Log",
        "back_state": "[Back to State](STATE.md)",
        "lbl_evidence": "Evidence",
        "lbl_assignee": "Assignee",
        "lbl_next": "Next step",
        "lbl_ref": "Reference",
        "idx_title": "# TopicBoard Hub · Shared Topics",
        "idx_intro": "Read-only snapshots rendered from the SQLite hub authority.",
        "idx_empty": "No shareable topics yet.",
        "review_title": "# Close Review · Pending Human Sign-off",
        "review_intro": "Not published or archived automatically. Verify authorization, redaction, evidence, and versions first.",
        "view_log": "[View Checkpoint Log](LOG.md)",
    },
    "zh": {
        "kinds": {
            "brief": "公共题面",
            "created": "建档",
            "verified": "已报实测",
            "conflict": "证据冲突",
            "resolution": "已处理",
            "progress": "进度",
            "decision": "已登记决定",
            "blocker": "阻塞",
            "proposal": "待评估",
            "assignment": "分工",
            "revealed": "揭晓",
            "closed": "结案",
        },
        "modes": {"relay": "接力", "parallel": "并行", "blind": "独立盲测"},
        "templates": {
            "technical": "技术部署",
            "project": "项目协作",
            "writing": "文章协作",
            "research": "研究调研",
        },
        "status_closed": "已结案",
        "status_blind": "未揭晓，仅显示公共题面",
        "status_active": "进行中",
        "h_goal": "## 目标与本次授权范围",
        "h_owner": "## 负责人、参与成员与分工",
        "owner_line": "负责人：`{owner}` · 成员：{members}。分工登记不会自动派单。",
        "h_brief": "## 公共题面",
        "h_verified": "## 已核记录与已登记决定",
        "none": "暂无。",
        "h_open": "## 未决事项与已知限制",
        "blocker_tag": "阻塞",
        "conflict_tag": "待裁决",
        "none_open": "暂无登记。",
        "h_next": "## 下一步",
        "next_closed": "请复核结案待审草稿 `REVIEW.md`。",
        "next_default": "回到最新记录核对下一步。",
        "h_refs": "## 原件、版本与验收依据",
        "omitted": "部分旧条目已折叠，详见流水。",
        "footer": "[检查点流水](LOG.md) · [主题目录](../INDEX.md) · 只读快照，执行前请核对最新状态。",
        "log_suffix": " · 检查点流水",
        "back_state": "[返回状态](STATE.md)",
        "lbl_evidence": "依据",
        "lbl_assignee": "登记对象",
        "lbl_next": "下一步",
        "lbl_ref": "原件与版本",
        "idx_title": "# TopicBoard Hub · 共享主题",
        "idx_intro": "只读快照，由 Hub 端 SQLite 权威数据库渲染生成。",
        "idx_empty": "暂无可共享主题。",
        "review_title": "# 结案复盘 · 待人工复核",
        "review_intro": "尚未自动发布或归档。请先复核授权、隐私脱敏、依据和版本号。",
        "view_log": "[查看检查点流水](LOG.md)",
    },
}


def clean(value: Any) -> str:
    return re.sub(r"([\\*_\[\]()|!~`])", r"\\\1", html.escape(str(value), quote=False))


def save_managed(folder: Path, name: str, text: str) -> None:
    dest = folder / name
    check(not dest.is_symlink(), "UNSAFE_FILE")
    if dest.exists():
        check(dest.is_file() and dest.stat().st_nlink == 1, "UNSAFE_FILE")
        with dest.open(encoding="utf-8") as fh:
            check(fh.readline().rstrip() == MARK, "FOREIGN_FILE")
    fd, tmp_path = tempfile.mkstemp(prefix=".pending-", dir=folder)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            out.write(MARK + "\n" + text.rstrip() + "\n")
            out.flush()
            os.fchmod(out.fileno(), 0o400)
            os.fsync(out.fileno())
        os.replace(tmp_path, dest)
    finally:
        if os.path.lexists(tmp_path):
            os.unlink(tmp_path)


def review_line(event: Dict[str, Any], lang: str) -> str:
    status = event["review_status"]
    if lang == "zh":
        label = {"pending": "待处理", "received": "已查收", "accepted": "已采纳",
                 "partially_accepted": "部分采纳", "rejected": "未采纳"}[status]
        return f"回稿 v{event['submission_version']} · {label}"
    return f"Submission v{event['submission_version']} · {status.replace('_', ' ')}"


def render_state_doc(
    topic: sqlite3.Row,
    digest: Dict[str, Any],
    members: List[str],
    lang: str = "en",
) -> str:
    t = STRINGS[lang]
    item = digest["latest"]
    status_label = (
        t["status_closed"]
        if topic["closed"]
        else t["status_blind"]
        if is_blind(topic)
        else t["status_active"]
    )
    members_str = ", ".join(f"`{m}`" for m in members)
    rows = [
        "# " + clean(topic["title"]),
        "",
        f"v{topic['version']} · {t['templates'][topic['template']]} · {t['modes'][topic['mode']]} · {status_label}",
        "",
        t["h_goal"],
        clean(topic["goal"]),
        "",
        clean(topic["scope"]),
        "",
        t["h_owner"],
        t["owner_line"].format(owner=topic["owner"], members=members_str),
    ]
    rows.extend(f"- {clean(k)} → `{v}`" for k, v in digest["assignments"].items())
    if digest.get("reviews"):
        rows.extend(["", "## 回稿处理" if lang == "zh" else "## Submission reviews"])
        for review in digest["reviews"].values():
            rows.append(f"- {clean(review['subject'])} · {review_line(review, lang)}"
                        f" · v{review['version']} · {clean(review['client'])}")
    if digest.get("brief"):
        brief = digest["brief"]
        rows += ["", t["h_brief"], clean(brief["summary"]), clean(brief["evidence"])]
        if brief.get("reference"):
            rows.append(clean(brief["reference"]))
    rows += [
        "",
        f"{item['created']} · `{item['client']}` · {t['kinds'][item['kind']]} · {clean(item['summary'])}",
        "",
        t["h_verified"],
    ]
    for section in ("verified", "decisions"):
        for sub, entry in digest[section].items():
            rows.append(
                f"- v{entry['version']} · `{entry['client']}` · {clean(sub)} — {clean(entry['summary'])} ({clean(entry['evidence'])})"
            )
    if not (digest["verified"] or digest["decisions"]):
        rows.append(t["none"])

    rows += ["", t["h_open"]]
    for sub, val in digest["blockers"].items():
        rows.append(f"- {t['blocker_tag']} · {clean(sub)} — {clean(val['summary'])}")
    for sub, values in digest["conflicts"].items():
        versions = " / ".join(f"v{v['version']} {v['client']}" for v in values)
        rows.append(f"- {t['conflict_tag']} · {clean(sub)} — {versions}")
    if not digest["blockers"] and not digest["conflicts"]:
        rows.append(t["none_open"])

    next_fallback = t["next_closed"] if topic["closed"] else t["next_default"]
    rows += [
        "",
        t["h_next"],
        clean(item.get("next_step", next_fallback)),
        "",
        t["h_refs"],
        clean(item["evidence"]),
    ]
    rows.extend(f"- {clean(k)} — {clean(v)}" for k, v in digest["references"].items())
    if digest.get("omitted"):
        rows += ["", t["omitted"]]
    rows += ["", t["footer"]]
    return "\n".join(rows)


def render_log_doc(topic: sqlite3.Row, history: List[Dict[str, Any]], lang: str = "en") -> str:
    t = STRINGS[lang]
    rows = ["# " + clean(topic["title"]) + t["log_suffix"], "", t["back_state"]]
    for event in history:
        rows += [
            "",
            f"## v{event['version']} · {event['created']} · `{event['client']}` · {t['kinds'][event['kind']]}",
            f"- {clean(event['subject'])} — {clean(event['summary'])}",
            f"- {t['lbl_evidence']}: {clean(event['evidence'])}",
        ]
        if "review_status" in event:
            rows.append("- " + review_line(event, lang))
        if "assignee" in event:
            rows.append(f"- {t['lbl_assignee']}: `{clean(event['assignee'])}`")
        if "next_step" in event:
            rows.append(f"- {t['lbl_next']}: {clean(event['next_step'])}")
        if "reference" in event:
            rows.append(f"- {t['lbl_ref']}: {clean(event['reference'])}")
    return "\n".join(rows)


def publish(conn: sqlite3.Connection, views: Path, lang: str = "en") -> None:
    t = STRINGS[lang]
    root = private_dir(views)
    idx = [t["idx_title"], "", t["idx_intro"]]
    count = 0
    for topic in conn.execute("SELECT * FROM topics ORDER BY closed, topic_id").fetchall():
        topic_id = topic["topic_id"]
        branches = [
            r[0]
            for r in conn.execute(
                "SELECT branch FROM branches WHERE topic_id=? ORDER BY branch", (topic_id,)
            ).fetchall()
        ]
        if topic["visibility"] not in SHAREABLE or PUBLIC not in branches:
            continue
        check(bool(re.fullmatch(ID, topic_id)) and ".." not in topic_id, "UNSAFE_DIRECTORY")
        members = [b for b in branches if b != PUBLIC]
        last = fetch_events(conn, topic_id, PUBLIC, limit=1, last=True)[0]
        count += 1
        status_tag = t["status_closed"] if topic["closed"] else t["modes"][topic["mode"]]
        idx += [
            "",
            f"## [{clean(topic['title'])}]({topic_id}/STATE.md)",
            "",
            f"{status_tag} · v{topic['version']} · {last['created']} · {clean(last['summary'])}",
        ]
        if not topic["dirty"]:
            continue
        folder = private_dir(root / topic_id)
        digest = compact_state(compute_state(conn, topic, PUBLIC))
        save_managed(folder, "LOG.md", render_log_doc(topic, fetch_events(conn, topic_id, PUBLIC), lang=lang))
        if topic["closed"]:
            review = (
                f"{t['review_title']}\n\n{t['review_intro']}\n\n"
                f"{clean(topic['title'])}\n\n{clean(last['summary'])}\n\n"
                f"{t['lbl_evidence']}: {clean(last['evidence'])}\n\n{t['view_log']}"
            )
            save_managed(folder, "REVIEW.md", review)
        save_managed(folder, "STATE.md", render_state_doc(topic, digest, members, lang=lang))
    if count == 0:
        idx += ["", t["idx_empty"]]
    save_managed(root, "INDEX.md", "\n".join(idx))
