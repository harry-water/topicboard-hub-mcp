"""Transport contract, input validation, redaction gate, and filesystem safety checks."""
from __future__ import annotations

import hashlib
import os
import re
import unicodedata
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from topicboard_hub import __version__

BASE = Path(__file__).resolve().parent
DEFAULT_CLIENTS = ("claude", "codex", "antigravity", "worker")
SHAREABLE = ("public", "shared")
VISIBILITIES = ("public", "shared", "restricted", "private")
MODES = ("relay", "parallel", "blind")
HUB_MODES = ("relay", "parallel")
TEMPLATES = ("project", "technical", "writing", "research")
LANGUAGES = ("en", "zh")
REDACTION_POLICIES = ("strict", "relaxed", "off")
PUBLIC = "@"
RESERVED_CLIENTS = frozenset({PUBLIC, "release", "local-admin", "hub-admin"})
RELEASE = __version__
ID = r"^[a-z0-9][a-z0-9._-]{0,63}$"
REF_ID = r"^[a-z0-9][a-z0-9._-]{0,63}$"
TOKEN_RE = re.compile(r"^[0-9a-f]{64}$")

KINDS = (
    "brief",
    "progress",
    "verified",
    "proposal",
    "decision",
    "blocker",
    "conflict",
    "resolution",
)
MEMBER_ALLOWED_KINDS = frozenset({"proposal", "progress", "blocker"})

# Best-effort redaction guardrails against accidental leaks of local paths, URLs, emails, and common credentials.
_COMMON_SECRET_PATTERNS = (
    r"/Users/|/home/|/root/|/etc/|/var/|(?:^|[\s(\"'`])~/|[A-Z]:\\"
    r"|[\w.+-]+@[\w.-]+\."
    r"|BEGIN [A-Z0-9 ]*KEY"
    r"|Bearer\s"
    r"|(?:token|cookie|password|secret)\s*[:=]"
    r"|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"
    r"|sk-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
    r"|[0-9a-f]{48,}"
)
_REDACT_STRICT_RE = re.compile(r"(?i)(?:[a-z][a-z0-9+.-]*://|" + _COMMON_SECRET_PATTERNS + r")")
_REDACT_RELAXED_RE = re.compile(r"(?i)(?:(?:file|ssh|s3)://|" + _COMMON_SECRET_PATTERNS + r")")


def unique_pairs(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    """JSON object_pairs_hook that rejects duplicate keys."""
    out: Dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate field")
        out[key] = value
    return out


class Problem(Exception):
    def __init__(self, code: str, **fields: Any) -> None:
        super().__init__(code)
        self.body: Dict[str, Any] = {"ok": False, "error": code, **fields}


def check(condition: Any, code: str, **fields: Any) -> None:
    if not condition:
        raise Problem(code, **fields)


def check_client_name(name: str) -> None:
    check(
        isinstance(name, str)
        and bool(re.fullmatch(ID, name))
        and ".." not in name
        and name not in RESERVED_CLIENTS,
        "INVALID_CLIENT",
        client=name,
    )


def check_topic_id(topic_id: str) -> None:
    check(
        isinstance(topic_id, str)
        and bool(re.fullmatch(ID, topic_id))
        and ".." not in topic_id,
        "BAD_TOPIC",
    )


def check_prefix(prefix: str) -> None:
    if prefix == "":
        return
    check(
        isinstance(prefix, str)
        and 1 <= len(prefix) <= 24
        and bool(re.fullmatch(r"^[a-z0-9][a-z0-9._-]*$", prefix))
        and ".." not in prefix,
        "BAD_CONFIG",
        field="topic_prefix",
    )


def matches_remote_topic(
    topic_id: Any,
    topic_prefix: str = "hub-",
    legacy_topics: Sequence[str] = (),
) -> bool:
    if not isinstance(topic_id, str) or not re.fullmatch(ID, topic_id) or ".." in topic_id:
        return False
    if topic_id in legacy_topics:
        return True
    if not topic_prefix:
        return True
    return topic_id.startswith(topic_prefix) and len(topic_id) > len(topic_prefix)


def sha256_file(path: Path) -> str:
    """Compute SHA-256 hex digest of a file (compatible with Python 3.9+)."""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def redact_payload(args: Dict[str, Any], *, policy: str = "strict") -> None:
    check(policy in REDACTION_POLICIES, "BAD_CONFIG", field="redaction")
    if policy == "off":
        return
    pattern = _REDACT_STRICT_RE if policy == "strict" else _REDACT_RELAXED_RE
    for field in ("title", "goal", "scope", "summary", "evidence", "next_step", "reference"):
        val = args.get(field, "")
        if isinstance(val, str) and val:
            check(not pattern.search(val), "REDACT_FIRST", field=field)


def ident(hint: str) -> Dict[str, Any]:
    return {"type": "string", "pattern": ID, "maxLength": 64, "description": hint}


def line(n: int, hint: str) -> Dict[str, Any]:
    return {"type": "string", "minLength": 1, "maxLength": n, "description": hint}


def num(minimum: int = 0, maximum: int = 2147483647) -> Dict[str, Any]:
    return {"type": "integer", "minimum": minimum, "maximum": maximum}


def spec(name: str, desc: str, properties: Dict[str, Any], required: List[str]) -> Dict[str, Any]:
    return {
        "name": "topic_" + name,
        "description": desc,
        "inputSchema": {
            "type": "object",
            "properties": properties,
            "required": required,
            "additionalProperties": False,
        },
    }


_KEY = {
    "topic_id": ident("Topic identifier"),
    "session_id": ident("Stable anonymous short ID for this session; distinct per session"),
}
_COMMON = {
    **_KEY,
    "base_version": num(1),
    "request_id": ident("Unique ID for this mutation; reuse exact ID and payload on retry"),
    "summary": line(240, "Concise outcome or intent; do not paste paths, URLs, secrets, or raw logs"),
    "evidence": line(220, "Verifiable basis such as test output, short commit hash, version, or receipt"),
}
_EXTRA = {
    "next_step": line(160, "Next action or unblock condition"),
    "reference": line(160, "On remote topics only the topic owner may set this artifact ID or version. Members use evidence."),
}
_SUBJECT = ident("Stable key shared by events referring to the same fact, blocker, or task")

_REVIEW = {
    "review_status": {
        "type": "string",
        "enum": ["pending", "received", "accepted", "partially_accepted", "rejected"],
        "description": "Owner only. Pair with submission_version on decision or release. Explain scope in summary.",
    },
    "submission_version": dict(num(1), description="Exact version of the member proposal or progress on this subject."),
}

BASE_TOOLS: List[Dict[str, Any]] = [
    spec(
        "list",
        "List active topics visible to this client. Read-only overview; does not claim or assign tasks.",
        {"include_closed": {"type": "boolean"}},
        [],
    ),
    spec(
        "read",
        "Read visible state, state.reviews by submission version, and recent events. Missing status is unknown. Pass since_version or use_cursor for delta paging via next_since_version.",
        {
            **_KEY, "since_version": num(), "use_cursor": {"type": "boolean"}, "limit": num(1, 20),
            "receipt_request_id": ident("Optional. Check the committed version of your own request on this topic."),
        },
        list(_KEY),
    ),
    spec(
        "checkpoint",
        "Record an evidence-backed checkpoint. On remote topics only the topic owner can set reference. Assigned members use evidence and submit proposal/progress/blocker. Owner: use kind=decision with review_status and submission_version to record a review without releasing. Read latest version first.",
        {
            **_COMMON,
            "subject": _SUBJECT,
            "kind": {"type": "string", "enum": list(KINDS)},
            **_REVIEW,
            **_EXTRA,
        },
        [*_COMMON, "subject", "kind", "next_step"],
    ),
    spec(
        "assign",
        "Owner-only: record or release a task assignment (assignee='release', optionally with review_status and submission_version). Release alone does not imply acceptance. Use a fresh subject ID for a new assignment round after release. Does not dispatch or invoke other agents.",
        {
            **_COMMON,
            "subject": _SUBJECT,
            "assignee": ident("Member client name to assign, or 'release' to clear"),
            **_REVIEW,
            **_EXTRA,
        },
        [*_COMMON, "subject", "assignee"],
    ),
    spec(
        "close",
        "Owner-only: close a topic once all blockers, conflicts, and assignments are resolved.",
        {**_COMMON, **_EXTRA},
        list(_COMMON),
    ),
]

CREATE_TOOL: Dict[str, Any] = spec(
    "create",
    "Hub owner-only: create a new remote hub topic with explicit member list and redacted brief. Does not grant external execution or file access.",
    {
        **_KEY,
        "request_id": ident("Unique ID for topic creation; reuse exact ID and payload on retry"),
        "title": line(80, "Short topic title"),
        "goal": line(220, "Concise topic goal"),
        "scope": line(220, "Authorized scope and boundaries"),
        "members": line(256, "Comma-separated member client IDs (must include hub admin and creator)"),
        "template": {"type": "string", "enum": list(TEMPLATES)},
        "mode": {"type": "string", "enum": list(HUB_MODES)},
        "summary": line(240, "Approved redacted brief shared with all selected members"),
        "evidence": line(220, "Brief version and approval source"),
        "next_step": line(160, "Immediate next step"),
        "reference": ident("Pinned brief artifact/version identifier"),
    },
    [
        "topic_id",
        "session_id",
        "request_id",
        "title",
        "goal",
        "scope",
        "members",
        "template",
        "mode",
        "summary",
        "evidence",
        "next_step",
        "reference",
    ],
)

ALL_TOOLS: List[Dict[str, Any]] = [*BASE_TOOLS, CREATE_TOOL]
SCHEMAS: Dict[str, Dict[str, Any]] = {t["name"]: t["inputSchema"] for t in ALL_TOOLS}


def tools_for_client(*, can_create: bool) -> List[Dict[str, Any]]:
    return list(ALL_TOOLS) if can_create else list(BASE_TOOLS)


def validate(tool: str, args: Any) -> None:
    check(tool in SCHEMAS, "UNKNOWN_TOOL")
    schema = SCHEMAS[tool]
    check(
        type(args) is dict and set(schema["required"]) <= args.keys() <= schema["properties"].keys(),
        "BAD_FIELDS",
        required=schema["required"],
    )
    for key, value in args.items():
        prop = schema["properties"][key]
        expected_type = {"integer": int, "string": str, "boolean": bool}[prop["type"]]
        valid = type(value) is expected_type
        if valid and type(value) is int:
            valid = prop["minimum"] <= value <= prop["maximum"]
        if valid and type(value) is str:
            valid = (
                0 < len(value) <= prop.get("maxLength", 64)
                and value == value.strip()
                and not any(unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Zl", "Zp") for ch in value)
                and ("enum" not in prop or value in prop["enum"])
                and ("pattern" not in prop or (bool(re.fullmatch(prop["pattern"], value)) and ".." not in value))
            )
        check(valid, "BAD_VALUE", field=key)
    check(not (args.get("use_cursor") and "since_version" in args), "AMBIGUOUS_CURSOR")


def private_dir(path: Path, create: bool = True) -> Path:
    """Ensure a directory is real (not a symlink), owned by current user, and mode 0700."""
    check(path.is_absolute(), "UNSAFE_DIRECTORY", path=str(path), hint="Path must be absolute.")
    check(not path.is_symlink(), "UNSAFE_DIRECTORY", path=str(path), hint="Directory must not be a symlink.")
    if create:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
    check(
        path.exists() and not path.is_symlink(),
        "UNSAFE_DIRECTORY",
        path=str(path),
        hint="Directory does not exist or is a symlink.",
    )
    st = path.stat()
    check(
        path.is_dir() and st.st_uid == os.getuid() and (st.st_mode & 0o077) == 0,
        "UNSAFE_DIRECTORY",
        path=str(path),
        hint=f"Directory must be owned by you with mode 0700 (try: chmod 700 {path}).",
    )
    return path


def private_file(path: Path) -> Path:
    """Ensure a file is real (not a symlink), owned by current user, mode 0600/0400, nlink==1."""
    check(not path.is_symlink() and path.is_file(), "UNSAFE_FILE", path=str(path))
    st = path.stat()
    check(
        st.st_uid == os.getuid() and (st.st_mode & 0o077) == 0 and st.st_nlink == 1,
        "UNSAFE_FILE",
        path=str(path),
    )
    return path


def safe_config_file(path: Path) -> Path:
    """Ensure a non-secret config/hash file is real, nlink==1, and not group/world-writable."""
    check(not path.is_symlink() and path.is_file(), "UNSAFE_FILE", path=str(path))
    st = path.stat()
    check(st.st_nlink == 1, "UNSAFE_FILE", path=str(path))
    uid = os.getuid()
    if uid == 0:
        check((st.st_mode & 0o022) == 0, "UNSAFE_FILE", path=str(path))
    elif st.st_uid == uid:
        check((st.st_mode & 0o077) == 0, "UNSAFE_FILE", path=str(path))
    elif st.st_uid == 0:
        check((st.st_mode & 0o022) == 0, "UNSAFE_FILE", path=str(path))
    else:
        check(False, "UNSAFE_FILE", path=str(path))
    return path


def check_ssh_host(host: str, *, field: str = "host") -> str:
    """Reject empty, whitespace, control, or leading-dash option-shaped SSH host arguments."""
    check(
        isinstance(host, str)
        and 1 <= len(host) <= 255
        and host == host.strip()
        and not host.startswith("-")
        and not any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in host),
        "BAD_CONFIG",
        field=field,
    )
    return host


def check_token_value(token: Any) -> str:
    check(type(token) is str and bool(TOKEN_RE.fullmatch(token)), "DENIED")
    return token


def read_token_file(path: Path) -> str:
    """Read a 64-hex client auth token with strict POSIX permission checks."""
    check(not path.is_symlink() and path.is_file(), "CLIENT_CONFIG")
    st = path.stat()
    check(st.st_uid == os.getuid() and (st.st_mode & 0o077) == 0 and st.st_nlink == 1, "CLIENT_CONFIG")
    raw = path.read_text(encoding="utf-8").strip()
    check(bool(TOKEN_RE.fullmatch(raw)), "CLIENT_CONFIG")
    return raw
