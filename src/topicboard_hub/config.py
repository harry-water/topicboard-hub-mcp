"""Hub configuration, client SHA-256 auth store, and local-mode settings."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import socket
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Optional, Sequence, Tuple, Union

from topicboard_hub import SERVICE_NAME
from topicboard_hub.policy import (
    DEFAULT_CLIENTS,
    LANGUAGES,
    REDACTION_POLICIES,
    TOKEN_RE,
    check,
    check_client_name,
    check_prefix,
    check_topic_id,
    private_dir,
    private_file,
    safe_config_file,
)

HUB_CONFIG_FILENAME = "hub.json"
CLIENTS_AUTH_FILENAME = "clients.json"
LOCAL_CONFIG_FILENAME = "config.json"


def default_hub_data_dir() -> Path:
    xdg = os.environ.get("XDG_DATA_HOME")
    if xdg:
        return Path(xdg).expanduser() / "topicboard-hub"
    return Path.home() / ".local" / "share" / "topicboard-hub"


def default_token_dir() -> Path:
    xdg = os.environ.get("XDG_CONFIG_HOME")
    if xdg:
        return Path(xdg).expanduser() / "topicboard-hub" / "tokens"
    return Path.home() / ".config" / "topicboard-hub" / "tokens"


def default_local_data_dir() -> Path:
    xdg = os.environ.get("XDG_DATA_HOME")
    if xdg:
        return Path(xdg).expanduser() / "topicboard"
    return Path.home() / ".local" / "share" / "topicboard"


def default_local_views_dir() -> Path:
    return Path.home() / "TopicBoard"


def parse_clients(raw: Union[Sequence[str], str], *, field: str = "clients") -> Tuple[str, ...]:
    if isinstance(raw, str):
        items = [part.strip() for part in raw.split(",") if part.strip()]
    else:
        items = [str(part).strip() for part in raw if str(part).strip()]
    check(len(items) > 0, "BAD_CONFIG", field=field)
    seen = []
    for name in items:
        check_client_name(name)
        if name not in seen:
            seen.append(name)
    return tuple(seen)


def _atomic_write_text(path: Path, content: str, mode: int = 0o600) -> Path:
    check(not path.is_symlink(), "UNSAFE_FILE", path=str(path))
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    check(not path.parent.is_symlink() and path.parent.is_dir(), "UNSAFE_DIRECTORY", path=str(path.parent))
    preserve_owner = None
    effective_mode = mode
    if path.exists():
        st = path.stat()
        if os.getuid() == 0:
            preserve_owner = (st.st_uid, st.st_gid)
            # Preserve existing safe read-only-for-others mode (e.g. 0644) when replacing config files.
            if (st.st_mode & 0o022) == 0 and (st.st_mode & 0o777) != 0:
                effective_mode = st.st_mode & 0o777
    fd, raw_tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp = Path(raw_tmp)
    try:
        os.fchmod(fd, effective_mode)
        if preserve_owner is not None:
            os.fchown(fd, preserve_owner[0], preserve_owner[1])
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.lexists(raw_tmp):
            os.unlink(raw_tmp)
    return path


def _atomic_write_json(path: Path, payload: object, mode: int = 0o600) -> Path:
    return _atomic_write_text(
        path,
        json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        mode=mode,
    )


def write_secret_file(path: Path, content: str, mode: int = 0o600) -> Path:
    return _atomic_write_text(path, content, mode=mode)


@dataclass(frozen=True)
class HubConfig:
    service_name: str = SERVICE_NAME
    host_label: str = "hub"
    clients: Tuple[str, ...] = DEFAULT_CLIENTS
    owners: Tuple[str, ...] = ("claude", "codex")
    admin: str = "codex"
    topic_prefix: str = "hub-"
    legacy_topics: Tuple[str, ...] = ()
    redaction: str = "relaxed"
    lang: str = "en"
    tz: str = "local"

    def validate(self) -> None:
        check(
            isinstance(self.service_name, str) and 1 <= len(self.service_name) <= 64,
            "BAD_CONFIG",
            field="service_name",
        )
        check(
            isinstance(self.host_label, str) and 1 <= len(self.host_label) <= 64,
            "BAD_CONFIG",
            field="host_label",
        )
        check(len(self.clients) > 0, "BAD_CONFIG", field="clients")
        for c in self.clients:
            check_client_name(c)
        check(len(self.owners) > 0, "BAD_CONFIG", field="owners")
        for o in self.owners:
            check_client_name(o)
            check(o in self.clients, "BAD_CONFIG", field="owners")
        check_client_name(self.admin)
        check(self.admin in self.owners, "BAD_CONFIG", field="admin")
        check_prefix(self.topic_prefix)
        for tid in self.legacy_topics:
            check_topic_id(tid)
        check(self.redaction in REDACTION_POLICIES, "BAD_CONFIG", field="redaction")
        check(self.lang in LANGUAGES, "BAD_CONFIG", field="lang")
        check(self.tz in ("local", "utc"), "BAD_CONFIG", field="tz")

    def to_dict(self) -> dict:
        return {
            "service_name": self.service_name,
            "host_label": self.host_label,
            "clients": list(self.clients),
            "owners": list(self.owners),
            "admin": self.admin,
            "topic_prefix": self.topic_prefix,
            "legacy_topics": list(self.legacy_topics),
            "redaction": self.redaction,
            "lang": self.lang,
            "tz": self.tz,
        }


def default_host_label() -> str:
    raw = socket.gethostname().split(".")[0].strip().lower()
    cleaned = "".join(ch if ch.isalnum() or ch in "._-" else "-" for ch in raw).strip("-")
    return cleaned[:48] or "hub"


def write_hub_config(data_dir: Path, config: HubConfig, *, config_path: Optional[Path] = None, mode: int = 0o600) -> Path:
    config.validate()
    if config_path is not None:
        return _atomic_write_json(config_path, config.to_dict(), mode=mode)
    private_dir(data_dir, create=True)
    return _atomic_write_json(data_dir / HUB_CONFIG_FILENAME, config.to_dict(), mode=mode)


def load_hub_config(data_dir: Path, *, config_path: Optional[Path] = None) -> HubConfig:
    path = config_path if config_path is not None else (data_dir / HUB_CONFIG_FILENAME)
    check(path.exists(), "NOT_INITIALIZED", path=str(path))
    safe_config_file(path)
    try:
        obj = json.loads(path.read_text(encoding="utf-8"))
    except ValueError as exc:
        raise RuntimeError(f"Invalid hub config at {path}: {exc}") from exc
    check(isinstance(obj, dict), "BAD_CONFIG")
    clients = parse_clients(obj.get("clients", DEFAULT_CLIENTS), field="clients")
    owners = parse_clients(obj.get("owners", [clients[0]]), field="owners")
    admin = str(obj.get("admin", owners[0])).strip()
    raw_legacy = obj.get("legacy_topics", [])
    check(isinstance(raw_legacy, list), "BAD_CONFIG", field="legacy_topics")
    cfg = HubConfig(
        service_name=str(obj.get("service_name", SERVICE_NAME)).strip(),
        host_label=str(obj.get("host_label", default_host_label())).strip(),
        clients=clients,
        owners=owners,
        admin=admin,
        topic_prefix=str(obj.get("topic_prefix", "hub-")),
        legacy_topics=tuple(str(x).strip() for x in raw_legacy if str(x).strip()),
        redaction=str(obj.get("redaction", "relaxed")).strip().lower(),
        lang=str(obj.get("lang", "en")).strip().lower(),
        tz=str(obj.get("tz", "local")).strip().lower(),
    )
    cfg.validate()
    return cfg


def generate_token() -> str:
    """Return a cryptographically random 64-lowercase-hex bearer token."""
    return secrets.token_hex(32)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


class ClientAuthStore:
    """Server-side mapping of client_id -> sha256(64-hex token) stored with mode 0600."""

    def __init__(self, auth_path: Path) -> None:
        self.path = auth_path

    def load(self) -> Dict[str, str]:
        check(self.path.exists(), "NOT_INITIALIZED", path=str(self.path))
        safe_config_file(self.path)
        try:
            table = json.loads(self.path.read_text(encoding="utf-8"))
        except ValueError:
            check(False, "BAD_CONFIG", field="clients.json")
            return {}
        check(isinstance(table, dict), "BAD_CONFIG", field="clients.json")
        out: Dict[str, str] = {}
        for client, digest in table.items():
            check_client_name(client)
            check(isinstance(digest, str) and bool(TOKEN_RE.fullmatch(digest)), "BAD_CONFIG", field="clients.json")
            out[client] = digest
        return out

    def save(self, table: Dict[str, str], *, mode: int = 0o600) -> Path:
        for client, digest in table.items():
            check_client_name(client)
            check(isinstance(digest, str) and bool(TOKEN_RE.fullmatch(digest)), "BAD_CONFIG", field="clients.json")
        return _atomic_write_json(self.path, table, mode=mode)

    def authenticate(self, token: object, allowed_clients: Sequence[str]) -> str:
        check(type(token) is str and bool(TOKEN_RE.fullmatch(token)), "DENIED")
        presented = hash_token(token)
        table = self.load()
        allowed = set(allowed_clients)
        matches = [
            client
            for client, expected_hash in table.items()
            if client in allowed and hmac.compare_digest(expected_hash, presented)
        ]
        check(len(matches) == 1, "DENIED")
        return matches[0]


@dataclass(frozen=True)
class LocalSettings:
    data_dir: Path
    views_dir: Path
    lang: str = "en"
    tz: str = "local"


def load_local_settings(
    *,
    data_dir: Optional[Union[str, Path]] = None,
    views_dir: Optional[Union[str, Path]] = None,
    lang: Optional[str] = None,
    tz: Optional[str] = None,
) -> LocalSettings:
    raw_data = data_dir or os.environ.get("TOPICBOARD_DATA_DIR") or default_local_data_dir()
    resolved_data = Path(raw_data).expanduser().resolve()
    file_cfg: dict = {}
    cfg_file = resolved_data / LOCAL_CONFIG_FILENAME
    if cfg_file.exists():
        private_file(cfg_file)
        file_cfg = json.loads(cfg_file.read_text(encoding="utf-8"))
        check(isinstance(file_cfg, dict), "BAD_CONFIG")

    raw_views = (
        views_dir
        or os.environ.get("TOPICBOARD_VIEWS_DIR")
        or file_cfg.get("views_dir")
        or default_local_views_dir()
    )
    resolved_views = Path(raw_views).expanduser().resolve()

    resolved_lang = (
        lang
        or os.environ.get("TOPICBOARD_LANG")
        or file_cfg.get("lang")
        or "en"
    ).strip().lower()
    check(resolved_lang in LANGUAGES, "BAD_CONFIG", field="lang")

    resolved_tz = (
        tz
        or os.environ.get("TOPICBOARD_TZ")
        or file_cfg.get("tz")
        or "local"
    ).strip().lower()
    check(resolved_tz in ("local", "utc"), "BAD_CONFIG", field="tz")

    return LocalSettings(
        data_dir=resolved_data,
        views_dir=resolved_views,
        lang=resolved_lang,
        tz=resolved_tz,
    )
