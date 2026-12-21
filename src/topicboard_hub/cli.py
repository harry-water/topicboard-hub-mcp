"""Admin, server, token, backup, systemd, and snippet CLI for TopicBoard Hub."""
from __future__ import annotations

import argparse
import json
import os
import shlex
import shutil
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from topicboard_hub import SERVICE_NAME, __version__
from topicboard_hub.backup import run_offhost_backup, verify_backup_dir
from topicboard_hub.bridge import (
    DEFAULT_REMOTE_CMD,
    add_transport_args,
    build_hub_client_from_args,
)
from topicboard_hub.config import (
    CLIENTS_AUTH_FILENAME,
    HUB_CONFIG_FILENAME,
    ClientAuthStore,
    HubConfig,
    default_host_label,
    default_hub_data_dir,
    default_token_dir,
    generate_token,
    hash_token,
    load_hub_config,
    parse_clients,
    write_hub_config,
    write_secret_file,
)
from topicboard_hub.policy import (
    DEFAULT_CLIENTS,
    LANGUAGES,
    REDACTION_POLICIES,
    Problem,
    check,
    check_client_name,
    check_ssh_host,
    private_dir,
)
from topicboard_hub.relay import DEFAULT_SOCKET, main as relay_main
from topicboard_hub.service import HubStore, run_daemon
from topicboard_hub.storage import verify_integrity
from topicboard_hub.systemd import SystemdSpec, install_units, render_authorized_keys_line, render_units


def _emit(payload: Dict[str, Any]) -> None:
    print(json.dumps(payload, ensure_ascii=False, indent=2))


def _create_config_dir(path: Path, *, system: bool) -> None:
    """Allow a dynamic service account to traverse new system configuration directories."""
    try:
        path.mkdir(mode=0o700, parents=True)
    except FileExistsError:
        check(path.is_dir() and not path.is_symlink(), "UNSAFE_DIRECTORY", path=str(path))
        if system:
            st = path.stat()
            check(st.st_uid == 0 and not st.st_mode & 0o022 and st.st_mode & 0o001,
                  "UNSAFE_DIRECTORY", path=str(path),
                  hint="Use a dedicated root-owned config directory traversable by the service. Existing permissions were preserved.")
    else:
        if system:
            # mkdir applies the restrictive process umask. Tokens stay in a separate 0700 directory.
            path.chmod(0o755)


def cmd_init(args: argparse.Namespace) -> int:
    os.umask(0o077)
    config_only = bool(args.config_dir)
    data_dir = Path(args.data_dir or os.environ.get("TOPICBOARD_HUB_DATA_DIR") or default_hub_data_dir()).expanduser().resolve()
    config_dir = Path(args.config_dir).expanduser().resolve() if args.config_dir else None
    clients = parse_clients(args.clients, field="clients")
    owners = parse_clients(args.owners, field="owners") if args.owners else (clients[0],)
    admin = args.admin or owners[0]
    legacy = tuple(p.strip() for p in (args.legacy_topics or "").split(",") if p.strip())
    cfg = HubConfig(
        service_name=args.service_name,
        host_label=args.host_label or default_host_label(),
        clients=clients,
        owners=owners,
        admin=admin,
        topic_prefix=args.topic_prefix,
        legacy_topics=legacy,
        redaction=args.redaction,
        lang=args.lang,
        tz=args.tz,
    )
    cfg.validate()

    if config_dir is not None:
        cfg_mode = 0o644 if os.getuid() == 0 else 0o600
        _create_config_dir(config_dir, system=os.getuid() == 0)
        cfg_path = write_hub_config(data_dir, cfg, config_path=config_dir / HUB_CONFIG_FILENAME, mode=cfg_mode)
        auth_path = Path(args.auth_file).expanduser().resolve() if args.auth_file else (config_dir / CLIENTS_AUTH_FILENAME)
        auth_mode = cfg_mode
        tokens_out = Path(args.tokens_out).expanduser().resolve() if args.tokens_out else (config_dir / "issued-tokens")
    else:
        private_dir(data_dir, create=True)
        cfg_path = write_hub_config(data_dir, cfg)
        auth_path = Path(args.auth_file).expanduser().resolve() if args.auth_file else (data_dir / CLIENTS_AUTH_FILENAME)
        auth_mode = 0o600
        tokens_out = Path(args.tokens_out).expanduser().resolve() if args.tokens_out else (data_dir / "issued-tokens")

    auth_store = ClientAuthStore(auth_path)
    private_dir(tokens_out, create=True)

    issued_files: Dict[str, str] = {}
    if auth_path.exists() and not args.rotate_existing:
        table = auth_store.load()
    else:
        table = {}
    for client in cfg.clients:
        if client not in table or args.rotate_existing:
            raw_token = generate_token()
            table[client] = hash_token(raw_token)
            tok_file = write_secret_file(tokens_out / f"{client}.auth", raw_token, mode=0o600)
            issued_files[client] = str(tok_file)
    auth_store.save(table, mode=auth_mode)

    if config_only and not args.data_dir:
        _emit(
            {
                "ok": True,
                "version": __version__,
                "config_dir": str(config_dir),
                "config": str(cfg_path),
                "auth_store": str(auth_path),
                "tokens_written": issued_files,
                "clients": list(cfg.clients),
                "owners": list(cfg.owners),
                "admin": cfg.admin,
                "topic_prefix": cfg.topic_prefix,
                "redaction": cfg.redaction,
                "note": "Copy each <client>.auth (chmod 600) to its client machine, remove issued-tokens/, then run `sudo topicboard-hub systemd install --config-dir ...`.",
            }
        )
        return 0

    store = HubStore(data_dir, cfg, initialize=True)
    try:
        if args.with_example:
            ex_id = f"{cfg.topic_prefix}welcome" if cfg.topic_prefix else "welcome"
            exists = store.c.execute("SELECT 1 FROM topics WHERE topic_id=?", (ex_id,)).fetchone()
            if not exists:
                store.create_hub_topic(
                    cfg.admin,
                    {
                        "topic_id": ex_id,
                        "session_id": "hub-init",
                        "request_id": "hub-init-welcome",
                        "title": "Welcome to TopicBoard Hub",
                        "goal": "Verify multi-machine SSH relay, token auth, and assignment guardrails.",
                        "scope": "Initial smoke-test topic only. No external side effects authorized.",
                        "members": ",".join(cfg.clients),
                        "template": "project",
                        "mode": "parallel",
                        "summary": "Initialized example remote topic for first-run verification.",
                        "evidence": "topicboard-hub init --with-example",
                        "next_step": "Distribute client .auth tokens and call topic_list from two devices.",
                        "reference": "hub-init-v1",
                    },
                )
        proj = store.flush(force=True)
        _emit(
            {
                "ok": proj == "ready",
                "version": __version__,
                "data_dir": str(data_dir),
                "config": str(cfg_path),
                "auth_store": str(auth_path),
                "tokens_written": issued_files,
                "clients": list(cfg.clients),
                "owners": list(cfg.owners),
                "admin": cfg.admin,
                "topic_prefix": cfg.topic_prefix,
                "redaction": cfg.redaction,
                "projection": proj,
                "note": "Copy each <client>.auth (chmod 600) to its client machine, then remove issued-tokens/ from the server.",
            }
        )
        return 0 if proj == "ready" else 2
    finally:
        store.close()


def cmd_token(args: argparse.Namespace) -> int:
    os.umask(0o077)
    config_dir = Path(args.config_dir).expanduser().resolve() if args.config_dir else None
    data_dir = Path(args.data_dir or os.environ.get("TOPICBOARD_HUB_DATA_DIR") or default_hub_data_dir()).expanduser().resolve()
    cfg_path = (config_dir / HUB_CONFIG_FILENAME) if config_dir else None
    cfg = load_hub_config(data_dir, config_path=cfg_path)
    auth_path = (
        Path(args.auth_file).expanduser().resolve()
        if args.auth_file
        else ((config_dir / CLIENTS_AUTH_FILENAME) if config_dir else (data_dir / CLIENTS_AUTH_FILENAME))
    )
    cfg_mode = 0o644 if (config_dir and os.getuid() == 0) else 0o600
    auth_store = ClientAuthStore(auth_path)
    table = auth_store.load()

    if args.token_cmd == "list":
        _emit(
            {
                "ok": True,
                "auth_store": str(auth_path),
                "clients": [
                    {
                        "client": c,
                        "has_token": c in table,
                        "is_owner": c in cfg.owners,
                        "is_admin": c == cfg.admin,
                        "sha256_prefix": table[c][:12] if c in table else "",
                    }
                    for c in cfg.clients
                ],
            }
        )
        return 0

    client = args.client
    check_client_name(client)
    if args.token_cmd == "revoke":
        check(client != cfg.admin, "DENIED", hint="Cannot revoke the hub admin client.")
        check(client in table, "NOT_FOUND", client=client)
        del table[client]
        auth_store.save(table, mode=cfg_mode)
        _emit({"ok": True, "action": "revoke", "client": client})
        return 0

    # add or rotate
    if args.token_cmd == "add":
        if client not in cfg.clients:
            new_clients = (*cfg.clients, client)
            new_owners = (*cfg.owners, client) if args.owner else cfg.owners
            cfg = HubConfig(
                service_name=cfg.service_name,
                host_label=cfg.host_label,
                clients=new_clients,
                owners=new_owners,
                admin=cfg.admin,
                topic_prefix=cfg.topic_prefix,
                legacy_topics=cfg.legacy_topics,
                redaction=cfg.redaction,
                lang=cfg.lang,
                tz=cfg.tz,
            )
            write_hub_config(data_dir, cfg, config_path=cfg_path, mode=cfg_mode)
        check(client not in table, "ALREADY_EXISTS", client=client)
    else:
        check(client in cfg.clients, "NOT_FOUND", client=client)

    raw_token = generate_token()
    table[client] = hash_token(raw_token)
    auth_store.save(table, mode=cfg_mode)
    out_dir = (
        Path(args.tokens_out).expanduser().resolve()
        if args.tokens_out
        else ((config_dir / "issued-tokens") if config_dir else (data_dir / "issued-tokens"))
    )
    private_dir(out_dir, create=True)
    tok_path = write_secret_file(out_dir / f"{client}.auth", raw_token, mode=0o600)
    _emit(
        {
            "ok": True,
            "action": args.token_cmd,
            "client": client,
            "token_file": str(tok_path),
            "sha256_prefix": table[client][:12],
            "note": "Restart topicboard-hub.service if a new client or owner was added to hub.json.",
        }
    )
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    data_dir = Path(args.data_dir or os.environ.get("TOPICBOARD_HUB_DATA_DIR") or default_hub_data_dir()).expanduser().resolve()
    config_path = Path(args.config_file).expanduser().resolve() if args.config_file else None
    auth_path = Path(args.auth_file).expanduser().resolve() if args.auth_file else None
    sock_path = Path(args.socket) if args.socket else None
    mode = int(args.socket_mode, 8)
    run_daemon(
        data_dir,
        auth_path=auth_path,
        config_path=config_path,
        socket_path=sock_path,
        socket_mode=mode,
        auto_initialize=bool(args.auto_init),
    )
    return 0


def cmd_systemd(args: argparse.Namespace) -> int:
    config_dir = Path(args.config_dir).expanduser().resolve() if args.config_dir else None
    config_file = args.config_file or (str(config_dir / HUB_CONFIG_FILENAME) if config_dir else None)
    auth_file = args.auth_file or (str(config_dir / CLIENTS_AUTH_FILENAME) if config_dir else None)
    spec = SystemdSpec(
        service_name=args.service_name,
        python_bin=args.python or sys.executable,
        exec_start=args.exec_start or "",
        state_dir_name=args.state_dir_name or args.service_name,
        socket_path=args.socket,
        socket_group=args.socket_group,
        socket_mode=args.socket_mode,
        dynamic_user=args.dynamic_user,
        config_file=config_file,
        auth_file=auth_file,
        auto_init=not args.no_auto_init,
        memory_max=args.memory_max,
        cpu_quota=args.cpu_quota,
        tasks_max=args.tasks_max,
    )
    if args.systemd_cmd == "render":
        units = render_units(spec)
        if args.out_dir:
            out_dir = Path(args.out_dir).expanduser().resolve()
            out_dir.mkdir(parents=True, exist_ok=True)
            written = []
            for name, body in units.items():
                p = out_dir / name
                p.write_text(body, encoding="utf-8")
                written.append(str(p))
            _emit({"ok": True, "written": written})
        else:
            for name, body in units.items():
                print(f"# === {name} ===")
                print(body.rstrip())
                print()
            relay_bin = str(Path(spec.python_bin or sys.executable).parent / "topicboard-hub") + " relay"
            print("# === Recommended SSH authorized_keys entry (disables shell & port-forwarding) ===")
            print("# " + render_authorized_keys_line(relay_bin, socket_path=spec.socket_path))
        return 0

    result = install_units(
        spec,
        unit_dir=Path(args.unit_dir),
        systemctl_bin=args.systemctl,
        start_now=not args.no_start,
    )
    _emit(result)
    return 0


def cmd_snippet(args: argparse.Namespace) -> int:
    check_client_name(args.client)
    exe = shutil.which("topicboard-hub-mcp")
    if exe and not args.module_mode:
        command = str(Path(exe).resolve())
        cmd_args: List[str] = ["--client", args.client]
    else:
        command = str(Path(sys.executable).resolve())
        cmd_args = ["-m", "topicboard_hub", "mcp", "--client", args.client]

    if args.socket:
        cmd_args += ["--socket", args.socket]
    else:
        check(bool(args.host), "BAD_CONFIG", field="host", hint="Pass --host <ssh-host> or --socket <unix-sock>")
        cmd_args += ["--host", args.host]
        if args.fallback_host:
            cmd_args += ["--fallback-host", args.fallback_host]
        if args.remote_cmd and args.remote_cmd != DEFAULT_REMOTE_CMD:
            cmd_args += ["--remote-cmd", args.remote_cmd]
    if args.token_file:
        cmd_args += ["--token-file", str(Path(args.token_file).expanduser())]
    elif args.token_dir:
        cmd_args += ["--token-dir", str(Path(args.token_dir).expanduser())]
    if args.remote_prefix != "hub-":
        cmd_args += ["--remote-prefix", args.remote_prefix]
    if args.owner:
        cmd_args.append("--owner")
    if args.dual:
        cmd_args.append("--dual")
    if args.no_render:
        cmd_args.append("--no-render")

    env: Dict[str, str] = {}
    if args.module_mode:
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1])

    name = args.server_name
    if args.format == "claude":
        parts = ["claude", "mcp", "add", name]
        for k, v in env.items():
            parts += ["-e", f"{k}={v}"]
        parts += ["--", command, *cmd_args]
        print(" ".join(shlex.quote(p) for p in parts))
        return 0

    if args.format == "toml":
        lines = [f"[mcp_servers.{name}]", f"command = {json.dumps(command)}", f"args = {json.dumps(cmd_args)}"]
        if env:
            lines.append(f"env = {{ {', '.join(f'{k} = {json.dumps(v)}' for k, v in env.items())} }}")
        print("\n".join(lines))
        return 0

    entry: Dict[str, Any] = {"command": command, "args": cmd_args}
    if env:
        entry["env"] = env
    print(json.dumps({"mcpServers": {name: entry}}, ensure_ascii=False, indent=2))
    return 0


def cmd_backup(args: argparse.Namespace) -> int:
    hub = build_hub_client_from_args(args, allow_admin=True)
    backup_root = Path(args.backup_dir).expanduser().resolve()
    result = run_offhost_backup(
        hub,
        backup_root,
        verify_live=not args.no_live_verify,
        nonmember_check_client=args.nonmember_check,
    )
    _emit(result)
    return 0


def cmd_verify_backup(args: argparse.Namespace) -> int:
    legacy = [p.strip() for p in (args.legacy_topics or "").split(",") if p.strip()]
    summary = verify_backup_dir(
        Path(args.backup_dir),
        admin_client=args.admin,
        topic_prefix=args.topic_prefix,
        legacy_topics=legacy,
        nonmember_check_client=args.nonmember_check,
    )
    _emit({"ok": True, "backup_dir": str(Path(args.backup_dir).resolve()), "verified": summary})
    return 0


def _format_topic_markdown(info: Dict[str, Any], events: Optional[List[Dict[str, Any]]] = None) -> str:
    topic = info["topic"]
    st = info["state"]
    status = "Closed" if topic["closed"] else "Active"
    members = ", ".join(f"`{m}`" for m in info.get("members", []))
    lines = [
        f"# {topic['title']} (`{topic['topic_id']}`)",
        "",
        f"v{info['version']} · {topic['template']} · {topic['mode']} · {status} · Owner: `{topic['owner']}` · Members: {members}",
        "",
        f"**Goal:** {topic['goal']}",
        f"**Scope:** {topic['scope']}",
        "",
        "## Assignments",
    ]
    for section, count in st.get("omitted", {}).items():
        lines.append(f"- **Incomplete summary** — {count} omitted in {section}. Use --log for full history.")
    if st.get("assignments"):
        for sub, who in st["assignments"].items():
            lines.append(f"- `{sub}` → `{who}`")
    else:
        lines.append("- None")

    if st.get("reviews"):
        lines += ["", "## Submission reviews"]
        for item in st["reviews"].values():
            lines.append(f"- Submission v{item['submission_version']} · {item['review_status']}"
                         f" · `{item['subject']}` · v{item['version']} `{item['client']}`")

    lines += ["", "## Verified Facts & Decisions"]
    found_facts = False
    for sec in ("verified", "decisions"):
        for sub, entry in st.get(sec, {}).items():
            found_facts = True
            lines.append(f"- v{entry['version']} `{entry['client']}` `{sub}` — {entry['summary']} ({entry['evidence']})")
    if not found_facts:
        lines.append("- None yet")

    lines += ["", "## Open Blockers & Conflicts"]
    found_open = False
    for sub, entry in st.get("blockers", {}).items():
        found_open = True
        lines.append(f"- Blocker `{sub}` — {entry['summary']}")
    for sub, grp in st.get("conflicts", {}).items():
        found_open = True
        lines.append(f"- Conflict `{sub}` — " + " / ".join(f"v{g['version']} {g['client']}" for g in grp))
    if not found_open:
        lines.append("- None")

    if events is not None:
        lines += ["", "## Checkpoint Log"]
        for ev in events:
            if "review_status" in ev:
                lines.append(f"- Submission v{ev['submission_version']} · {ev['review_status']}"
                             f" · recorded at v{ev['version']}")
            lines.append(
                f"- **v{ev['version']}** `{ev['created']}` `{ev['client']}` `{ev['kind']}` `{ev['subject']}` — {ev['summary']} *(evidence: {ev['evidence']})*"
            )
    return "\n".join(lines) + "\n"


def cmd_view(args: argparse.Namespace) -> int:
    hub = build_hub_client_from_args(args)
    listed = hub.query("topic_list", {"include_closed": bool(args.include_closed)})
    check(listed.get("ok"), listed.get("error", "HUB_UNAVAILABLE"))
    topics = listed.get("topics", [])
    if args.topic:
        topics = [t for t in topics if t["topic_id"] == args.topic]
        check(len(topics) == 1, "NOT_FOUND", topic_id=args.topic)

    out_dir = Path(args.out_dir).expanduser().resolve() if args.out_dir else None
    if out_dir is not None:
        private_dir(out_dir, create=True)

    if not topics:
        print(f"# TopicBoard Hub ({listed.get('host', 'hub')})\n\nNo visible topics.")
        return 0

    rendered_blocks: List[str] = []
    index_lines = [f"# TopicBoard Hub ({listed.get('host', 'hub')})", ""]
    for row in topics:
        tid = row["topic_id"]
        info = hub.query("topic_read", {"topic_id": tid, "session_id": "human-view"})
        check(info.get("ok"), info.get("error", "HUB_UNAVAILABLE"))
        full_events: Optional[List[Dict[str, Any]]] = None
        if args.log or out_dir is not None:
            full_events = []
            cursor = 0
            while True:
                page = hub.query("topic_read", {"topic_id": tid, "session_id": "human-view", "since_version": cursor, "limit": 20})
                check(page.get("ok"), page.get("error", "HUB_UNAVAILABLE"))
                full_events.extend(page["events"])
                cursor = int(page["next_since_version"])
                if not page["has_more"]:
                    break
        md = _format_topic_markdown(info, full_events if args.log else None)
        rendered_blocks.append(md)
        state_tag = "Closed" if row["closed"] else row["mode"]
        index_lines.append(f"- [{row['title']}]({tid}.md) (`{tid}` · {state_tag} · v{row['version']} · owner `{row['owner']}`)")
        if out_dir is not None:
            target = out_dir / f"{tid}.md"
            if target.exists():
                os.chmod(target, 0o600)
            target.write_text(_format_topic_markdown(info, full_events), encoding="utf-8")
            os.chmod(target, 0o400)

    if out_dir is not None:
        idx = out_dir / "INDEX.md"
        if idx.exists():
            os.chmod(idx, 0o600)
        idx.write_text("\n".join(index_lines) + "\n", encoding="utf-8")
        os.chmod(idx, 0o400)
        _emit({"ok": True, "host": listed.get("host", "hub"), "exported": len(topics), "out_dir": str(out_dir)})
        return 0

    print("\n---\n\n".join(rendered_blocks).rstrip())
    return 0


def cmd_bootstrap(args: argparse.Namespace) -> int:
    """Print or run a guided, auditable remote Linux Hub bootstrap plan."""
    host = check_ssh_host(args.host, field="host")
    clients = parse_clients(args.clients, field="clients")
    owners = parse_clients(args.owners, field="owners") if args.owners else (clients[0],)
    admin = args.admin or owners[0]
    venv_dir = args.venv_dir
    cfg_dir = args.config_dir
    socket_group = args.socket_group
    ssh_user = args.ssh_user
    tbh_bin = f"{venv_dir}/bin/topicboard-hub"
    py_bin = f"{venv_dir}/bin/python3"

    remote_commands = [
        f"sudo python3 -m venv {shlex.quote(venv_dir)}",
        f"sudo {shlex.quote(venv_dir + '/bin/pip')} install --upgrade .",
        f"sudo ln -sf {shlex.quote(tbh_bin)} /usr/local/bin/topicboard-hub",
        (
            f"sudo {shlex.quote(tbh_bin)} init --config-dir {shlex.quote(cfg_dir)} "
            f"--clients {shlex.quote(','.join(clients))} --owners {shlex.quote(','.join(owners))} "
            f"--admin {shlex.quote(admin)} --topic-prefix {shlex.quote(args.topic_prefix)} "
            f"--redaction {shlex.quote(args.redaction)}"
        ),
        f"sudo groupadd -f {shlex.quote(socket_group)}",
        f"sudo usermod -aG {shlex.quote(socket_group)} {shlex.quote(ssh_user)}",
        (
            f"sudo {shlex.quote(tbh_bin)} systemd install --python {shlex.quote(py_bin)} "
            f"--config-dir {shlex.quote(cfg_dir)} --socket-group {shlex.quote(socket_group)}"
        ),
    ]
    auth_line = render_authorized_keys_line(f"{tbh_bin} relay", socket_path=args.socket)
    local_tok_dir = str(Path(args.token_dir).expanduser())
    copy_steps = [
        f"mkdir -p -m 700 {shlex.quote(local_tok_dir)}",
        *[
            f"ssh -t -- {shlex.quote(host)} 'sudo cat {cfg_dir}/issued-tokens/{c}.auth' > {shlex.quote(local_tok_dir + '/' + c + '.auth')} && chmod 600 {shlex.quote(local_tok_dir + '/' + c + '.auth')}"
            for c in clients
        ],
    ]
    cleanup_cmd = f"ssh -t -- {shlex.quote(host)} 'sudo rm -rf {cfg_dir}/issued-tokens'"

    plan = {
        "ok": True,
        "host": host,
        "dry_run": True,
        "step_1_trust_host_key": f"ssh -- {shlex.quote(host)} true",
        "step_2_working_directory": "Run the install commands from the same reviewed source checkout on the Hub.",
        "step_2_remote_install_commands": remote_commands,
        "step_3_fetch_client_tokens": copy_steps,
        "step_4_remove_server_tokens": cleanup_cmd,
        "step_5_optional_forced_command_authorized_keys": auth_line,
        "step_6_generate_mcp_snippet": f"topicboard-hub snippet --client {clients[0]} --host {host} --owner --format json",
    }
    _emit(plan)
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    data_dir = Path(args.data_dir or os.environ.get("TOPICBOARD_HUB_DATA_DIR") or default_hub_data_dir()).expanduser().resolve()
    cfg = load_hub_config(data_dir)
    store = HubStore(data_dir, cfg)
    try:
        integrity = verify_integrity(store.c)
        rows = store.c.execute(
            "SELECT topic_id, title, owner, mode, version, closed FROM topics ORDER BY closed, topic_id"
        ).fetchall()
        _emit(
            {
                "ok": True,
                "version": __version__,
                "data_dir": str(data_dir),
                "host_label": cfg.host_label,
                "service_name": cfg.service_name,
                "clients": list(cfg.clients),
                "owners": list(cfg.owners),
                "admin": cfg.admin,
                "topic_prefix": cfg.topic_prefix,
                "redaction": cfg.redaction,
                "integrity": integrity,
                "topics": [dict(r) for r in rows],
            }
        )
        return 0
    finally:
        store.close()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="topicboard-hub",
        description="Admin & daemon CLI for TopicBoard Hub (zero-open-port SSH + systemd Unix socket MCP hub).",
        allow_abbrev=False,
    )
    parser.add_argument("--version", action="version", version=f"topicboard-hub {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    # init
    p_init = sub.add_parser("init", help="Initialize Hub SQLite database, hub.json, and client auth tokens")
    p_init.add_argument("--data-dir", help="Hub SQLite & config directory (default: ~/.local/share/topicboard-hub)")
    p_init.add_argument("--config-dir", help="Optional root-owned config directory (e.g. /etc/topicboard-hub) for DynamicUser systemd installs")
    p_init.add_argument("--auth-file", help="Optional custom path for clients.json hash store")
    p_init.add_argument("--tokens-out", help="Directory to write generated 0600 <client>.auth files")
    p_init.add_argument("--clients", default=",".join(DEFAULT_CLIENTS), help="Comma-separated registered clients")
    p_init.add_argument("--owners", help="Comma-separated owner clients allowed to create/lead topics (default: first client)")
    p_init.add_argument("--admin", help="Hub system admin client for backups (must be in --owners; default: first owner)")
    p_init.add_argument("--topic-prefix", default="hub-", help="Required topic ID prefix on this hub (default: 'hub-', '' for any)")
    p_init.add_argument("--legacy-topics", default="", help="Optional comma-separated extra topic IDs allowed on this hub")
    p_init.add_argument("--service-name", default=SERVICE_NAME, help=f"Service identifier (default: '{SERVICE_NAME}')")
    p_init.add_argument("--host-label", help="Human-readable Hub host label returned in responses")
    p_init.add_argument("--redaction", choices=list(REDACTION_POLICIES), default="relaxed", help="Best-effort redaction guardrail (default: relaxed)")
    p_init.add_argument("--lang", choices=list(LANGUAGES), default="en", help="Rendered Markdown view language")
    p_init.add_argument("--tz", choices=["local", "utc"], default="local", help="Timestamp timezone")
    p_init.add_argument("--with-example", action="store_true", help="Create a starter welcome topic")
    p_init.add_argument("--rotate-existing", action="store_true", help="Regenerate tokens for already-existing clients")
    p_init.set_defaults(func=cmd_init)

    # token
    p_tok = sub.add_parser("token", help="Manage client authentication tokens (list, add, rotate, revoke)")
    p_tok.add_argument("--data-dir", help="Hub data directory")
    p_tok.add_argument("--config-dir", help="Optional config directory (e.g. /etc/topicboard-hub)")
    p_tok.add_argument("--auth-file", help="Optional custom path to clients.json")
    tok_sub = p_tok.add_subparsers(dest="token_cmd", required=True)
    tok_sub.add_parser("list", help="List clients and token hash prefixes")
    p_tok_add = tok_sub.add_parser("add", help="Register a new client and issue a 0600 token")
    p_tok_add.add_argument("client", help="Client identifier")
    p_tok_add.add_argument("--owner", action="store_true", help="Grant topic_create / owner role")
    p_tok_add.add_argument("--tokens-out", help="Output directory for <client>.auth")
    p_tok_rot = tok_sub.add_parser("rotate", help="Rotate an existing client's token")
    p_tok_rot.add_argument("client", help="Client identifier")
    p_tok_rot.add_argument("--tokens-out", help="Output directory for <client>.auth")
    p_tok_rev = tok_sub.add_parser("revoke", help="Revoke a non-admin client's token")
    p_tok_rev.add_argument("client", help="Client identifier")
    p_tok.set_defaults(func=cmd_token)

    # serve
    p_serve = sub.add_parser("serve", help="Run the AF_UNIX Hub daemon (systemd socket activation or --socket)")
    p_serve.add_argument("--data-dir", help="Hub data directory")
    p_serve.add_argument("--config-file", help="Optional explicit path to hub.json")
    p_serve.add_argument("--auth-file", help="Optional custom path to clients.json")
    p_serve.add_argument("--socket", help="Unix domain socket path (required when not under systemd LISTEN_FDS=1)")
    p_serve.add_argument("--socket-mode", default="0600", help="Octal permissions when binding --socket directly (default: 0600)")
    p_serve.add_argument("--auto-init", action="store_true", help="Auto-initialize SQLite DB on first start inside systemd StateDirectory")
    p_serve.set_defaults(func=cmd_serve)

    # relay
    p_relay = sub.add_parser("relay", help="Forward one stdin JSON request to the Hub AF_UNIX socket (SSH target)")
    p_relay.add_argument("--socket", default=os.environ.get("TOPICBOARD_HUB_SOCKET", DEFAULT_SOCKET))
    p_relay.add_argument("--timeout", type=float, default=10.0)
    p_relay.set_defaults(func=lambda a: (relay_main(["--socket", a.socket, "--timeout", str(a.timeout)]), 0)[1])

    # systemd
    p_sys = sub.add_parser("systemd", help="Render or install hardened Linux systemd .service and .socket units")
    sys_sub = p_sys.add_subparsers(dest="systemd_cmd", required=True)
    for action_name, help_text in (
        ("render", "Print or write hardened .service and .socket unit files"),
        ("install", "Atomically install and verify systemd units (requires root on Linux)"),
    ):
        ps = sys_sub.add_parser(action_name, help=help_text)
        ps.add_argument("--service-name", default=SERVICE_NAME)
        ps.add_argument("--python", help="Absolute path to Python executable (outside /home when ProtectHome=yes)")
        ps.add_argument("--exec-start", help="Override full ExecStart command line")
        ps.add_argument("--state-dir-name", help="systemd StateDirectory name (default: service-name)")
        ps.add_argument("--socket", default=DEFAULT_SOCKET)
        ps.add_argument("--socket-group", default="topicboard", help="Unix group allowed to connect to the Hub socket")
        ps.add_argument("--socket-mode", default="0660")
        ps.add_argument("--dynamic-user", default="tbhub")
        ps.add_argument("--config-dir", help="Root-owned directory holding hub.json and clients.json (e.g. /etc/topicboard-hub)")
        ps.add_argument("--config-file", help="Optional explicit hub.json path")
        ps.add_argument("--auth-file", help="Optional explicit clients.json path")
        ps.add_argument("--no-auto-init", action="store_true", help="Disable --auto-init in ExecStart")
        ps.add_argument("--memory-max", default="128M")
        ps.add_argument("--cpu-quota", default="25%")
        ps.add_argument("--tasks-max", type=int, default=12)
        if action_name == "render":
            ps.add_argument("--out-dir", help="Write unit files to this directory instead of stdout")
        else:
            ps.add_argument("--unit-dir", default="/etc/systemd/system")
            ps.add_argument("--systemctl", default="systemctl")
            ps.add_argument("--no-start", action="store_true", help="Install unit files without enabling/starting")
    p_sys.set_defaults(func=cmd_systemd)

    # snippet
    p_snip = sub.add_parser("snippet", help="Generate ready-to-paste MCP client configuration with absolute paths")
    p_snip.add_argument("--client", required=True, help="Client identifier")
    p_snip.add_argument("--host", help="SSH host alias or user@host for the Linux Hub")
    p_snip.add_argument("--fallback-host", help="Optional fallback SSH host (e.g. Tailscale)")
    p_snip.add_argument("--socket", help="Direct local Unix socket path instead of SSH")
    p_snip.add_argument("--remote-cmd", default=DEFAULT_REMOTE_CMD, help="Remote relay command over SSH")
    p_snip.add_argument("--token-file", help="Explicit 0600 client token file path")
    p_snip.add_argument("--token-dir", default=str(default_token_dir()), help="Token directory")
    p_snip.add_argument("--remote-prefix", default="hub-", help="Hub topic ID prefix")
    p_snip.add_argument("--owner", action="store_true", help="Include --owner to expose topic_create")
    p_snip.add_argument("--dual", action="store_true", help="Enable --dual local+remote routing")
    p_snip.add_argument("--no-render", action="store_true", help="Add --no-render for sandboxed clients in --dual mode")
    p_snip.add_argument("--format", choices=["json", "toml", "claude"], default="json")
    p_snip.add_argument("--server-name", default=SERVICE_NAME)
    p_snip.add_argument("--module-mode", action="store_true", help="Emit zero-install `python3 -m topicboard_hub mcp` config")
    p_snip.set_defaults(func=cmd_snippet)

    # backup
    p_bak = sub.add_parser("backup", help="Download a chunked SHA-256 verified snapshot from the Hub and test restore offline")
    add_transport_args(p_bak)
    p_bak.add_argument("--backup-dir", required=True, help="Local 0700 directory to store verified backups")
    p_bak.add_argument("--no-live-verify", action="store_true", help="Skip comparing restored snapshot hashes against live Hub")
    p_bak.add_argument("--nonmember-check", help="Optional client ID to verify non-member NOT_FOUND denial on restored copy")
    p_bak.set_defaults(func=cmd_backup)

    # verify-backup
    p_v = sub.add_parser("verify-backup", help="Verify an existing off-host backup snapshot in an isolated temp instance")
    p_v.add_argument("backup_dir", help="Path to a timestamped backup folder containing snapshot.sqlite3 and receipt.json")
    p_v.add_argument("--admin", default="codex")
    p_v.add_argument("--topic-prefix", default="hub-")
    p_v.add_argument("--legacy-topics", default="")
    p_v.add_argument("--nonmember-check", help="Optional client ID to verify non-member denial")
    p_v.set_defaults(func=cmd_verify_backup)

    # view
    p_view = sub.add_parser("view", help="Render a human-readable read-only view of remote Hub topics over SSH/socket")
    add_transport_args(p_view)
    p_view.add_argument("--topic", help="Show only one specific topic ID")
    p_view.add_argument("--include-closed", action="store_true", help="Include closed topics")
    p_view.add_argument("--log", action="store_true", help="Include full checkpoint history")
    p_view.add_argument("--out-dir", help="Export 0400 read-only Markdown snapshots (INDEX.md + <topic>.md) to a local folder")
    p_view.set_defaults(func=cmd_view)

    # bootstrap
    p_boot = sub.add_parser("bootstrap", help="Generate a step-by-step hardened Linux Hub bootstrap plan and authorized_keys line")
    p_boot.add_argument("host", help="SSH host alias or user@host of the target Linux Hub")
    p_boot.add_argument("--ssh-user", required=True, help="Remote Linux SSH username to add to SocketGroup")
    p_boot.add_argument("--clients", default=",".join(DEFAULT_CLIENTS), help="Comma-separated clients")
    p_boot.add_argument("--owners", help="Comma-separated owner clients")
    p_boot.add_argument("--admin", help="Hub admin client")
    p_boot.add_argument("--topic-prefix", default="hub-")
    p_boot.add_argument("--redaction", choices=list(REDACTION_POLICIES), default="relaxed")
    p_boot.add_argument("--venv-dir", default="/opt/topicboard-hub/venv")
    p_boot.add_argument("--config-dir", default="/etc/topicboard-hub")
    p_boot.add_argument("--socket", default=DEFAULT_SOCKET)
    p_boot.add_argument("--socket-group", default="topicboard")
    p_boot.add_argument("--token-dir", default=str(default_token_dir()))
    p_boot.set_defaults(func=cmd_bootstrap)

    # status
    p_st = sub.add_parser("status", help="Inspect Hub configuration, integrity, and topics")
    p_st.add_argument("--data-dir", help="Hub data directory")
    p_st.set_defaults(func=cmd_status)

    return parser


def main(argv: Optional[List[str]] = None) -> None:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
        rc = int(args.func(args))
        if rc:
            sys.exit(rc)
    except Problem as exc:
        print(json.dumps(exc.body, ensure_ascii=False), file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
