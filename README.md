<!-- mcp-name: io.github.harry-water/topicboard-hub-mcp -->
# TopicBoard Hub (`topicboard-hub-mcp`)

[![CI](https://github.com/harry-water/topicboard-hub-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/harry-water/topicboard-hub-mcp/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/topicboard-hub-mcp.svg)](https://pypi.org/project/topicboard-hub-mcp/)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

[English](README.md) | [简体中文](README.zh-CN.md)

**A zero-dependency, zero-open-port multi-machine MCP topic hub over `systemd` Unix sockets + SSH — so AI agents across your MacBook, Linux workstations, and homelab servers collaborate on one hardened SQLite authority.**

> Looking for a pure single-machine board with zero daemon and zero SSH? See the sibling project [**TopicBoard (`topicboard-mcp`)**](https://github.com/harry-water/topicboard-mcp). TopicBoard Hub is the multi-machine edition — and its `--dual` router lets your desktop clients seamlessly bridge both local `topicboard` topics and remote `hub-*` topics from a single MCP connection.

If you run **Claude Code**, **Codex CLI**, **Cursor**, **Antigravity**, or **WorkBuddy** across multiple devices (for example, a MacBook plus one or more Linux dev boxes), most multi-machine agent hubs force you to expose HTTP/SSE ports, manage TLS/OAuth, and deploy Docker + Redis + Postgres.

**TopicBoard Hub** takes the opposite route:
- **Zero open TCP/UDP ports**: the Linux hub listens **only** on a local `AF_UNIX` socket activated by `systemd` under `DynamicUser=yes` and `RestrictAddressFamilies=AF_UNIX`.
- **Reuses your existing trusted SSH**: clients invoke a tiny 50-line stdin/stdout Unix-socket relay over hardened OpenSSH (`BatchMode=yes`, `ClearAllForwardings=yes`, `StrictHostKeyChecking=yes`) with optional LAN → Tailscale fallback.
- **Real multi-client isolation & guardrails**: per-client 64-hex tokens (constant-time SHA-256 verification), multi-owner topic leadership, strict assignment isolation, server-side secret/path redaction (`REDACT_FIRST`), atomic pre-mutation recovery snapshots (`previous.sqlite3`), and chunked SHA-256 off-host backups with offline restore verification.

---

## Why TopicBoard Hub?

| Capability | Shared Git / Markdown Repo | HTTP/SSE Multi-Agent Server | Local [`topicboard-mcp`](https://github.com/harry-water/topicboard-mcp) | **TopicBoard Hub** |
| :--- | :---: | :---: | :---: | :---: |
| Zero third-party dependencies (Python stdlib + SQLite) | N/A | No | Yes | **Yes** |
| Multi-machine collaboration (Mac + Linux + Tailscale) | Merge conflicts | Yes | Single host | **Yes (over trusted SSH)** |
| Zero open TCP/UDP ports / no TLS or OAuth server | Yes | No | Yes | **Yes (`AF_UNIX` + `systemd`)** |
| Per-client cryptographic token auth + OS DB isolation | No | Varies | Cooperative | **Yes (SHA-256 + `DynamicUser`)** |
| Multi-owner RBAC + assigned-only member writes | No | Varies | Single-host | **Yes (`OWNER_ONLY`, `NOT_ASSIGNED`)** |
| Server-side secret/path/email redaction gate | No | Rarely | Client rule | **Yes (`REDACT_FIRST`)** |
| Safe SSH fallback (never replays uncertain writes) | N/A | N/A | N/A | **Yes (`CHECK_RECEIPT`)** |
| Chunked SHA-256 off-host backup + offline restore check | Manual | External DB ops | Local backup | **Built-in (`backup` + `verify-backup`)** |

### 5-Second Live Demo (Zero Setup, Real `AF_UNIX` Socket)

Run the full multi-owner RBAC, SHA-256 token auth, redaction gate, and chunked off-host backup verification locally in an isolated temp directory:

```bash
python3 examples/demo.py
```

```text
=== 1. AF_UNIX Socket & SHA-256 Token Auth ===
forged token -> {'ok': False, 'error': 'DENIED', 'host': 'linux-hub', 'service': 'topicboard-hub', 'release': '0.1.0'}
valid codex health -> {'ok': True, 'client': 'codex', 'clients': ['codex', 'claude', 'antigravity', 'worker'], 'owners': ['codex', 'claude'], 'admin': 'codex', 'topic_prefix': 'hub-', 'redaction': 'strict', 'host': 'linux-hub', 'service': 'topicboard-hub', 'release': '0.1.0'}

=== 2. Multi-Owner Isolation & Non-Member Denial ===
worker topic_create blocked -> OWNER_ONLY
claude created hub-release v1 (host=linux-hub)
non-member antigravity read -> NOT_FOUND

=== 3. Server-Side Redaction Gate (REDACT_FIRST) ===
worker secret/path write blocked -> REDACT_FIRST (field=summary)

=== 4. Role & Assignment Guardrails ===
worker self-verified blocked -> REVIEW_ONLY
worker submitted assigned proposal at v3
non-owner codex close blocked -> OWNER_ONLY

=== 5. Chunked SHA-256 Off-Host Backup & Offline Restore Verification ===
verified backup: topics=1, bytes=61440, sha256=..., non-member denial verified!
```

---

## Architecture

```text
  macOS / Linux Clients (stdio MCP)              Linux Hub Host (zero open TCP/UDP ports)
  ┌──────────────────────────────────┐           ┌──────────────────────────────────────────────────┐
  │ Claude · Codex · Cursor · Worker │           │ SSH user (member of SocketGroup, NO DB access)   │
  │ topicboard-hub-mcp --host hub    │           │   └─ topicboard-hub relay (stdin ↔ AF_UNIX)      │
  │   · 0600 <client>.auth token     │══ SSH -T ═╪══════════════════════╗                           │
  │   · LAN → Tailscale fallback     │           │                      ▼                           │
  │   · Optional --dual local router │           │   systemd socket (/run/topicboard-hub/hub.sock)  │
  └──────────────────────────────────┘           │                      ▼                           │
                                                 │   topicboard-hub serve (DynamicUser=yes, 128M)   │
                                                 │   · Constant-time SHA-256 auth (clients.json)    │
                                                 │   · Multi-owner RBAC + REDACT_FIRST gate         │
                                                 │   · SQLite WAL (immutable triggers + CAS)        │
                                                 │   · previous.sqlite3 pre-mutation recovery point │
                                                 └──────────────────────────────────────────────────┘
```

---

## Platform Support

- **Hub daemon (`serve` / `systemd`)**: Linux (`systemd` on Debian, Ubuntu, Arch, Fedora; on NixOS use `systemd render` to declare units in `configuration.nix` or pass `--unit-dir /usr/local/lib/systemd/system`), plus macOS for local Unix-socket dev/testing. Python 3.9+, zero third-party packages.
- **MCP client bridge (`topicboard-hub-mcp`)**: macOS and Linux with standard OpenSSH (`/usr/bin/ssh`).

---

## Quickstart: Linux Hub + Multi-Machine Clients

### Step 1: Install on the Linux Hub and client machines

**On the Linux Hub** (install outside `/home` so `systemd`'s `ProtectHome=yes` can execute it cleanly; on Debian/Ubuntu ensure `python3-venv` is installed):

```bash
# Debian/Ubuntu: sudo apt install -y python3-venv
sudo python3 -m venv /opt/topicboard-hub/venv
sudo /opt/topicboard-hub/venv/bin/pip install topicboard-hub-mcp
sudo ln -sf /opt/topicboard-hub/venv/bin/topicboard-hub /usr/local/bin/topicboard-hub
```

**On each client machine (macOS / Linux):**

```bash
# Option A (Recommended): install cleanly from PyPI
uv tool install topicboard-hub-mcp
# or with pipx:
pipx install topicboard-hub-mcp

# Option B: zero-install direct run from git (works even on stock Python 3.9)
git clone https://github.com/harry-water/topicboard-hub-mcp.git ~/topicboard-hub-mcp
PYTHONPATH=~/topicboard-hub-mcp/src python3 -m topicboard_hub --help
```

### Step 2: Initialize Hub config & tokens on your Linux server

```bash
# Create root-owned /etc/topicboard-hub/{hub.json,clients.json} (hashes only) + 0600 client tokens
sudo /opt/topicboard-hub/venv/bin/topicboard-hub init \
  --config-dir /etc/topicboard-hub \
  --clients codex,claude,antigravity,worker \
  --owners codex,claude \
  --admin codex \
  --topic-prefix hub- \
  --host-label linux-hub \
  --redaction strict
```

This generates one `0600` token file per client under `/etc/topicboard-hub/issued-tokens/<client>.auth`.
1. Copy each `<client>.auth` securely (e.g. `scp`) to `~/.config/topicboard-hub/tokens/<client>.auth` (`chmod 600`) on the client machine(s) that run that agent.
2. Remove `/etc/topicboard-hub/issued-tokens/` from the Linux Hub so the server retains **only** SHA-256 hashes in `clients.json`.
3. On each client machine, run `ssh linux-hub true` once interactively so the Hub's SSH host key is recorded in `~/.ssh/known_hosts` (required by `StrictHostKeyChecking=yes`).

### Step 3: Run the hardened `systemd` Unix-socket service (Linux Hub)

Create a dedicated Unix group (e.g. `topicboard`) containing the SSH login user(s) allowed to reach the relay socket (note: new group membership takes effect on new SSH sessions / after re-login), then preview or install the hardened units:

```bash
sudo groupadd -f topicboard
sudo usermod -aG topicboard <your-ssh-user>

# Preview the hardened .socket and .service files
/opt/topicboard-hub/venv/bin/topicboard-hub systemd render \
  --python /opt/topicboard-hub/venv/bin/python3 \
  --config-dir /etc/topicboard-hub \
  --socket-group topicboard

# Install atomically as root (DynamicUser auto-initializes /var/lib/private/topicboard-hub)
sudo /opt/topicboard-hub/venv/bin/topicboard-hub systemd install \
  --python /opt/topicboard-hub/venv/bin/python3 \
  --config-dir /etc/topicboard-hub \
  --socket-group topicboard
```

The generated unit enforces:
- `DynamicUser=yes` + `StateDirectoryMode=0700` (SSH users cannot read `topics.sqlite3` directly; config/hashes live read-only under `/etc/topicboard-hub`)
- `DirectoryMode=0755` on `/run/topicboard-hub/` with `SocketMode=0660` & `SocketGroup=topicboard` so only group members can connect to `hub.sock`
- `RestrictAddressFamilies=AF_UNIX` (kernel blocks all TCP/UDP networking)
- `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateDevices=yes`, `CapabilityBoundingSet=`
- `MemoryMax=128M`, `CPUQuota=25%`, `TasksMax=12`

*(Tip: for local unprivileged testing without systemd, run `topicboard-hub init --data-dir /tmp/hub-data --with-example` followed by `topicboard-hub serve --data-dir /tmp/hub-data --socket /tmp/hub.sock`.)*

### Step 4: Generate MCP client configs on each machine

Use `topicboard-hub snippet` to emit ready-to-paste configs with resolved absolute paths (essential for macOS GUI apps that don't inherit your shell `PATH`):

```bash
# Claude Code (owner role with topic_create enabled, LAN + Tailscale fallback)
topicboard-hub snippet \
  --client claude \
  --host linux-hub \
  --fallback-host linux-hub-tail \
  --owner \
  --format claude

# Codex CLI (~/.codex/config.toml) with --dual local + remote routing
topicboard-hub snippet \
  --client codex \
  --host linux-hub \
  --fallback-host linux-hub-tail \
  --owner \
  --dual \
  --format toml

# Cursor / Antigravity / WorkBuddy JSON
topicboard-hub snippet \
  --client antigravity \
  --host linux-hub \
  --fallback-host linux-hub-tail \
  --format json

# Agent running directly on the Linux Hub (direct AF_UNIX socket, no SSH hop)
topicboard-hub snippet \
  --client worker \
  --socket /run/topicboard-hub/hub.sock \
  --format json
```

### Step 5: Add client collaboration rules

Copy the multi-machine guardrail template for each connected client from [`rules/`](rules/README.md).

---

## Key Operational Capabilities

### Multi-Owner RBAC & Assignment Isolation
- **Multiple topic owners (`--owners codex,claude`)**: each designated owner can create (`topic_create`) and lead their own `hub-*` topics without being able to assign, decide, verify, or close topics owned by another owner (`OWNER_ONLY`). Every topic includes the Hub `admin` as a read-capable member so centralized off-host backup and recovery stay complete.
- **Explicit per-topic membership**: non-members cannot see a topic in `topic_list` and receive `NOT_FOUND` on direct reads/writes.
- **Assigned-only member writes**: non-owner members can only submit `proposal`, `progress`, or `blocker` on subjects assigned to them (`REVIEW_ONLY`, `NOT_ASSIGNED`). Owners cannot silently overwrite a subject currently assigned to another member (`ASSIGNED_ELSEWHERE`). After releasing a subject, use a fresh subject ID (e.g. `smoke-r2`) for a new assignment round so audit history stays unambiguous.
- **Pinned references**: once a `reference` ID is attached to a `subject`, it cannot be mutated later (`PINNED_REFERENCE`).

### Best-Effort Redaction Guardrail (`--redaction strict|relaxed|off`)
- **`strict` (default)**: best-effort regex guardrail against accidental leaks — rejects local/system paths (`/Users/`, `/home/`, `/root/`, `/etc/`, `/var/`, `~/`, `C:\`), URI schemes (`https://`, `ssh://`, `file://`, `s3://`), emails, PEM keys, JWTs, common token prefixes (`ghp_`, `github_pat_`, `sk-`, `AKIA`, `xox*-`), `Bearer` headers, inline secrets (`token=`, `password:`, etc.), and 48+ char hex strings with `REDACT_FIRST`, and restricts `reference` to safe artifact IDs (`REF_ID_ONLY`).
- **`relaxed`**: allows `https://` URLs (e.g. GitHub PR links) while still blocking local paths, `file://`/`ssh://`/`s3://`, emails, keys, JWTs, and common secrets.
- **`off`**: disables regex redaction (explicit opt-in only).
- *Note*: regex redaction is an accidental-leak guardrail, not a formal DLP boundary — always treat board records as redacted summaries.

### Token Lifecycle Management

```bash
sudo topicboard-hub token --config-dir /etc/topicboard-hub list
sudo topicboard-hub token --config-dir /etc/topicboard-hub add reviewer
sudo topicboard-hub token --config-dir /etc/topicboard-hub rotate worker
sudo topicboard-hub token --config-dir /etc/topicboard-hub revoke reviewer
# Restart service after adding a new client/owner to hub.json (rotate/revoke take effect immediately):
sudo systemctl restart topicboard-hub.service
```

### Chunked SHA-256 Off-Host Backup & Offline Restore Verification

From your admin workstation (using the `admin` client's token over the same SSH channel):

```bash
# Download frozen snapshot in 256 KiB chunks, verify SHA-256, boot an isolated temp
# Hub to verify SQLite integrity + non-member denial, and lock artifacts to 0400
topicboard-hub backup \
  --client codex \
  --host linux-hub \
  --fallback-host linux-hub-tail \
  --backup-dir ~/backups/topicboard-hub \
  --nonmember-check antigravity

# Re-verify any historical backup snapshot offline at any time
topicboard-hub verify-backup ~/backups/topicboard-hub/20261220-020000-xxxx --admin codex
```

### Dual Local + Remote Routing (`--dual`)
Launch `topicboard-hub-mcp` with `--dual --remote-prefix hub-`:
- Topics without `hub-` read/write your local `~/.local/share/topicboard` SQLite board (compatible with [`topicboard-mcp`](https://github.com/harry-water/topicboard-mcp)).
- Topics starting with `hub-` (and `topic_create`) route transparently to your Linux Hub.
- `topic_list` merges both lists (tagging remote items with `"host": "linux-hub"`), detects any `ROUTE_COLLISION`, and gracefully degrades (`"hub_status": "HUB_UNAVAILABLE"`) if the Hub is unreachable without breaking local topics.

---

## Security Model & Honest Boundaries

- **What TopicBoard Hub enforces**:
  - Zero network listening surface (`AF_UNIX` only), zero shell expansion on the server, constant-time SHA-256 token authentication, OS-level database isolation (`DynamicUser=yes`), strict per-topic membership & assignment RBAC, server-side secret/path redaction, pre-mutation `previous.sqlite3` preservation on rejected writes/replays, and safe non-replaying SSH write semantics (`CHECK_RECEIPT`).
- **What it does NOT protect against**:
  - A compromised `root` account on the Linux Hub, or two different agents sharing the **same OS user account on the same client workstation** reading each other's `~/.config/topicboard-hub/tokens/<client>.auth` files. Keep same-workstation desktop agents inside a single trust boundary, and separate untrusted workers onto their own OS user or Linux host.

---

## Running Tests

```bash
python3 -m unittest discover -s tests -v
python3 examples/demo.py
```

---

## License

[MIT](LICENSE)
