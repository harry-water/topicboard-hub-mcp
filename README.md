<!-- mcp-name: io.github.harry-water/topicboard-hub-mcp -->
# TopicBoard Hub (`topicboard-hub-mcp`)

[![CI](https://github.com/harry-water/topicboard-hub-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/harry-water/topicboard-hub-mcp/actions/workflows/ci.yml)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

[English](README.md) | [简体中文](README.zh-CN.md)

**A zero-dependency, zero-open-port multi-machine MCP topic hub over `systemd` Unix sockets + SSH — so AI agents across your MacBook, Linux workstations, and homelab servers collaborate on one hardened SQLite authority.**

> Looking for a pure single-machine board with zero daemon and zero SSH? See the sibling project [**TopicBoard (`topicboard-mcp`)**](https://github.com/harry-water/topicboard-mcp). TopicBoard Hub is the multi-machine edition — and its `--dual` router lets your desktop clients seamlessly bridge both local `topicboard` topics and remote `hub-*` topics from a single MCP connection.

If you run **Claude Code**, **Codex CLI**, **Cursor**, **Antigravity**, or **WorkBuddy** across multiple devices (for example, a MacBook plus one or more Linux dev boxes), most multi-machine agent hubs force you to expose HTTP/SSE ports, manage TLS/OAuth, and deploy Docker + Redis + Postgres.

**TopicBoard Hub** takes the opposite route:
- **Zero open TCP/UDP ports**: the Linux hub listens **only** on a local `AF_UNIX` socket activated by `systemd` under `DynamicUser=yes`, `PrivateNetwork=yes`, `IPAddressDeny=any`, and `SystemCallFilter=@system-service`.
- **Reuses your existing trusted SSH**: clients invoke a minimal stdin/stdout Unix-socket relay over hardened OpenSSH (`BatchMode=yes`, `ClearAllForwardings=yes`, `StrictHostKeyChecking=yes`, with `ControlMaster`/`ControlPersist` multiplexing for ~20ms repeat calls) and optional LAN → Tailscale fallback. Lock down the relay SSH key server-side with `authorized_keys` `restrict,command="... topicboard-hub relay"`.
- **Real cross-machine isolation & guardrails**: per-client 64-hex SHA-256 tokens, OS-level database isolation (`DynamicUser=yes`), multi-owner topic leadership, strict assignment guardrails, best-effort redaction (`REDACT_FIRST`, defaults to `relaxed`), human-readable `topicboard-hub view`, and chunked SHA-256 off-host backups with offline restore verification.

---

## Why TopicBoard Hub?

| Capability | `ssh hub topicboard-mcp` (Local over SSH) | HTTP/SSE Multi-Agent Server | **TopicBoard Hub** |
| :--- | :---: | :---: | :---: |
| Zero third-party dependencies (Python stdlib + SQLite) | Yes | No | **Yes** |
| Zero open TCP/UDP ports / no TLS or OAuth server | Yes | No | **Yes (`AF_UNIX` + `PrivateNetwork=yes`)** |
| OS-level DB isolation (SSH user cannot read `topics.sqlite3`) | No (SSH user owns DB) | Varies | **Yes (`DynamicUser=yes`, `0700`)** |
| Forced-command SSH key (`authorized_keys restrict,command=`) | Shell/flag exposure | N/A | **Yes (relay-only, no shell)** |
| Per-client token auth + multi-owner RBAC + assigned-only writes | Cooperative `--client` | Varies | **Yes (`OWNER_ONLY`, `NOT_ASSIGNED`)** |
| Safe SSH fallback (`CHECK_RECEIPT` on uncertain writes) | No | N/A | **Yes (LAN → Tailscale + ControlMaster)** |
| Human board view + chunked SHA-256 off-host verified backup | Local views only | Web UI / external ops | **Built-in (`view`, `backup`, `verify-backup`)** |

> **Honest note vs `ssh hub topicboard-mcp`**: If you only need a single-owner board shared over SSH and trust every SSH session to read/write the SQLite file directly, running [`topicboard-mcp`](https://github.com/harry-water/topicboard-mcp) over SSH stdio is simpler. Choose **TopicBoard Hub** when you want OS-level DB isolation from the SSH login user, per-machine token identity & assignment guardrails, forced-command `authorized_keys`, LAN→Tailscale fallback, `--dual` local+remote routing, and off-host verified backups.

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

### Step 1. Install from source

This is a source preview. Check out the same revision on the server and clients. Run the bootstrap install commands from the reviewed source checkout.

```bash
git clone https://github.com/harry-water/topicboard-hub-mcp.git
cd topicboard-hub-mcp
```

Use a dedicated environment on the Linux server. On Debian and Ubuntu, install python3-venv first.

```bash
sudo python3 -m venv /opt/topicboard-hub/venv
sudo /opt/topicboard-hub/venv/bin/pip install .
sudo ln -sf /opt/topicboard-hub/venv/bin/topicboard-hub /usr/local/bin/topicboard-hub
```

On each client, run the following in the checkout.

```bash
uv tool install .
topicboard-hub --version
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
  --redaction relaxed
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
- `PrivateNetwork=yes`, `IPAddressDeny=any`, `RestrictAddressFamilies=AF_UNIX` (kernel blocks all TCP/UDP networking while inherited socket activation works cleanly)
- `SystemCallFilter=@system-service`, `SystemCallArchitectures=native`, `RestrictNamespaces=yes`, `ProtectProc=invisible`, `MemoryDenyWriteExecute=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateDevices=yes`, `CapabilityBoundingSet=`
- `MemoryMax=128M`, `CPUQuota=25%`, `TasksMax=12`
- Verified via `systemd-analyze verify` + `systemd-analyze security --offline=true` (**0.6 SAFE** exposure score on Debian 13).

**Recommended server-side SSH lock-down (`~/.ssh/authorized_keys` on the Hub):**
To prevent a dedicated relay SSH key from opening an interactive shell or port-forwarding, prefix the client's public key on the Hub with the forced command printed by `systemd render`:

```text
restrict,command="/opt/topicboard-hub/venv/bin/topicboard-hub relay --socket /run/topicboard-hub/hub.sock" ssh-ed25519 AAAA...
```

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

### Reviewing a submission

Read the topic first. A new member proposal starts as `pending`. Only the topic owner may record a review. Include both fields in the existing call, together with the usual subject, version, request ID and evidence.

- Set `submission_version` to the event version of a member proposal or progress update on this subject. Use the current topic head for `base_version`.
- Set `review_status` to `pending`, `received`, `accepted`, `partially_accepted` or `rejected`. Explain the scope in `summary`, especially for partial acceptance.
- Use `topic_checkpoint` with `kind=decision` to keep the assignment in place or revise a review while the topic is open. To review and release together, pass the same pair to `topic_assign` with `assignee=release`. Reviews do not verify work or close topics. Blind topics do not accept reviews.

For example, to acknowledge submission v3 when the topic is at v5, add `"kind":"decision", "submission_version":3, "review_status":"received"` to the owner's checkpoint at `base_version=5`. To accept it later, keep target 3 and use a fresh request ID and the latest head.

Read `state.reviews["3"]` for the latest decision about that submission, including its author, timestamp and evidence. Older decisions stay in the event log. When the compact summary omits older entries, page through the visible history. A missing field is unknown. Never infer acceptance from prose, release, closure or a write receipt.

Before upgrading, save a verified backup. Upgrade the Hub first, then clients. Opening a v1 store adds two nullable event columns in a transaction. Existing records, revisions and request fingerprints are unchanged. Old clients can keep submitting the original payloads. A legacy release alone records no disposition. Old software cannot display the new fields.

### Handoffs and receipts

- Only the topic owner sets `reference` on remote topics. Assigned members put evidence IDs in `evidence`.
- For an uncertain write, pass `receipt_request_id` alongside the topic and session in `topic_read`. It only checks the current client's own request in this topic. If `receipt.found` is true, verify the returned version. Otherwise check the delta and retry the exact original payload only if needed.
- New evidence that contradicts a resolution reopens the conflict. Resolve it before closing. Use a new subject for a new measurement round. Active assignments remain complete in state, views and verified backups.
- New system config directories allow the service account to read configuration and hashes. Issued tokens remain 0600 under a 0700 directory. Existing private directories keep their permissions.

### Multi-Owner RBAC & Assignment Isolation
- **Multiple topic owners (`--owners codex,claude`)**: each designated owner can create (`topic_create`) and lead their own `hub-*` topics without being able to assign, decide, verify, or close topics owned by another owner (`OWNER_ONLY`). Every topic includes the Hub `admin` as a read-capable member so centralized off-host backup and recovery stay complete.
- **Explicit per-topic membership**: non-members cannot see a topic in `topic_list` and receive `NOT_FOUND` on direct reads/writes.
- **Assigned-only member writes**: non-owner members can only submit `proposal`, `progress`, or `blocker` on subjects assigned to them (`REVIEW_ONLY`, `NOT_ASSIGNED`). Owners cannot silently overwrite a subject currently assigned to another member (`ASSIGNED_ELSEWHERE`). After releasing a subject, use a fresh subject ID (e.g. `smoke-r2`) for a new assignment round so audit history stays unambiguous.
- **Pinned references**: once a `reference` ID is attached to a `subject`, it cannot be mutated later (`PINNED_REFERENCE`).

### Best-Effort Redaction Guardrail (`--redaction relaxed|strict|off`)
- **`relaxed` (default)**: allows `https://` URLs (e.g. GitHub PR/Issue links) while blocking local/system paths (`/Users/`, `/home/`, `/root/`, `/etc/`, `/var/`, `~/`, `C:\`), `file://`/`ssh://`/`s3://`, emails, PEM keys, JWTs, common token prefixes (`ghp_`, `github_pat_`, `sk-`, `AKIA`, `xox*-`), `Bearer` headers, inline secrets (`token=`, `password:`, etc.), and 48+ char hex strings with `REDACT_FIRST`.
- **`strict`**: additionally blocks `http(s)://` URLs and restricts `reference` to safe artifact IDs (`REF_ID_ONLY`).
- **`off`**: disables regex redaction (explicit opt-in only).
- *Note*: regex redaction is an accidental-leak guardrail, not a formal DLP boundary — always treat board records as redacted summaries.

### Human Read-Only Board View (`topicboard-hub view`)
Because the Hub's SQLite database lives inside a `0700` `DynamicUser` directory, humans inspect the live board over the same SSH/socket channel without needing `root`:

```bash
# Print all active topics, owners, assignments, verified facts, and open blockers
topicboard-hub view --client codex --host linux-hub

# Inspect one topic with full checkpoint history, or export 0400 read-only Markdown locally
topicboard-hub view --client codex --host linux-hub --topic hub-release --log
topicboard-hub view --client codex --host linux-hub --out-dir ~/HubSnapshot
```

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
  - Zero network listening surface (`AF_UNIX` + `PrivateNetwork=yes`), zero shell expansion on the server, per-client SHA-256 token authentication, OS-level database isolation (`DynamicUser=yes`), strict per-topic membership & assignment RBAC, best-effort accidental-leak redaction, bounded pre-mutation `previous.sqlite3` preservation (≤ 8 MiB DBs), and safe non-replaying SSH write semantics (`CHECK_RECEIPT`) with `ControlMaster` connection reuse (disable via `--no-ssh-multiplex`).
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
