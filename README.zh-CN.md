<!-- mcp-name: io.github.harry-water/topicboard-hub-mcp -->
# TopicBoard Hub (`topicboard-hub-mcp`)

[![CI](https://github.com/harry-water/topicboard-hub-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/harry-water/topicboard-hub-mcp/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/topicboard-hub-mcp.svg)](https://pypi.org/project/topicboard-hub-mcp/)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

[English](README.md) | [简体中文](README.zh-CN.md)

**零第三方依赖、零开放网络端口的跨设备多 Agent 协作中枢（`systemd` Unix 套接字 + 可信 SSH + MCP），让分布在你 MacBook、Linux 工作站与家庭服务器上的多个 AI 客户端共享同一套高加固 SQLite 权威状态机。**

> 如果你只需要单台电脑上的纯本机协作板（无守护进程、无 SSH），请看同系列本机版 [**TopicBoard (`topicboard-mcp`)**](https://github.com/harry-water/topicboard-mcp)。TopicBoard Hub 是面向跨设备小工作室 / Home Lab 的多机版；并且通过 `--dual` 双路由模式，桌面客户端只需配一条 MCP，就能同时访问本机主题和远端 `hub-*` 主题。

当你同时在多台机器上跑 **Claude Code**、**Codex CLI**、**Cursor**、**Antigravity** 或 **WorkBuddy** 时，市面上大多数跨机协作框架都会要求你开放 HTTP/SSE 端口、配置 TLS/OAuth，再拉一套 Docker + Redis + Postgres。

**TopicBoard Hub** 走完全相反的极简加固路线：
- **零开放 TCP/UDP 端口**：Linux 服务端仅监听本机 `AF_UNIX` 域套接字，由 `systemd` 套接字激活并运行在 `DynamicUser=yes` + `RestrictAddressFamilies=AF_UNIX` 沙箱下。
- **直接复用已有可信 SSH**：客户端经加固 OpenSSH（`BatchMode=yes`、`ClearAllForwardings=yes`、`StrictHostKeyChecking=yes`）调用 50 行极简 `relay` 中继，原生支持局域网 → Tailscale 自动回退。
- **真正的跨端身份隔离与防泄密护栏**：每端独立 64 位十六进制令牌（常量时间 SHA-256 校验）、多主控主题所有权隔离、严格分工写入校验、服务端强制脱敏拦截（`REDACT_FIRST`）、写前原子恢复点（`previous.sqlite3`），以及分块 SHA-256 异机备份与隔离离线恢复校验。

---

## 为什么选择 TopicBoard Hub？

| 能力 | 共享 Git / Markdown | HTTP/SSE 跨机服务 | 本机版 [`topicboard-mcp`](https://github.com/harry-water/topicboard-mcp) | **TopicBoard Hub** |
| :--- | :---: | :---: | :---: | :---: |
| 零第三方依赖（纯 Python 标准库 + SQLite） | 不适用 | 否 | 是 | **是** |
| 跨设备协作（Mac + Linux + Tailscale） | 极易冲突 | 是 | 单机 | **是（复用可信 SSH）** |
| 零开放 TCP/UDP 端口 / 免 TLS 与 OAuth | 是 | 否 | 是 | **是（`AF_UNIX` + `systemd`）** |
| 每端独立令牌鉴权 + OS 级数据库隔离 | 否 | 视方案而定 | 协作式标签 | **是（SHA-256 + `DynamicUser`）** |
| 多主控 RBAC + 非负责人仅限已分工条目写入 | 否 | 视方案而定 | 单机规则 | **是（`OWNER_ONLY` / `NOT_ASSIGNED`）** |
| 服务端强制路径/密钥/邮箱脱敏拦截 | 否 | 极少 | 客户端规则 | **是（`REDACT_FIRST`）** |
| 安全 SSH 回退（绝不盲目重放结果不明的写操作） | 不适用 | 不适用 | 不适用 | **是（`CHECK_RECEIPT`）** |
| 分块 SHA-256 异机备份 + 离线恢复自动验库 | 手动 | 需另配数据库运维 | 本机备份 | **开箱内置（`backup` / `verify-backup`）** |

### 5 秒本地实战演示（零配置、真 `AF_UNIX` 套接字）

在完全隔离的临时目录内启动真实 Unix 套接字 Hub，一键跑通伪造令牌拦截、多主控隔离、脱敏闸门、分工护栏与分块备份恢复验收：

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

## 架构一览

```text
  macOS / Linux 客户端（stdio MCP）                Linux Hub 宿主机（零开放 TCP/UDP 端口）
  ┌──────────────────────────────────┐           ┌──────────────────────────────────────────────────┐
  │ Claude · Codex · Cursor · Worker │           │ SSH 账号（仅属 SocketGroup，无权直接读库）        │
  │ topicboard-hub-mcp --host hub    │           │   └─ topicboard-hub relay（stdin ↔ AF_UNIX）     │
  │   · 0600 <client>.auth 令牌      │══ SSH -T ═╪══════════════════════╗                           │
  │   · 局域网 → Tailscale 智能回退   │           │                      ▼                           │
  │   · 可选 --dual 本地+远端双路由   │           │   systemd 套接字 (/run/topicboard-hub/hub.sock)   │
  └──────────────────────────────────┘           │                      ▼                           │
                                                 │   topicboard-hub serve (DynamicUser=yes, 128M)   │
                                                 │   · 常量时间 SHA-256 鉴权 (clients.json)         │
                                                 │   · 多主控 RBAC + 服务端 REDACT_FIRST 脱敏闸门    │
                                                 │   · SQLite WAL（不可变触发器 + CAS 乐观锁）      │
                                                 │   · previous.sqlite3 写前原子恢复点              │
                                                 └──────────────────────────────────────────────────┘
```

---

## 平台支持

- **Hub 服务端（`serve` / `systemd`）**：Linux（Debian / Ubuntu / Arch / Fedora 原生 `systemd`；NixOS 可用 `systemd render` 生成单元并写入 `configuration.nix` 或配合 `--unit-dir /usr/local/lib/systemd/system`），亦支持在 macOS 上用 `--socket` 做本地联调测试。Python 3.9+，零第三方依赖。
- **MCP 客户端桥接（`topicboard-hub-mcp`）**：macOS 与 Linux（使用系统标准 `/usr/bin/ssh`）。

---

## 快速上手：部署 Linux Hub 并接入多端

### 第 1 步：在 Linux Hub 与各客户端安装

**在 Linux Hub 服务端**（装在 `/home` 之外，确保 `systemd` 开启 `ProtectHome=yes` 时可正常执行；Debian/Ubuntu 请先确保已装 `python3-venv`）：

```bash
# Debian/Ubuntu: sudo apt install -y python3-venv
sudo python3 -m venv /opt/topicboard-hub/venv
sudo /opt/topicboard-hub/venv/bin/pip install topicboard-hub-mcp
sudo ln -sf /opt/topicboard-hub/venv/bin/topicboard-hub /usr/local/bin/topicboard-hub
```

**在各客户端机器（macOS / Linux）：**

```bash
# 方式 A（推荐）：从 PyPI 干净安装
uv tool install topicboard-hub-mcp
# 或使用 pipx：
pipx install topicboard-hub-mcp

# 方式 B（零安装直跑）：哪怕只有系统自带 Python 3.9 也能直接运行
git clone https://github.com/harry-water/topicboard-hub-mcp.git ~/topicboard-hub-mcp
PYTHONPATH=~/topicboard-hub-mcp/src python3 -m topicboard_hub --help
```

### 第 2 步：在 Linux 服务端初始化配置与令牌

```bash
# 创建 root 所属的 /etc/topicboard-hub/{hub.json,clients.json}（仅存哈希），并签发每端 0600 令牌
sudo /opt/topicboard-hub/venv/bin/topicboard-hub init \
  --config-dir /etc/topicboard-hub \
  --clients codex,claude,antigravity,worker \
  --owners codex,claude \
  --admin codex \
  --topic-prefix hub- \
  --host-label linux-hub \
  --redaction strict
```

初始化后会在 `/etc/topicboard-hub/issued-tokens/<client>.auth` 下生成各端令牌：
1. 将各 `<client>.auth` 安全分发至对应客户端机器的 `~/.config/topicboard-hub/tokens/<client>.auth`（确保权限 `chmod 600`）；
2. 分发完成后删除服务端上的 `/etc/topicboard-hub/issued-tokens/` 目录，确保 Linux Hub 仅保留 `clients.json` 中的 SHA-256 哈希；
3. 在每台客户端上先交互式执行一次 `ssh linux-hub true`，把 Hub 主机公钥写入 `~/.ssh/known_hosts`（`StrictHostKeyChecking=yes` 要求）。

### 第 3 步：部署高加固 `systemd` 套接字激活服务（Linux Hub）

先在 Linux Hub 上创建专用于连接套接字的组（例如 `topicboard`），把允许 SSH 中继的账号加入该组（注意：新加组需重新登录或新建 SSH 会话后生效），然后预览或一键安装单元文件：

```bash
sudo groupadd -f topicboard
sudo usermod -aG topicboard <你的-ssh-用户名>

# 预览生成的加固 .socket 与 .service 文件
/opt/topicboard-hub/venv/bin/topicboard-hub systemd render \
  --python /opt/topicboard-hub/venv/bin/python3 \
  --config-dir /etc/topicboard-hub \
  --socket-group topicboard

# 以 root 原子安装（DynamicUser 首次启动时自动初始化 /var/lib/private/topicboard-hub）
sudo /opt/topicboard-hub/venv/bin/topicboard-hub systemd install \
  --python /opt/topicboard-hub/venv/bin/python3 \
  --config-dir /etc/topicboard-hub \
  --socket-group topicboard
```

生成的单元文件默认开启：
- `DynamicUser=yes` + `StateDirectoryMode=0700`（普通 SSH 登录用户无法直读 `topics.sqlite3`；配置与哈希独立存放于只读 `/etc/topicboard-hub`）
- `/run/topicboard-hub/` 目录权限 `0755`，套接字本身 `SocketMode=0660` + `SocketGroup=topicboard`，仅授权组成员可连接 `hub.sock`
- `RestrictAddressFamilies=AF_UNIX`（内核级禁止一切 TCP/UDP 网络访问）
- `ProtectSystem=strict`、`ProtectHome=yes`、`PrivateDevices=yes`、`CapabilityBoundingSet=`
- `MemoryMax=128M`、`CPUQuota=25%`、`TasksMax=12`

*(如在非 systemd 环境做普通用户本地联调，可运行 `topicboard-hub init --data-dir /tmp/hub-data --with-example`，再启动 `topicboard-hub serve --data-dir /tmp/hub-data --socket /tmp/hub.sock`。)*

### 第 4 步：一键生成各客户端 MCP 配置（含绝对路径）

```bash
# Claude Code（主控角色，暴露 topic_create，支持局域网 → Tailscale 自动回退）
topicboard-hub snippet \
  --client claude \
  --host linux-hub \
  --fallback-host linux-hub-tail \
  --owner \
  --format claude

# Codex CLI（~/.codex/config.toml，开启 --dual 同时路由本地主题与远端 hub-* 主题）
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

# 直接运行在 Linux Hub 本机的 Worker（直连 AF_UNIX 套接字，无需经 SSH）
topicboard-hub snippet \
  --client worker \
  --socket /run/topicboard-hub/hub.sock \
  --format json
```

### 第 5 步：贴入多端协作规则模板

各客户端的脱敏协作守则模板已附带在 [`rules/`](rules/README.md) 中，涵盖先读后写、差量翻页、防泄密脱敏、以及 `CHECK_RECEIPT` / `HUB_UNAVAILABLE` 正确处置方式。

---

## 核心治理与运维能力

### 多主控所有权隔离与分工护栏
- **多主控并行（`--owners codex,claude`）**：每位获准主控均可经 `topic_create` 创建并主导自己的 `hub-*` 主题，且无法越权改派、核验、裁决或结案他人主导的主题（返回 `OWNER_ONLY`）。所有新建主题须将 Hub `admin` 列为可读成员，以保障集中异机备份完整无遗漏。
- **显式成员可见性**：未被列入 `members` 的客户端在 `topic_list` 中看不到该主题，直查直写均返回 `NOT_FOUND`。
- **非负责人严格分工护栏**：普通成员仅能对自己名下已分工的 `subject` 提交 `proposal` / `progress` / `blocker`（越级返回 `REVIEW_ONLY`，未分工返回 `NOT_ASSIGNED`）；负责人亦不能覆写已派给他人且在途的 `subject`（`ASSIGNED_ELSEWHERE`）。解除分工后如需新一轮派单，请使用新的 `subject` 编号（如 `smoke-r2`）以保持审计流水清晰。
- **引用不可篡改**：同一 `subject` 绑定 `reference` 后即锁定，后续不可静默改写（`PINNED_REFERENCE`）。

### 服务端防误泄脱敏护栏（`--redaction strict|relaxed|off`）
- **`strict`（默认）**：尽力而为的正则防误泄护栏——自动拦截 `/Users/`、`/home/`、`/root/`、`/etc/`、`/var/`、`~/`、`C:\` 本机路径、`https://`/`ssh://`/`file://`/`s3://` 链接、邮箱、PEM 私钥、JWT、常见密钥前缀（`ghp_`、`github_pat_`、`sk-`、`AKIA`、`xox*-`）、`Bearer` 令牌、内联密钥及 48 位以上十六进制串（返回 `REDACT_FIRST`），且限制 `reference` 仅允许安全编号（`REF_ID_ONLY`）。
- **`relaxed`**：放行 `https://` 链接（便于引用 GitHub PR/Issue），仍拦截本机路径、`file://`/`ssh://`/`s3://`、邮箱、JWT 与常见密钥。
- **`off`**：显式关闭正则护栏。
- *说明*：正则护栏用于防止日常误贴敏感信息，并非形式化 DLP 边界，请始终只往主题板写入脱敏摘要。

### 令牌生命周期管理

```bash
sudo topicboard-hub token --config-dir /etc/topicboard-hub list
sudo topicboard-hub token --config-dir /etc/topicboard-hub add reviewer
sudo topicboard-hub token --config-dir /etc/topicboard-hub rotate worker
sudo topicboard-hub token --config-dir /etc/topicboard-hub revoke reviewer
# 新增客户端或主控修改了 hub.json 后请重启服务（rotate/revoke 立即生效）：
sudo systemctl restart topicboard-hub.service
```

### 分块 SHA-256 异机备份与隔离离线恢复校验

在管理员工作站上，直接复用同一条 SSH 通道完成全库冻结快照拉取、SHA-256 核验、独立临时实例试恢复（含 SQLite 完整性与非成员拒绝验收），并将产物锁定为 `0400` 只读：

```bash
topicboard-hub backup \
  --client codex \
  --host linux-hub \
  --fallback-host linux-hub-tail \
  --backup-dir ~/backups/topicboard-hub \
  --nonmember-check antigravity

# 随时对历史快照做离线隔离复核
topicboard-hub verify-backup ~/backups/topicboard-hub/20261220-020000-xxxx --admin codex
```

### 本地 + 远端双路由（`--dual`）
为 `topicboard-hub-mcp` 开启 `--dual --remote-prefix hub-` 后：
- 不带 `hub-` 前缀的主题继续读写本机 `~/.local/share/topicboard`（与本机版 [`topicboard-mcp`](https://github.com/harry-water/topicboard-mcp) 数据库完全兼容）；
- 带 `hub-` 前缀的主题及 `topic_create` 自动路由至 Linux Hub；
- `topic_list` 自动合并本地与远端列表（远端条目附带 `"host"` 标识），自动拦截同名路由碰撞（`ROUTE_COLLISION`），且远端断网时优雅降级返回 `"hub_status": "HUB_UNAVAILABLE"`，不影响本机主题照常使用。

---

## 安全边界说明（坦诚声明）

- **它能防什么**：无监听端口暴露面（仅 `AF_UNIX`）、服务端零 Shell 拼接、常量时间 SHA-256 令牌鉴权、`DynamicUser` 操作系统级库文件隔离、按主题成员与分工 RBAC、服务端脱敏闸门、失败/重放写操作绝不覆盖 `previous.sqlite3` 恢复点、以及 SSH 写超时绝不盲目重放（`CHECK_RECEIPT`）。
- **它不防什么**：Linux Hub 宿主机 `root` 沦陷，或**同一台桌面电脑、同一系统用户下**的不同客户端互相读取 `~/.config/topicboard-hub/tokens/<client>.auth`。请将同机桌面应用视为同一信任域，把不可信或隔离 Worker 放到独立系统账号或独立 Linux 主机上运行。

---

## 运行自测

```bash
python3 -m unittest discover -s tests -v
python3 examples/demo.py
```

---

## 开源协议

[MIT](LICENSE)
