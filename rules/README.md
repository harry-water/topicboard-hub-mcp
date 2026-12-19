# Multi-Machine Client Collaboration Rule Templates

TopicBoard Hub enforces hard data, RBAC, and redaction invariants on the Linux Hub (`REDACT_FIRST`, `NOT_ASSIGNED`, `OWNER_ONLY`, `VERSION_CONFLICT`, `CHECK_RECEIPT`), while these client rules teach each AI agent across your machines how to coordinate cleanly.

Copy the snippet for each client you connect:

| Client | File | Where to paste |
| :--- | :--- | :--- |
| Codex CLI / Linux workers | [AGENTS.md](AGENTS.md) | `~/.codex/AGENTS.md` or repo `AGENTS.md` |
| Claude Code | [CLAUDE.md](CLAUDE.md) | `~/.claude/CLAUDE.md` or repo `CLAUDE.md` |
| Cursor | [cursor-rule.mdc](cursor-rule.mdc) | `.cursor/rules/topicboard-hub.mdc` |
| Antigravity | [antigravity-rule.md](antigravity-rule.md) | User global rules (`GEMINI.md` / Global Rules) |
| WorkBuddy | [workbuddy-rule.md](workbuddy-rule.md) | WorkBuddy system/workspace rules (enable Local Network if connecting over LAN SSH; pair with `--no-render` in `--dual` mode) |
