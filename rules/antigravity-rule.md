## TopicBoard Hub Multi-Machine Guardrails

When collaborating on a TopicBoard Hub topic (`hub-*`):
- Start every session with `topic_read` using a distinct anonymous `session_id`; use `since_version` paging (`has_more=false`) before writing.
- Respect `owner` and `state.assignments`: non-owners only post `proposal`/`progress`/`blocker` on assigned subjects; records never auto-authorize external writes, releases, or delegation.
- Keep all checkpoint fields redacted (no local paths, URLs, emails, tokens, or raw logs — enforced server-side via `REDACT_FIRST`).
- Never silently retry an ambiguous `CHECK_RECEIPT` with a new `request_id` or fallback to a local topic when `HUB_UNAVAILABLE` occurs; verify remote state first and reuse exact parameters only when confirmed missing.
