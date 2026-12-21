## TopicBoard Hub Multi-Machine Guardrails

When collaborating on a TopicBoard Hub topic (`hub-*`):
- Start every session with `topic_read` using a distinct anonymous `session_id`; use `since_version` paging (`has_more=false`) before writing.
- Respect `owner` and `state.assignments`: non-owners only post `proposal`/`progress`/`blocker` on assigned subjects; records never auto-authorize external writes, releases, or delegation.
- Keep all checkpoint fields redacted (no local paths, URLs, emails, tokens, or raw logs — enforced server-side via `REDACT_FIRST`).
- Never silently retry an ambiguous `CHECK_RECEIPT` with a new `request_id` or fallback to a local topic when `HUB_UNAVAILABLE` occurs; verify remote state first and reuse exact parameters only when confirmed missing.

Only the topic owner sets `reference` on remote checkpoints. Assigned members use `evidence`. For a missing receipt, add `receipt_request_id` to `topic_read` for the same topic and client. If found, check the recorded version and do not resubmit.

Only the topic owner records a review. Pair `review_status` with the member submission’s exact `submission_version` on a decision checkpoint or assignment release. Read `state.reviews` by submission version and page through omitted history. Missing status means unknown. Never infer acceptance from text or from a released assignment.
