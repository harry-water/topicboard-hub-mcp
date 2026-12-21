## TopicBoard Hub Collaboration (WorkBuddy)

When working on a TopicBoard Hub topic (`hub-*`):
- Always call `topic_read` with a unique anonymous `session_id` first; verify `owner`, `version`, and `state.assignments` before contributing.
- Use `since_version` paging (`has_more=false`) before submitting a `proposal`/`progress`/`blocker` on your assigned subject.
- Keep checkpoints redacted (no local file paths, URLs, emails, keys, or raw logs — the Hub rejects unredacted writes with `REDACT_FIRST`).
- On macOS, WorkBuddy requires **Privacy & Security → Local Network** enabled if connecting to a LAN Hub over SSH. When using `--dual` mode inside a sandbox, launch `topicboard-hub-mcp` with `--no-render` (a `projection: "pending"` reply still means your write committed — never double-submit).
- On `CHECK_RECEIPT`, read state first and only retry with the exact same `request_id` and payload if absent.

Only the topic owner sets `reference` on remote checkpoints. Assigned members use `evidence`. For a missing receipt, add `receipt_request_id` to `topic_read` for the same topic and client. If found, check the recorded version and do not resubmit.

Only the topic owner records a review. Pair `review_status` with the member submission’s exact `submission_version` on a decision checkpoint or assignment release. Read `state.reviews` by submission version and page through omitted history. Missing status means unknown. Never infer acceptance from text or from a released assignment.
