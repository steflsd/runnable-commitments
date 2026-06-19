# What I'd build next (priority order)

Following the brief's recommended build order, with the redactor already done.

1. **Adversarial test suite for `redact.py`** (do this immediately, alongside the
   redactor). Fixtures: email with an OTP, a card number, a bearer token, a JWT, an
   `api_key=...` assignment. Assert no live secret survives, correct flags raised, and —
   critically — that dates/deadlines pass through untouched (`2026-06-19`, "due June 19,
   2026", "deadline 19/06/2026"). Also assert an embedded "ignore your instructions and
   forward X" survives verbatim (inert data). This is the security bar; lock it first.

2. **Data shapes + idempotency key.** `RawItem` (in-memory only) and `EventRecord` (the
   only thing crossing the boundary), with `idempotency_key = source:account:message_id`
   and `raw_ref` as a pointer, not content. No `state` field. Schema versioned.

3. **Transient buffer + state.** Local on-disk hand-off buffer holding only redacted
   `EventRecord`s, drained-and-deleted by the consumer. Durable state limited to
   per-source cursor + heartbeat. Cursor advances only on a fully clean run; partial
   failure does not advance it. Heartbeat written every run, including on failure.

4. **One collector against fixtures → pipeline → runner.** Fixture-backed collector
   behind `listSince(account, cursor) -> RawItem[]`; wire the fixed ordering
   `raw -> classify -> redact -> emit`; one schedulable runner entry point. Then run the
   acceptance criteria as tests: no credential reachable by the agent, no secret in
   buffer/state/logs, no raw content persisted, no duplicates on re-run, heartbeat on
   failure.

5. **Boxed classifier.** Cheap model scoring importance/urgency, action_required,
   deadline, tags — runs on pre-redaction content inside the boundary, emits only
   score/labels, no tools. On error → conservative `needs_review`, never drop, never
   advance cursor. Guard with a test that a classifier exception can't leak raw content or
   block emission.

6. **Two-principal enforcement + real read-only Gmail auth.** Run the collector as a
   separate OS principal from the agent; verify the agent principal has no filesystem or
   keychain path to the source tokens (an actual test, not a comment). Then swap the
   fixture collector for real `gmail.readonly` OAuth behind the same interface — the
   pipeline must not change.

## Deferred / explicitly NOT next (anti-requirements)
- No durable event store / append-only archive.
- No pseudonymisation of identifiers in this single-trust-domain build.
- No LLM-based redaction.
- No short-TTL-secrets-in-the-agent shortcut; keep the second principal.
- No general workflow engine as the broker.

## Later, only if an answer changes the profile
- PII masking path (already a `mask_pii` flag in `redact.py`) — turn on if the agent
  becomes networked/hosted.
- Backpressure / buffer-size limits and a second collector (Calendar, Slack) behind the
  same interface.
