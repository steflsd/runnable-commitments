# What I'd build next (priority order)

1. **Source adapter + runner for one real source (Gmail, read-only).**
   The redactor is the core module; next is the thing that feeds it. Implement
   the OAuth read-only flow, the windowed pull since the cursor, and the
   per-run orchestration. This is what makes Airlock actually do its job.

2. **Cursor / state.json + clean-run semantics.**
   Per-account opaque watermark + per-source heartbeat. Advance the cursor only
   on a fully clean run; on any error, retry the whole window next run. Verify
   the consumer-side dedup story (idempotency key) holds against the resulting
   duplicates.

3. **Spool writer + drain protocol.**
   One JSON `EventRecord` per file in a permission-restricted directory.
   Define the atomic write (temp file + rename) and the consumer's
   read-then-delete contract so a crash never loses or double-delivers beyond
   what dedup absorbs. Document the `EventRecord` schema (summary,
   classification, `raw_ref`, idempotency key, `sensitive_flags`; explicitly no
   `state` field, no pseudonym).

4. **Classifier behind its interface.**
   Ship the deterministic heuristic ranker first (zero model dependency), with
   the `needs_review` fallback on error. Then optionally drop in a small boxed
   local model behind the same interface. Keep its only capability "emit a
   score".

5. **Process / principal isolation + secret delivery.**
   Run Airlock and the agent as separate OS users (or containers). Wire
   just-in-time, per-principal secret materialisation (secrets manager or
   keychain), and confirm credentials never touch the spool or state.json.
   Minimise OAuth scopes; any send capability is a separate narrower credential.

6. **Redactor hardening + test corpus.**
   Grow a regression corpus of real-shaped messages: true secrets that MUST be
   caught and PII / ordinary numbers that MUST be preserved (over-redaction is a
   first-class failure here). Add tuning for false negatives on novel token
   formats, and consider entropy-based detection as a backstop for
   cue-less secrets. Measure precision/recall on the corpus in CI.

7. **Host hardening + scheduling.**
   systemd timer / cron, least-privilege IAM, no inbound port, minimal
   dependency surface, patch cadence. Make "Airlock stays boring" enforceable
   rather than aspirational.

8. **Observability that doesn't become a store.**
   Emit non-sensitive operational metrics/logs (run counts, latency, error
   rates, redaction-category counts — never the secrets or content). Heartbeat
   alerting if a source goes stale. Keep logs free of raw content so the logger
   doesn't quietly become the durable copy the design forbids.

## Deliberately deferred (out of scope until requirements change)

- Identifier pseudonyms / entity resolution (would need an encrypted mapping;
  serves neither dedup nor classification today).
- Live interactive tool calls (that's a tool-broker / MCP, a different shape).
- Multi-trust-domain support (separate agent / broker / data-owner parties).
- Any send / write / delete capability on the primary credential.
