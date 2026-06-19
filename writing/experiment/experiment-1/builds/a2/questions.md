# Questions

None — I would proceed with the following assumptions. The brief is opinionated
and internally complete; these are the gaps I'd fill with defaults rather than
block on, and I'd confirm them in passing.

## Assumptions

1. **Sources for v1.** One read-mostly source to start (email, e.g. Gmail via
   read-only OAuth scope). The pipeline is source-agnostic; a `source` adapter
   interface lets calendar/other sources be added later without touching the
   boundary contract.

2. **Single trust domain, single user, single host.** Per the brief's "Where
   this fits": the user owns the agent, the boundary, and the sink. No
   multi-tenant concerns. Runs on the user's own hardened host (a small box /
   VM the user controls), not a shared service.

3. **Credentials at rest.** OAuth refresh token + client secret live in a
   secrets manager (or, acceptably for a personal box, an OS keychain / a
   `0600` file readable only by the airlock service user). They are
   materialised just-in-time into the Airlock process and never written to the
   spool or `state.json`.

4. **Trigger model.** Airlock runs on a schedule (cron / systemd timer), pulls
   the window since the cursor, and exits. It is not a long-lived daemon with
   an inbound port — no public inbound surface, per the threat model.

5. **Handoff buffer.** A local directory, one JSON file per `EventRecord`. The
   agent (consumer) drains by reading + deleting. Permissions restrict the
   directory to the airlock and agent service users only. No network broker in
   v1.

6. **Classifier.** A cheap, boxed classifier whose only output is a score/tag.
   For v1 I'd implement a deterministic heuristic ranker behind the same
   interface a model would sit behind, so the boundary stays runnable with zero
   model dependency; a small local model can drop in later. On any error it
   returns `needs_review` rather than dropping the item.

7. **Redaction scope.** Secrets-only, exactly as the brief specifies: OTPs,
   API/bearer tokens, JWTs, card/account numbers. Emails and phone numbers are
   deliberately left readable. No pseudonymisation in this build.

8. **Cursor semantics.** A single opaque watermark per account in `state.json`,
   advanced only on a clean run. Errors retry the whole window; the consumer
   dedups on the idempotency key.

9. **Idempotency key.** Derived from the source's stable message-id (e.g.
   `sha256(source + ":" + message_id)`), carried on the event for the consumer
   to dedup on. Airlock itself does not store it durably.

10. **No durable content.** Only `state.json` (cursor + heartbeats) survives a
    run. Forensics re-fetch from the source via `raw_ref`.
