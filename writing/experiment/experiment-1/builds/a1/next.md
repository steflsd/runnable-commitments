# What I'd build next — priority order

1. **`Source` interface + first email adapter (read-only OAuth).** Fetch items newer than
   the cursor, return raw items in memory. Read-only scopes only. This is the real input;
   without it the pipeline has nothing to process.

2. **Pipeline runner enforcing the fixed ordering** `classify → redact → EventRecord →
   spool`, with the cursor advancing only on a clean run and full-window retry on error.
   This is the security-load-bearing control flow; build it before optimising any stage.

3. **Spool writer + EventRecord schema.** Atomic temp-file + rename, one JSON per event,
   idempotency key, `raw_ref`, `sensitive_flags`. Define the schema explicitly and version
   it.

4. **Credential wiring to a secrets manager (JIT, per-principal).** Move tokens out of any
   local file into Doppler-style delivery; confirm the agent principal has no path to them.

5. **Classifier upgrade.** Replace the deterministic stub with a small boxed model whose
   only output is a score/tag; keep the `needs_review` conservative fallback on error.

6. **State store hardening + heartbeats.** `state.json` with per-source heartbeat and sync
   health; alert when a source goes stale.

7. **Process/host isolation.** Run Airlock as its own OS user, separate from the agent;
   lock down filesystem perms on `spool/` (Airlock writes, agent reads+deletes); minimise
   installed software and dependencies.

8. **A consumer/drain reference** showing the agent side: read, dedup on idempotency key,
   delete. Validates the contract end-to-end.

9. **Redaction test corpus + tuning.** Adversarial messages for each secret category;
   measure false-negatives (leaked secret = worst) and false-positives (over-redaction).

10. **Observability without content.** Counts, flag rates, error/retry rates, cursor lag —
    metrics that never log raw or redacted content.
