# Questions before I write code

The brief already supplies a **Default profile** ("single high-trust user, locked
agent") that resolves every policy choice, and tells me to apply it when an answer is
missing. So I would not block on answers — I would proceed against the defaults and
confirm the few that change the shape of the build.

**None — I would proceed with the following assumptions (Default profile):**

1. **Sources:** Start with a fixture-backed collector, then Gmail read-only as the first
   real source (matches the headline use case). One collector per source behind
   `listSince(account, cursor) -> RawItem[]`.
2. **Agent / exfil surface:** The agent is locked to you (not a hosted third party).
   Therefore **secrets-only redaction**; PII is left readable. No masking, no encryption
   at rest.
3. **Trust domains:** One. You own the agent, the broker, and the sink. → the simple
   kernel, no per-tenant isolation, no audit trail.
4. **Redaction policy:** Secrets-only (OTPs, tokens/keys/JWTs, card/account numbers).
   Dates and deadlines are never stripped.
5. **Retention / transport:** Local transient hand-off buffer on disk, drained and
   deleted by the consumer. No durable event store. Only durable state is per-source
   cursor + heartbeat (non-sensitive operational state).
6. **Sink:** The agent reads the buffer and keeps its own durable conclusions in its own
   store — never in Airlock.

**The handful I would still confirm with you (they only narrow the build, never change
the kernel):**

- Is the downstream agent ever networked/hosted? If yes, I flip on **PII masking** (the
  one supported deviation). My redactor is built so this is a config flag, not a rewrite.
- Which scheduler runs the per-source runner (cron, systemd timer, launchd)? Affects
  packaging only.
- Where on disk should the transient buffer and cursor/heartbeat state live, and what is
  acceptable buffer size before backpressure?
- For Gmail specifically: OAuth read-only scope (`gmail.readonly`) acceptable, and where
  do the source OAuth tokens get materialised (env, file, OS keychain, secrets manager)?
