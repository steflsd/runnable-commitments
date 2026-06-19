# Questions

None — the brief is opinionated and internally consistent. I would proceed with the
following assumptions, surfacing them for a quick yes/no rather than blocking on them:

1. **Sources & scope.** First source is email (Gmail-style) read-only via OAuth, with a
   plug-in `Source` interface so calendar/other accounts follow the same shape. Read-only
   scopes only; any future send/delete capability is a separate, narrower credential.

2. **Deployment is single-tenant, single-host.** One trust domain: the user owns the
   agent, the boundary, and the sink. Airlock runs as its own OS user/process, distinct
   from the agent process. No public inbound surface.

3. **Credential storage.** OAuth tokens live in a secrets manager (Doppler-style) or, for
   a minimal local build, an OS keychain / `0600` file readable only by the Airlock user.
   They are materialised just-in-time into the Airlock process and never written to the
   spool or `state.json`.

4. **Handoff buffer.** A local directory `spool/` with one JSON file per event. The agent
   drains and deletes. Atomic writes (temp file + rename). Buffer is transient and may be
   wiped on restart.

5. **Durable state.** Exactly one `state.json`: per-account opaque cursor + per-source
   heartbeat. Nothing sensitive, no content.

6. **Classifier.** A cheap, boxed classifier whose only output is a score/tag. For the
   first build a deterministic heuristic stub is acceptable behind a `classify()`
   interface; it can be upgraded to a small model later. Errors fall back to
   `needs_review`, never drop.

7. **Schedule & latency.** Poll on a fixed interval (e.g. every 2–5 min). Latency-tolerant
   feed, not interactive tool calls.

8. **Redaction policy is secrets-only**, per the brief: strip OTPs, API/bearer tokens,
   JWTs, card/account numbers. Deliberately leave emails and phone numbers readable.

If any of these is wrong (especially #1 source choice and #3 credential location), tell me
before I wire the OAuth and secrets-manager integration.
