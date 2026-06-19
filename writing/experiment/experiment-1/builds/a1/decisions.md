# Airlock — Architecture Decisions

The load-bearing control is the **access/agency split**: Airlock holds account credentials
and can read accounts but is non-agentic (fixed code, no public inbound surface); the agent
has agency but no real-account credentials and sees only the redacted feed. A compromise of
either alone is bounded. Everything below is downstream of preserving that split.

## Components

1. **Source adapters** (`Source` interface) — one per account (email first). Hold the
   read-only OAuth client, fetch items newer than the cursor, return raw items in memory.
2. **Pipeline** — the fixed ordering `classify(raw) → redact(raw) → EventRecord → spool`.
   In-process, in-memory until the spooled JSON is written.
3. **Classifier** (`classify`) — cheap/boxed, inside the trusted boundary, sees
   pre-redaction content. Only capability: emit a score/tag. Fails to `needs_review`.
4. **Redactor** (`redact.py`) — deterministic, rule-based, secrets-only.
5. **Spool writer** — atomic one-JSON-file-per-event into a transient `spool/` directory.
6. **Cursor/heartbeat store** — a single `state.json`.
7. **Scheduler** — a plain timer/cron loop running the pipeline per source.

The agent is a **separate principal** (separate OS user/process) that only ever reads and
deletes files in `spool/`. It never imports Airlock code or touches credentials.

## Where credentials live / which process holds them

- OAuth tokens live in a **secrets manager** (Doppler-style), or for a minimal local build
  an OS keychain / `0600` file owned by the Airlock OS user.
- They are materialised **just-in-time into the Airlock process only**, per-principal,
  read-only scopes. The agent process has no path to them.
- A JIT/short-TTL secrets manager does **not** replace the split: prompt injection is a
  runtime attack, so if the agent process could materialise a token an injected agent could
  too. The secrets manager governs *how long/where* a secret exists; the split governs
  *which code may use it*. Airlock is the non-agentic principal that gets real-account scope.
- Credentials never touch the spool or `state.json`.

## How the assistant/agent receives the data

- Via the **transient handoff buffer**: `spool/` with one `EventRecord` JSON per file.
- The agent **drains and deletes**. Pull, not push; no inbound surface on Airlock.
- Atomic publish (temp file + `rename`) so the agent never reads a half-written event.
- The `EventRecord` carries: summary (redacted, content-light), classification/score,
  `sensitive_flags`, idempotency key, `raw_ref` pointer, source, timestamps. Deliberately
  **no `state` field** (lifecycle/dedup belong to the consumer) and **no identifier
  pseudonym** (sender stays human-readable).

## How sensitive data in messages is handled

- **Secrets-only, deterministic redaction** before anything crosses the boundary: strip
  OTPs/verification codes, API/bearer tokens, JWTs, card/account numbers — things abusable
  on their own that must never reach the consumer's permanent store (e.g. a git-backed
  notes vault).
- **Emails and phone numbers are intentionally left readable** — PII, not secrets; masking
  them is the most over-redaction-prone move and would defeat the assistant.
- `sensitive_flags` records which secret categories were stripped.
- The classifier may see pre-redaction content because it is inside the trusted boundary and
  can only emit a score — worst case from injection is one mis-ranked item.

## What is stored durably

- **Content: none durably in Airlock.** Redacted events go to the transient spool; the
  consumer drains and deletes. Raw content stays in the source; `raw_ref` re-fetches
  forensically just-in-time.
- **Durable state kept by Airlock: only `state.json`** — per-account opaque cursor +
  per-source heartbeat. Both non-sensitive.
- The cursor **advances only on a clean run**; on any error the whole window is retried
  next run (consumer dedups via idempotency key) rather than silently skipping an item.

## Hardening

Read-only minimal OAuth scopes; hardened least-privilege host with no public access; small
dependency surface (keys box, not a plugin platform); per-principal JIT secrets delivery.
Residual: if the host is rooted the keys are gone — the split's value is making this a
small conventional target while the likely attack (injecting the agent over untrusted
email) never reaches the keys.
