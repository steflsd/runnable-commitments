# Architecture Decisions

## North star (restated as the binding constraint)

Airlock is a **stateless credential-isolating boundary**. It holds the real
account keys so the agent never does. Credentials and untrusted content go in;
a ranked, secret-free, content-light event stream comes out. The load-bearing
control is the **two-principal split**: access without agency (Airlock) vs.
agency without access (the agent). Every decision below preserves that split.

## Components

1. **Source adapter** (`source/*`) — per-source code (e.g. Gmail read-only).
   Holds the OAuth client, pulls the window since the cursor, yields raw items
   in memory. Read-only scopes; any send capability would be a separate,
   narrower credential, not this one.
2. **Classifier** (`classify`) — runs *inside* the trusted boundary on
   pre-redaction content. Sole capability: emit a score/tag. v1 is a
   deterministic heuristic behind the interface a boxed model would later fill.
   On error → `needs_review` (never drop).
3. **Redactor** (`redact.py`) — deterministic, rule-based, secrets-only. The
   only sanitisation step. No LLM judgement.
4. **Spooler** (`spool/*`) — writes one `EventRecord` JSON per event to a
   transient handoff directory; the consumer drains and deletes.
5. **State store** (`state.json`) — per-account cursor + per-source heartbeats.
   Non-sensitive: an opaque watermark and sync health. Nothing else.
6. **Runner** — orchestrates the fixed pipeline per scheduled run, advances the
   cursor only on a clean run.

## Pipeline (ordering is a security control, not a preference)

```
raw item (in-memory only)
  → classify(raw)     # cheap ranker, inside the boundary, may see plaintext
  → redact(raw)       # deterministic secret-stripping
  → EventRecord       # summary + classification + raw_ref pointer
  → transient spool   # consumer drains, then deletes
```

Classify-before-redact is intentional: the classifier needs plaintext to rank
importance, and its only capability is "emit a score", so an injected message's
worst case is one mis-ranked item — never exfiltration or action.

## Where the credentials live / which process holds them

- **At rest:** in a secrets manager or, acceptable for a personal box, an OS
  keychain / `0600` file owned by the airlock service user. Delivered
  just-in-time, per principal, minimal scope.
- **In use:** only inside the **Airlock process**, for the duration of a run.
  The agent process never has them and runs as a different principal/user.
- A JIT secrets manager does **not** replace the split: prompt injection is a
  runtime attack, so the question is *which code may use the token*, not *how
  long it exists*. Airlock is the non-agentic principal that gets real scope.

## How the assistant/agent receives the data

- The agent **drains a transient spool**: a local directory of one JSON
  `EventRecord` per event. It reads, processes, then deletes each file.
- Pull/drain, not push — no inbound port on Airlock, no public surface.
- The agent never calls Airlock interactively; if it wants the full item it
  re-fetches from the source itself via `raw_ref` (that pointer is a reference,
  not embedded content). Live interactive tool calls are explicitly out of
  scope — that would be a tool-broker/MCP, a different shape.

## How sensitive data in messages is handled

- **Secrets-only redaction**, deterministic, before anything is written to the
  spool: OTPs / verification codes, API & bearer tokens, JWTs, card / account
  numbers. These are abusable on their own and must never reach the consumer's
  durable store (e.g. a git-backed notes vault with permanent history).
- **Emails and phone numbers are left readable** — PII, not secrets. Masking
  them is the most over-redaction-prone choice and defeats the assistant (a
  masked deadline or callback number is useless), while the substance reaches
  the working set regardless.
- A `flags` / `sensitive_flags` list records which secret categories were
  stripped, so the consumer knows redaction happened without seeing the secret.
- No identifier pseudonyms in this build — they helped neither dedup (message-id
  based) nor classification (pre-redaction) and they over-redact.

## What is stored durably

- **Durable content: none.** `EventRecord`s live only in the transient spool
  until drained.
- **Durable state: only `state.json`** — per-account opaque cursor + per-source
  heartbeats. Both non-sensitive.
- **Raw content stays in the source.** `raw_ref` is a pointer; forensics
  re-fetch just-in-time.
- **Dedup / lifecycle state belongs to the consumer**, keyed on the idempotency
  key. The `EventRecord` deliberately carries **no `state` field** and **no
  pseudonym**, to keep processing concerns out of the boundary.

## Cursor / failure semantics

- The watermark advances **only on a clean run**. Any error retries the whole
  window next run; the consumer dedups the repeats on the idempotency key.
  Better a duplicate the consumer collapses than a silently skipped item.

## Hardening posture

Minimal OAuth scopes (read-only), least-privilege IAM, no public access, small
dependency surface (it's the keys box, not a plugin platform), JIT per-principal
secret delivery. Residual truth: root the host and the keys are gone — no
architecture removes that. The split's payoff is that the likely attack
(injecting the agent over untrusted email) never reaches the keys.
