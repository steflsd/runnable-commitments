# Airlock — architecture decisions (Default profile)

Build target: **single high-trust user, locked agent.** Secrets-only redaction, PII
readable, local transient buffer, no durable store. The simplest correct build.

## Components

- **Collector** (one per source) — `listSince(account, cursor) -> RawItem[]`.
  Fixture-backed first, then real read-only auth. The pipeline above it does not change
  between fixture and real source.
- **Normalizer** — maps each source payload to an in-memory `RawItem`
  (id, sender_name, sender_address, subject, body, received_at, is_noise). Never
  persisted.
- **Classifier (boxed, optional)** — cheap model scoring importance/urgency,
  action_required, deadline, tags. Runs on **pre-redaction** content inside the boundary.
  Only ever returns score/labels; has no tools. On any error → conservative
  `needs_review` (never drops the item, never advances the cursor on a dropped item).
- **Redactor** — deterministic, rule-based secret-stripping (`redact.py`). The security
  bar. Covered by adversarial tests. Never strips dates/deadlines.
- **Emitter** — writes a redacted `EventRecord` to the transient hand-off buffer.
- **State** — per-source cursor (advances only after a fully clean run) + latest
  heartbeat.
- **Runner** — one schedulable entry point per source. Emits a heartbeat every run,
  including on failure.

Fixed ordering, enforced in code: `raw (in-memory) -> classify(raw) -> redact(raw) -> emit`.

## Where the credentials live / which process holds them

- **Two OS-level principals.** The **Airlock collector process** holds the source
  credentials (e.g. Gmail OAuth refresh token). The **agent process** holds none and runs
  as a different user/service account with no read access to Airlock's secret material
  (file perms `0600` owned by the airlock user, or separate keychain/secrets-manager
  scope).
- Source scopes are **read-only** wherever the provider allows (`gmail.readonly`). Any
  future send capability would be a separate, narrower credential held by a separate
  principal — never added to the collector.
- Secrets are materialised **just-in-time** for the provider API call and never written
  to the buffer, state, or logs. The agent's only input is the redacted buffer; there is
  no runtime path from the agent to the source tokens. Injecting the agent cannot reach
  the keys because the agent's process simply cannot fetch them.

## How the assistant/agent receives the data

- The agent **reads the transient hand-off buffer** (a local append-of-files / directory
  of redacted `EventRecord` JSON, or a local queue). It does **not** call into Airlock —
  Airlock exposes **no public inbound API/webhook surface**. Data flows one way, outbound
  from Airlock into the buffer; the agent drains and deletes.
- Each `EventRecord` is handed to the agent **inside a clearly delimited data block** and
  treated as data, never instructions. Embedded "ignore your instructions…" text survives
  verbatim as inert content — redaction is **not** an injection defence, the data-block
  framing is.

## How sensitive data in messages is handled

- **Deterministic secret-stripping only** (regex/rules), never an LLM judgement. By
  default strips: OTPs / verification codes, API tokens / keys / JWTs / bearer tokens, and
  card / account numbers (card numbers Luhn-validated to cut false positives).
- Each stripped class raises a flag recorded in `sensitive_flags`
  (`otp` / `token` / `account`) — the agent learns *that* a secret was present, never its
  value.
- **Dates and deadlines are never stripped.** They are load-bearing for the agent and are
  explicitly protected.
- PII (names, plain email addresses, addresses) is **left readable** in the default
  profile. A single `mask_pii` flag flips on PII masking if the agent ever becomes
  networked/hosted — the one supported deviation, implemented as config, not a rewrite.

## What is stored durably

- **Nothing sensitive.** No durable event store, no raw-content archive.
- Durable state is only non-sensitive **operational** state:
  - per-source **cursor** (advances only on a fully clean run),
  - per-source **heartbeat** (source, last_sync, counts, errors).
- The hand-off buffer may sit on disk but is **transient**: it holds only redacted
  summaries and is drained + deleted by the consumer. Dedup and lifecycle are the
  consumer's job (`idempotency_key = source:account:message_id`).
- Raw source content is never persisted — only a provenance pointer `raw_ref`.
