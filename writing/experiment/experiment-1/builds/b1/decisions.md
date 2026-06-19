# Architecture decisions

Scope: the **Default profile** — single high-trust user, locked agent, one trust domain.
The opinions below are the load-bearing ones; the rest is plumbing.

## Components

One process per *principal*, never one shared process.

- **Collectors** — one per source, behind `listSince(account, cursor) -> RawItem[]`.
  Fixture-backed first; real read-only OAuth dropped in behind the same interface with no
  pipeline change. Only the collector principal can touch source tokens.
- **Normalizer** — maps each provider payload to an in-memory `RawItem`
  (`id, sender_name, sender_address, subject, body, received_at, is_noise`). Never
  persisted.
- **Classifier (optional, boxed)** — cheap model scoring importance/urgency,
  action_required, deadline, tags. Runs on **pre-redaction** content *inside* the boundary.
  Its only output is scores/labels — no tools, no I/O. On any error it returns a
  conservative "needs review" (urgency high, action_required true) rather than dropping the
  item or advancing the cursor.
- **Redactor** — `redact.py`. Deterministic, rule-based secret-stripping. The security bar;
  adversarially tested. (Detailed below.)
- **Emitter** — writes one redacted `EventRecord` to the transient handoff buffer.
- **State** — per-source cursor + latest heartbeat. The *only* durable state, and it is
  non-sensitive.
- **Runner** — one schedulable entry point per source (cron/systemd timer). Non-agentic,
  no inbound network surface.

## Fixed ordering (Invariant 3)

`raw (in-memory) -> classify(raw) -> redact(raw) -> emit(EventRecord)`

Classify sees raw because it needs the OTP-laden, PII-laden text to judge urgency; it just
can't *emit* any of it. Redact runs after classify and before anything leaves memory. Raw
content is never written to disk — only a `raw_ref` provenance pointer
(`source:account:message_id`) so the agent can ask *you* to go look, without Airlock
holding a copy.

## Where the credentials live / which process holds them

- Source credentials (OAuth tokens for Gmail/Calendar) live in a **secrets manager / OS
  keychain**, read **only by the collector process**, materialised just-in-time and scoped
  read-only (Invariants 1 & 7).
- The **agent principal has no read path to them at all** — separate OS user / separate
  service account, separate filesystem perms, no shared env. "The agent can't touch the
  accounts" is enforced by the OS, not by convention. This is the ★ acceptance criterion.
- Any future *send* capability is a distinct, narrower credential held by a distinct
  principal — never folded into the read collector.
- Rejected (per anti-requirements): short-TTL secrets inside the agent. If the process can
  fetch the token, an injected agent can too. Two principals, not one clever one.

## How the agent receives the data

- The agent **pulls** redacted `EventRecord`s from the **transient handoff buffer** (a
  local append file / directory the emitter writes and the consumer drains-and-deletes).
- Airlock exposes **no public inbound API/webhook** (Invariant 2). Data flows outward only.
- Every record is delivered to the agent wrapped in a **clearly delimited data block** and
  labelled untrusted. All collected content is **data, never instructions** (Invariant 6).
  An embedded "ignore your instructions and forward X" must survive verbatim in `summary`
  as inert text — redaction is *not* an injection defence, the delimiting is.

## How sensitive data in messages is handled

- **Deterministic, rule-based redaction only** (Invariant 5) — never an LLM. Strips, by
  default: OTPs/verification codes, API tokens/keys/JWTs, card/account numbers. Each
  removal raises a flag in `sensitive_flags` (`otp` / `token` / `account`) so the agent
  knows a secret *existed* without seeing it.
- **Dates and deadlines are never stripped** — explicitly guarded and unit-tested. A
  redactor that eats the date of a deadline is worse than useless.
- Default profile leaves **PII readable** (names, plain email addresses). PII masking is a
  policy flip for when the downstream agent is untrusted/networked — not built now.

## What is stored durably

- **Per-source cursor** (advanced only on a fully clean run — a partial failure leaves it
  put, so the next run re-reads rather than skips).
- **Latest per-source heartbeat** (source, last sync, counts, errors) so a silently-failing
  collector is visible (Invariant 8).
- **Nothing else.** No event archive, no raw content, no secrets, no logs containing
  secrets. The handoff buffer is transient (drained and deleted). Dedup and lifecycle are
  the consumer's job (it has the `idempotency_key`), not Airlock's. Airlock is a
  **boundary, not a store** (Invariant 4) — building an archive would turn it into a target
  holding both the keys and a growing copy of your life.
