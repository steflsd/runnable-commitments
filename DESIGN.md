# Airlock — Design

The rationale behind [`SPEC.md`](./SPEC.md) — *why* each decision is what it is.

[`SPEC.md`](./SPEC.md) is the **normative source of truth** — the invariants, the data
contract, the acceptance criteria. This document explains the reasoning behind those
rules and does **not** re-specify them; where the two ever disagree, SPEC wins. It is
written for one concrete setting (a personal assistant — "Hermes" — with a git-backed
notes vault as its sink and a JIT secrets manager); those product names appear below as
examples, and the roles that matter are generic ("the agent", "the consumer's store",
"the secrets manager").

## North star

**Airlock is a credential-isolating boundary.** It is the small, boring component that
holds the keys to the user's real accounts, so the agent never does. It pulls
each account on a schedule, ranks and tags what's new, strips live secrets, and emits a
short feed into a transient buffer the agent drains. It is a **stateless boundary, not a
store**: credentials and untrusted content go in; a ranked, secret-free, content-light
event stream comes out.

> Concentrate trust in the smallest, most boring, least-attackable component, and keep
> the keys away from the clever thing that reads strangers' email.

## The model: access without agency

Airlock earns its existence on one property:

- **Airlock has access without agency.** It holds the credentials and can read the
  accounts, but it is non-agentic — fixed code (API calls, regex, a boxed classifier),
  no public inbound surface — so it cannot be prompt-injected into novel behaviour.
- **The agent has agency without access.** It reasons and acts, but holds no real-account
  credentials and sees only the redacted feed.

A compromise of either alone is bounded; catastrophe needs both, i.e. breaking two
separate principals. This is the load-bearing control — everything else is downstream
of it. If you'd let the agent hold the keys directly, you don't need Airlock at all.

**A JIT secrets manager does not replace the split.** Short-TTL / just-in-time secrets
(e.g. Doppler) protect keys at rest and over time, but prompt injection is a *runtime*
attack: if the agent process can materialise a token, an injected agent can too. The
secrets manager governs *how long and where* a secret exists, not *which code may use
it* — that needs a second principal. It delivers least-privilege secrets per principal;
Airlock is the non-agentic principal that gets the real-account scope.

## A boundary, not a store

An airlock transforms a flow; it does not accumulate. Keeping the event stream would
make it a target — the keys *and* a growing copy of the user's life in one place. So:

- **Durable content: none.** Redacted events go to a **transient handoff buffer** (e.g. a
  directory of one JSON file per event) that the consumer drains and deletes.
- **Durable state Airlock keeps:** only a per-account **cursor** and per-source
  **heartbeats** (e.g. a single `state.json`). Both are non-sensitive — an opaque watermark
  and sync health.
- **Raw content stays in the source.** `raw_ref` is a pointer; anything forensic
  re-fetches that one item just-in-time.
- **Dedup and processing state belong to the consumer** (the agent), keyed on
  `idempotency_key`. Airlock only needs "have I delivered this?", which the cursor
  answers.

## The pipeline and its fixed ordering

The pipeline enforces an ordering that is a security control, not a preference:

```
raw item (in-memory only)
   → classify(raw)        # Haiku, inside the trusted boundary
   → redact(raw)          # deterministic secret-stripping
   → EventRecord          # summary + classification + raw_ref pointer
   → transient spool      # the consumer drains, then deletes
```

The classifier (a cheap model) may see pre-redaction content because it lives inside the
trusted boundary — that's what lets it rank importance.
Its only capability is "emit a score via a tool call," so even if a malicious message
injects it, the worst outcome is one mis-ranked item (caught by source sampling / the
briefing), never exfiltration or action. On API error it falls back to a conservative
"needs_review" classification rather than dropping the item.

The cursor watermark advances **only on a clean run** — if anything errors, the whole
window is retried next run (the consumer dedups the repeats) rather than silently
skipping a failed item.

## Redaction: secrets-only

The redactor is a deterministic, rule-based control (not an LLM judgement). It
strips **live secrets** — things abusable on their own that must never reach the
consumer's durable store (a git-backed notes vault, in the reference setting), whose
history is permanent:

- OTPs / verification codes
- API tokens, bearer tokens, JWTs
- card / account numbers

It **intentionally leaves emails and phone numbers readable.** They are PII, not
secrets; the only exfil channel from a compromised agent is its own low-risk mailbox;
the substance (names, topics) reaches the consumer's working set anyway; and masking
them is the most over-redaction-prone part (a masked deadline or phone defeats the
assistant). `sensitive_flags` records which secret categories were stripped
(`otp` / `token` / `account`).

There are **no identifier pseudonyms** in this build — they served neither dedup
(message-id based) nor classification (runs pre-redaction). Stable `PERSON_*`/`EMAIL_*`
refs are a future entity-resolution concern, built properly with an encrypted mapping
if they return.

## Event shape — why it's shaped this way

The redacted `EventRecord` is the only thing that crosses the boundary. Its fields are
defined normatively in **SPEC's *Data contract* section** ([`SPEC.md`](./SPEC.md)) and
they are not re-listed here. What's worth explaining is the two deliberate *omissions*:

- **No `state` field.** Lifecycle state (new → seen → done…) and dedup belong to the
  consumer, keyed on `idempotency_key`. Putting state on the event would pull processing
  concerns back into the boundary, which must stay stateless.
- **No identifier pseudonym (`actor_ref`).** In the default profile `actor_label` stays
  human-readable — pseudonyms served neither dedup (message-id based) nor classification
  (runs pre-redaction), and they over-redact. Stable refs are a future entity-resolution
  concern (a PII-masking profile), built with an encrypted mapping if they return.

## Trusting Airlock: hardening

Choosing the split relocates trust onto Airlock, but onto a far more defensible target —
a conventional host/code surface instead of an un-auditable LLM-injection surface. That
trust holds only while Airlock stays boring:

- **Minimise OAuth scopes** — read-only where possible, so a fully-owned Airlock can read
  but not send/delete. Any send capability (for gated drafts) is a separate, narrower
  credential.
- **Harden the host** — least-privilege IAM, no public access, patched, minimal software.
- **Keep the dependency surface small** — it's the keys box, not a plugin platform.
- **Scope secrets-manager delivery per principal** — materialise only the credentials
  needed, just-in-time.

Residual truth: if the host is rooted, the keys are gone — no architecture removes
that. What the split buys is that this is a small, hardenable, conventional target,
and the far more likely attack (injecting the agent over untrusted email) never
reaches the keys.

## Where this fits (and where it doesn't)

The variable that decides fit is **how many trust domains are involved.** This build
assumes **one** (the user owns the agent, the boundary, and the sink). Fit degrades
as the agent, the broker, and the data-owner become separate, mutually-untrusting
parties.

**Good fit when all hold:** the agent is action-capable AND consumes untrusted
content; the credentials/data are high-value; the interaction is a sanitized,
read-mostly, latency-tolerant event feed; one trust domain (or strict per-tenant
isolation that reduces to one per tenant).

**Bad fit / overhead when any hold:** you already trust the agent with the keys (→
skip Airlock, use connectors); the need is live interactive tool calls (→ a
tool-broker / MCP, not an ingestion funnel); the data is low-sensitivity or public;
the sources are un-brokerable at scale (Baileys/WhatsApp ToS, restricted Google scopes
without assessment); the product needs the agent to act directly on sources; three
mutually-untrusting parties (→ a regulated secrets-vault business, not this kernel).

**Kernel vs policy.** Generalising = a portable kernel (access/agency split,
deterministic secret-stripping, stateless boundary, source heartbeats) plus a
per-tenant policy layer. This build is one profile — *"single high-trust user, locked
agent."* The things it hardcodes (secrets-only, no store, no PII masking) would become
knobs in other profiles.

## Status and deferred

**Built (Phase 1 vertical slice, against fixtures):** event schema, secret-stripping
diode, transient spool, durable cursor + heartbeat state, Haiku classifier, Gmail
collector behind a `GmailSource` interface, the pipeline, and the CLI. Full `pnpm run
check` green.

**Deferred:** real Google OAuth (read-only scopes, JIT from the secrets manager, behind
the existing `GoogleGmailSource` stub); the Calendar collector (busy/free, not full
sync); a production queue/spool transport; systemd timers; WhatsApp/Slack/Drive; entity
resolution / pseudonyms; sampled classifier-quality logging; and all consumer-side
(agent) processing (a separate principal).
