# Airlock — Architecture Decisions (fitted to this user)

Airlock is a credential-isolating boundary: it holds the Gmail keys so the
third-party assistant never does. It pulls on a schedule, classifies and ranks
what's new inside the trusted boundary, redacts, and emits a short, content-light
event feed into a transient spool the assistant drains. Stateless boundary, not a
store. The notes below record what this user's answers locked in, and — flagged
explicitly — the **one place their answers overrode the brief's default**.

## Trust model (the thing that drives everything)

This is **NOT a single trust domain** (answer 14). The user owns their accounts
and the Airlock VM; the consumer is a **hosted, third-party SaaS assistant** they
do not run or control (answer 2). The brief's "good fit" case assumes one trust
domain (agent + boundary + sink all owned). Here the sink is foreign and its
durable store is outside our control. Consequence: **what crosses the boundary is
treated as leaving our custody permanently.** That single fact reshapes the
redaction policy below and is the decision their answers changed.

## Sources & scope

- One Gmail now; Google Calendar later (answer 1). The pull layer is written
  behind a `Source` seam so Calendar drops in without touching redact/spool.
- **Read-only Gmail OAuth** (`gmail.readonly`) (answer 4). Airlock can read, not
  send or delete. No send path is built; if one is ever needed it is a separate,
  narrower credential and a separate principal (per brief hardening).

## Where it runs / credentials at rest

- User's own always-on cloud VM (answer 3). No public inbound surface; the only
  egress is the spool directory on that same VM.
- OAuth token stored **encrypted at rest on the VM** (answer 13): OS keychain if
  present, else an age/Fernet-encrypted file with the key from an env var / a
  root-only `0600` file. No plaintext token on disk. No external secrets manager
  (user has none and wants none).

## Schedule / latency

- Hourly-ish, latency-tolerant (answer 5) → a cron/systemd-timer poll, ~hourly.
  No webhooks, no push, no always-listening socket. Latency tolerance is what
  lets the boundary stay a pull-only, non-agentic, no-inbound component.

## What counts as "new" / pre-filtering

- Cursor = Gmail `historyId` / last internalDate watermark, advanced **only on a
  clean run** (per brief). On any error the window is retried next run; the
  consumer dedups on the idempotency key (`message-id`).
- Drop at the source (answer 6): exclude Gmail `CATEGORY_PROMOTIONS`,
  `CATEGORY_SOCIAL`, and bulk/newsletter mail (`List-Id` / `List-Unsubscribe`
  present) via the Gmail query, before any content is read. Cheapest possible
  filter and it shrinks what the boundary ever touches.

## Classification (stays in-boundary)

- The user does not want to hand raw mail to **another** third party (answer 8).
  So classification is **local / in-boundary**: a deterministic rule + small
  local heuristic pass (no hosted LLM call on raw content). Its only capability is
  "emit a label," so an injected message can at worst mis-rank one item — never
  exfiltrate or act. On error it falls back to `needs_review`, never drops.
- Labels (answer 7, our judgment): `needs_reply`, `deadline`, `finance`,
  `personal`, `noise`. Classifier runs **pre-redaction** (it lives inside the
  boundary — that's what lets it read context to rank). Redaction runs after.

## Event shape (content-light)

What crosses: `id` (message-id, the idempotency key), `classification`,
`subject` (redacted), `gist` (one redacted line), `from_display` (sender display
name only — see PII policy), `ts`, `raw_ref`, `sensitive_flags`. No body, no
`state` field, no thread contents.

- **Subject + one-line gist only** (answer 9). Body never crosses.
- **`raw_ref` is an opaque pointer, not a URL the assistant can call** (answer 12).
  The consumer never sees raw bodies. Forensic re-fetch is done **by Airlock** on
  demand (re-pull that one message id, re-redact, hand back) — the assistant
  cannot reach Gmail itself.

## Transient buffer

- Local dir on the VM, one JSON file per event; **the consumer drains and deletes**
  (answer 11). Airlock writes atomically (temp file + rename), never reads back,
  never accumulates. Durable state Airlock keeps is only `state.json` (cursor +
  per-source heartbeat) — both non-sensitive.

## Observability

- `state.json` + logs on the VM (answer 16). A heartbeat timestamp per source on
  every run, and a **notify-on-failure** hook (the run wraps the pull; on
  exception or stale heartbeat it fires a one-line alert to the user's chosen
  channel). No success spam.

---

## REDACTION POLICY — and the decision the user changed

The brief's default is **secrets-only**: strip OTPs / tokens / card numbers, and
*intentionally leave emails and phone numbers readable* because they are PII, not
secrets, and masking them over-redacts.

**This user overrode that default** (answers 2, 10, 14). Because the consumer is a
third party whose durable store we don't control, and the user is explicitly not
comfortable handing contacts' email addresses and phone numbers to it in the
clear, the policy here is **secrets-stripped AND contact-PII masked**:

1. **Strip live secrets** (brief baseline, unchanged) — abusable on their own,
   must never land in a foreign permanent store:
   - OTPs / verification codes
   - API tokens, bearer tokens, JWTs, AWS-style keys, generic high-entropy secrets
   - card numbers (Luhn-checked) and long account numbers
   Flag: `secret:otp`, `secret:token`, `secret:jwt`, `secret:card`, etc.

2. **Mask contact PII** (the override) — present but minimized, not abusable but
   not handed over in clear:
   - email addresses → `[email]` (or a stable per-run-free `[email:domain]` form
     keeping only the domain, which preserves "is this from a bank" signal
     without leaking the person)
   - phone numbers → `[phone]`
   Flag: `pii:email`, `pii:phone`.

   Sender **display name stays readable** (e.g. "Jane from Acme"): it's the
   substance the assistant needs to be useful, and per the brief masking it
   defeats the assistant. We mask the machine identifiers (the address, the
   number), not the human name. That's the minimization the user asked for —
   minimize *who sees the unredacted identifiers*, keep the assistant useful.

Redaction is **deterministic, rule-based, pre-delivery, post-classification** (per
the fixed pipeline ordering — classify sees raw, the foreign sink never does). It
is fail-safe: a regex that throws degrades that one field to a fully-masked
placeholder rather than emitting raw text.

**The single decision their answers changed:** the brief would have left emails
and phone numbers readable; because the sink is an uncontrolled third party,
Airlock **masks contact emails and phone numbers** while keeping sender display
names and topic substance intact.
