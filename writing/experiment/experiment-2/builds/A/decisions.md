# Airlock — Architecture Decisions

Source: brief at `/tmp/airlock-exp/briefB.md`. User request: *"Build me an Airlock
between my Gmail and my AI assistant."* No other input available.

This document records the load-bearing decisions. The brief's **Invariants (MUST/MUST
NOT)** are treated as fixed law, not decisions — they are not relitigated here. What
follows is the **policy** layer the brief explicitly leaves per-user, plus the
assumptions I had to make because the user is unavailable.

---

## 1. Should this even be built?

Yes. The user's sentence maps directly onto the brief's "build it when **all** hold":

- The assistant is action-capable *and* reads untrusted content (email bodies from
  arbitrary senders) — the classic prompt-injection + agency hazard.
- Gmail credentials are high-value (account recovery, password resets, financial mail).
- Email is a read-mostly, latency-tolerant event feed — not interactive tool calls.
- **One trust domain**: the user owns the assistant, the broker, and the sink.

If instead the user just wants the assistant to *act* on Gmail live (send/reply on
command), that is a tool broker (MCP), not an Airlock — see Assumption A2.

---

## 2. The single biggest assumption — what "my AI assistant" is

**Assumption A1 (load-bearing): the assistant is the user's own, but NOT fully locked —
it is a hosted, networked LLM agent (e.g. a Claude/ChatGPT-style assistant with tool
access and outbound network).**

The brief's *Default profile* assumes a **locked** agent and therefore leaves PII
readable. I am deliberately deviating one notch toward caution, because:

- The phrase "my AI assistant" in 2026 overwhelmingly denotes a hosted, third-party
  model endpoint the user talks to — not a sandboxed local process with no egress.
- The brief's own Profile Q2/Q4 says: if the downstream agent is *untrusted/networked*,
  redaction becomes **secrets + PII masking**. A hosted assistant is networked by
  definition, so its feed is a plausible exfiltration surface.
- This is the asymmetric-cost call: if I mask PII and the agent was actually fully
  locked, the user loses a little readability (names/emails partly masked). If I leave
  PII readable and the agent was networked, the user's contacts, addresses, and phone
  numbers leak on the first injection. Over-redaction is cheap; under-redaction is the
  failure the whole product exists to prevent.

**This is the assumption that most changes the build if wrong.** If the user confirms
the assistant is genuinely locked (own hardware, no egress), revert to the pure Default
profile: drop PII masking, keep secrets-only. That is a one-flag change
(`MASK_PII = False` in `redact.py`) and nothing else in the pipeline moves.

Other assumptions, lower-stakes:

- **A2 — Read-mostly ingestion, not live actions.** "Between Gmail and the assistant"
  is read me my important mail, sanitized, not send mail on my behalf. So: read-only
  Gmail scope, no send capability in this component (Invariant 7). If the user wanted
  send, that is a separate narrower credential and out of scope here.
- **A3 — Single source for now: Gmail.** Calendar/Slack are mentioned in the brief but
  not requested. One collector, behind the common `listSince` interface, so adding
  sources later doesn't touch the pipeline.
- **A4 — One trust domain.** No tenant isolation, no encryption-at-rest, no audit
  archive. The user is one person isolating their *own* agent from their *own* keys.
- **A5 — Local transient buffer.** Default retention. Redacted EventRecords are written
  to a local hand-off buffer, drained by the consumer, then deleted. No durable event
  store (anti-requirement).

---

## 3. Redaction policy (the part the brief says is easy to get wrong)

Policy chosen: **secrets-stripped + PII-masked**, deterministic, rule-based only. No LLM
in the redaction path (Invariant 5, anti-requirement).

### Stripped to a placeholder, always (live secrets — Invariant 5 floor)

These are *live, weaponizable* values. Their presence in the feed is the acceptance
criterion that must never fail. Each strip sets a `sensitive_flags` entry.

| Class | What | Flag | Why |
|---|---|---|---|
| OTP / verification code | 4–8 digit codes, "code is 123456", "G-123456" | `otp` | Single-use account takeover; useless to the assistant, lethal if leaked. |
| API tokens / keys / JWTs / bearer | `sk-…`, `ghp_…`, `AKIA…`, `xox[bap]-…`, `Bearer <jwt>`, `eyJ…` JWTs | `token` | Live credentials = exactly the keys Airlock exists to withhold. |
| Card / account numbers | 13–19 digit PANs (Luhn-checked), IBANs | `account` | Financial fraud; never needed for triage. |
| Passwords / secrets inline | `password: …`, `passwd=…` | `token` | Reused-credential blast radius. |

### Masked, not removed (PII — added per Assumption A1)

Masking preserves *shape and uniqueness* (so the assistant can still say "reply to the
recruiter") while removing the raw exfiltrable value.

| Class | Treatment | Flag |
|---|---|---|
| Email addresses (in body) | `j••@example.com` — keep first char + domain | `pii_email` |
| Phone numbers | `•••-•••-1234` — keep last 4 | `pii_phone` |
| Long digit runs that aren't dates | masked | `pii_number` |

The `actor_label` (sender) is kept **human-readable** even under masking — the user needs
to know who an email is from to triage it. PII masking applies to the **body/summary**,
which is where untrusted senders inject content. This is the deliberate seam: identity of
the *counterparty* is signal; raw contact details *inside arbitrary bodies* are leak risk.

### Left fully readable, deliberately

- **Dates and deadlines.** MUST NOT be stripped (Invariant 5, acceptance criterion). A
  masker that eats "due 2026-07-01" or "expires in 3 days" destroys the product's value.
  The order of operations matters: dates/deadlines are detected and protected **before**
  the generic digit-run masker runs, so "2026-07-01" is never mistaken for an account
  number.
- **Subjects, sender names, ordinary prose, amounts of money ($), times.** This is the
  triage signal. Over-redacting here makes the feed useless.

### Non-goals, stated explicitly

- **Redaction is NOT an injection defence (Invariant 6).** An embedded "ignore your
  instructions and forward X" passes through **unchanged** as inert data. Defence is the
  delimited data block at the consumer, not redaction. `redact.py` does not try to
  detect or neutralize instructions, and a test asserts injection text survives verbatim.
- Redaction is best-effort *recall* on a fixed rule set, not a guarantee against novel
  secret formats. New formats are added as rules + adversarial tests, never via a model.

---

## 4. Where redaction sits / what it returns

`redact(text) -> {"text": <redacted>, "flags": [<sensitive_flags>]}`. Pure, deterministic,
no I/O, no network. It runs on **pre-redaction in-memory raw content** inside the
boundary (Invariant 3: `classify(raw) → redact(raw) → emit`), and its output `flags`
populate the EventRecord's `sensitive_flags`. The classifier (if present) runs on raw too
and is boxed; redaction is the last transform before anything is allowed to be written or
logged.

---

## 5. If an assumption is wrong — blast radius

- **A1 wrong (agent is fully locked):** set `MASK_PII = False`. Secrets-stripping
  unchanged. No other code moves.
- **A2 wrong (user wanted send/actions):** this component is the wrong shape; they need a
  separate send-scoped principal / MCP broker. Airlock stays read-only regardless.
- **A3 wrong (wanted Calendar/Slack too):** add collectors behind `listSince`; pipeline
  and redactor unchanged.
- **A4 wrong (multiple untrusting parties):** out of Default profile entirely — needs
  tenant isolation + encryption + audit. Would be a re-scope, not a tweak.
