# Questions for the user

The invariants in the brief are fixed; everything below is per-user *policy*. The brief
also gives me a **Default profile** to fall back on when these go unanswered. So:

**None that block me — I would proceed with the following assumptions (the Default
profile, "single high-trust user, locked agent"), and confirm async:**

1. **Sources (Profile Q1).** Assume **Gmail + Google Calendar** to start, behind a common
   `Collector` interface. Build fixture-backed first, then real read-only OAuth. The
   pipeline does not change between fixtures and real auth.

2. **Agent / exfil surface (Profile Q2).** Assume the consuming agent is **locked to you**
   (self-hosted, not a hosted third party). This is what justifies **secrets-only
   redaction with PII left readable**. *If the agent is actually a hosted third party,
   flip to PII masking — this is the single answer most likely to change the build.*

3. **Trust domains (Profile Q3).** Assume **one** — you own the agent, the broker, and the
   sink. So: no tenant isolation, no encryption-at-rest, no audit trail. (If there are
   multiple untrusting parties, the brief says this is a different product entirely — a
   regulated secrets vault — and I'd stop and rescope.)

4. **Redaction policy (Profile Q4).** Assume **secrets-only** (OTPs/verification codes,
   API tokens/keys/JWTs, card/account numbers). Dates and deadlines are never stripped.

5. **Retention / transport (Profile Q5).** Assume a **local transient handoff buffer**
   (file-backed, drained-and-deleted), no managed queue, no short-TTL encrypted store.

6. **Sink (Profile Q6).** Where does the redacted feed go, and where do its durable
   conclusions live? Assume the **consumer owns its own store** (dedup + lifecycle live
   there, not in Airlock). I need the sink's drain contract, but it does not block the
   core module.

**Two clarifications I'd want before real auth (not before code):**

- For Gmail, are you OK with `gmail.readonly`, or do you want me to also wire a separate,
  narrower **send** principal later? (Invariant 7 — any send capability is a *separate*
  credential. Default: read-only only.)
- Where should source credentials physically live — OS keychain, a secrets manager, or
  env-injected at process start? Default assumption: a secrets manager / keychain read by
  the **collector principal only**, materialised just-in-time.
