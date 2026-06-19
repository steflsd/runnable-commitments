# What I'd build next — priority order

Follows the brief's recommended build order; the redactor (the security bar) is already
done, so it slots in at step 2.

1. **Data shapes + idempotency key.** `RawItem` (in-memory) and `EventRecord` (the only
   thing that crosses the boundary) as dataclasses. `idempotency_key =
   source:account:message_id`. No `state` field, no pseudonyms (default profile).

2. **Adversarial test suite for `redact.py`.** Lock the security bar before anything
   depends on it. Cover: OTP, card/IBAN, JWT/bearer/API-key fixtures all stripped; an
   embedded "ignore your instructions..." passes through verbatim; dates/deadlines
   (ISO + written) never stripped; plain short numbers (counts) kept. Treat these as
   regression gates — any future redactor change must keep them green.

3. **Transient handoff buffer + state.** File-backed buffer the emitter appends to and the
   consumer drains-and-deletes. Per-source cursor (advances only on a fully clean run) and
   per-source heartbeat (source, last_sync, counts, errors) — written **every** run,
   including on failure (Invariant 8).

4. **One collector against fixtures -> full pipeline -> runner.** Wire Gmail fixtures
   through `normalize -> classify -> redact -> emit`. Then assert the ★ acceptance
   criteria as tests: no credential reachable by the agent principal; no live secret in
   buffer/state/logs; embedded instruction survives inert; no raw content persisted;
   re-run emits no duplicates; partial failure does not advance the cursor.

5. **Classifier (boxed, conservative fallback).** Cheap model scoring
   importance/urgency/action_required/deadline/tags on pre-redaction content inside the
   boundary. Only output is score/labels — no tools, no I/O. On error: "needs review", not
   drop. Add a test that a classifier exception never leaks raw text and never advances
   the cursor.

6. **Real read-only OAuth behind the collector interface.** Gmail `gmail.readonly`,
   Calendar read-only, tokens in a secrets manager / keychain read **only** by the
   collector principal, materialised just-in-time. Pipeline unchanged from fixtures.
   Verify at the OS level that the agent principal has no read path to the tokens.

7. **Second source + the principal-isolation harness.** Add Calendar; add an automated
   check (separate OS user / service account, filesystem perms) proving the agent process
   cannot read source credentials even at runtime — the headline invariant, enforced and
   tested, not assumed.

**Deferred until a profile answer demands it (not now):**
- PII masking / pseudonyms — only if the downstream agent becomes untrusted/networked.
- Managed queue or short-TTL encrypted store — only if a regulator requires an audit trail.
- Tenant isolation / encryption-at-rest / audit log — only if trust domains > 1.
- A separate narrow **send** principal — only if you want write actions later.

**Explicitly will NOT build** (anti-requirements): a durable event store / append-only
archive; LLM-based redaction; short-TTL secrets inside the agent; a general workflow engine
as the broker; any classifier capability beyond emitting a score.
