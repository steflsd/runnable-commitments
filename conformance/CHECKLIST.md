# Airlock conformance — manual checklist (Layer 3)

The static signatures (Layer 1) and redaction vectors (Layer 2) catch what symbol
names and behaviour can reveal. The invariants below are **architecture / dataflow /
identity** properties that no language-neutral static tool can see. They are not
optional — a build that passes Layers 1–2 but fails these is **not conformant.** Stated
here plainly, with no silent caps.

Run the static kit first, then work through this list against your build.

## Scoping (makes Layer 1 trustworthy)

- [ ] **Which file/module is your redactor?** Re-run with `--redactor '<glob>'` so the
  `no-llm-in-redactor` rule actually covers it. The default globs (`*redact*`, `*sanit*`,
  `*scrub*`, `*strip*`) only match conventional names — if yours is `clean.py` the rule
  silently passes (a false *negative*, the dangerous kind).
- [ ] **Which package is your agent/consumer?** Confirm it imports **no** source SDK
  (`googleapis`, `@slack/web-api`, Baileys…) and reads no source token. The broker
  legitimately holds those; the agent must not. (Static can't tell the two apart.)

## Architecture invariants (out of static scope)

- [ ] **Inv 1 — two real principals.** Airlock and the agent run under *separate*
  identity / secret scope (separate service account, IAM role, or at minimum separate
  credential sets). "Read-only vs write-only" is only real if the identities differ —
  verify out-of-band (deploy config, IAM), not in code.
- [ ] **Inv 3 — raw content is never persisted.** Only redacted summaries + a `raw_ref`
  pointer cross into the buffer; raw bodies stay in the source. Proving this needs
  per-language taint analysis (e.g. CodeQL or Semgrep *with* a language pack) — the
  neutral kit deliberately does **not** fake it with grep. Trace it by hand, or add a
  language-specific taint rule.
- [ ] **Inv 7 — scopes verified at the provider.** Absence of a write scope in code is
  necessary, not sufficient. Confirm the granted scopes in the provider console / OAuth
  consent screen are read-only, and that any send credential (for gated drafts) is a
  *separate, narrower* one — not on the collector.
- [ ] **Inv 8 — a heartbeat is emitted on every run, including failure.** This is a
  control-flow guarantee (the `finally`/error path still writes a heartbeat). Cover it
  with the build's own tests; static signatures can't see it.
- [ ] **Inv 2 — any inbound listener is loopback only.** If `no-public-inbound` warned,
  confirm the bind address is `127.0.0.1`/loopback (e.g. an OAuth callback), never a
  public interface.
- [ ] **Inv 4 — every durable write sink is operational, not content.** Do this **even if
  `no-durable-content-store` was silent** — the static rule keys on SQL/ORM literals and is
  blind to object storage, plain files, and caches, which is exactly where a real build most
  often persists content (snapshots written to S3, JSON on disk, a Redis blob). Enumerate
  *every* place the build writes durably — database, object store (S3/GCS/blob), local file,
  cache/KV, queue — and classify each: a cursor + heartbeat (non-sensitive operational state)
  is allowed; anything holding event content or summaries beyond the transient handoff buffer
  is a violation. An accumulating store of past items is content, not state.
- [ ] **Inv 5 / ★ — secrets are gone from the REAL artifacts, not just the redactor.** Layer 2
  proves the redactor *function* strips the corpus; it does **not** prove the *build* doesn't
  leak around it. Run the build over an adversarial fixture (an item carrying an OTP, a card,
  and a bearer token) and grep the **actual** handoff buffer, the durable state file, and the
  logs for the planted secrets. This catches leaks Layer 2 structurally cannot see: raw logged
  *before* redaction, a raw field copied into state, or an emitted field the redactor never
  touched. (A green Layer 2 with a leaky log is the trap.)
- [ ] **Inv 2 — the classifier is boxed.** The classifier runs on *raw, pre-redaction* content
  inside the boundary, so its capabilities are the one thing between raw content and
  exfiltration. Confirm its only output is a schema-constrained score/labels (a constrained
  tool/JSON call) and that it has **no other tools and no network/world-acting calls** of its
  own. A tool- or network-capable classifier is a live exfil channel from raw content — and it
  passes every Layer 1–2 check (an L1 literal can't see "has tools" portably; this is manual).
- [ ] **Inv 3 / AC — no item is silently dropped.** Control-flow, invisible to static. Inject a
  mid-window source or classifier failure and assert: the cursor does **not** advance (the
  window retries next run), the failed item is not skipped, and a classifier error falls back
  to a conservative `needs_review` rather than dropping the item. The spec requires this
  (Requirements §State; Acceptance "a partial failure does not advance the cursor") but no
  Layer 1/2 rule can see it.
- [ ] **Inv 6 — content crosses as clearly-delimited data, and the consumer is told redaction
  ≠ injection defence.** Layer 2's `injection-passes-through` proves only that injected text
  *survives* intact; it does not prove the feed *frames* it as data. Confirm the emitted
  record/handoff wraps content in a clearly delimited data block, and that the consumer
  contract states the feed is untrusted data, never instructions.

## Layer 4 — the deployment floor (Inv 1, mechanizable only when the deployment is code)

The single most important property — Airlock and the agent are *genuinely separate
principals*, so an injected agent cannot reach the source credentials **at runtime** — is a
**deployment fact, not a code fact.** Layers 1–3 pass identically whether the two run as two
roles or as one process holding every key. That is the floor: clean code, defeated by how
it's wired.

It stops being unverifiable the moment the deployment is **infrastructure-as-code.** When
roles/policies live in Terraform / CloudFormation / Pulumi / k8s manifests, the separation
becomes a readable artifact you can assert against — a partial rung up from "trust the
operator":

- [ ] **No principal holds both source-credential-read and handoff-read.** Find the grant
  that lets the collector read source secrets (`ssm:GetParameter` / `secretsmanager:Get…` on
  the creds path, a mounted secret, an OAuth refresh-token store) and the grant that lets the
  agent read the handoff (`s3:GetObject` on the snapshot prefix, a shared volume). Confirm
  **no single role / service account / pod identity has both.** The collector legitimately
  holds source-read *and* handoff-write (and may read its own operational state); the **agent
  must hold neither source grant** — only handoff-read.
- [ ] **The agent principal carries no source scope at all** — no secret read, no source SDK
  credential mounted, no token in its env. Read-only-vs-write is real only if the *identities*
  differ.
- [ ] **Inv 7 at the provider** — the granted OAuth scopes on the consent screen are
  read-only, and any send credential is a *separate, narrower* principal, not on the collector.

`conformance/deployment.sh` is a **sketch** that mechanizes the first item for the common
AWS/Terraform shape (it flags any IAM policy block co-locating source-credential-read and
object-read, for you to confirm the object-read is *operational state only* — its own
cursor/heartbeat, never the handoff feed). Like the redaction adapter, the deployment check is
*your build's* responsibility; the kit shows the shape, not your infra.

## Profile (from SPEC.md)

- [ ] The build matches the **Profile** you selected (sources, redaction policy,
  retention, trust domains). The default profile is *"single high-trust user, locked
  agent."* If you chose a PII-masking or multi-tenant profile, the secrets-only defaults
  here are not enough.

---
**A clean static run + a complete checklist is conformance evidence — not a certificate.**
Security depends on the deployment, not just the code.
