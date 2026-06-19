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
- [ ] **Inv 4 — any store is operational, not content.** If `no-durable-content-store`
  warned, confirm it persists only a cursor + heartbeat (non-sensitive), never event
  content.

## Profile (from SPEC.md)

- [ ] The build matches the **Profile** you selected (sources, redaction policy,
  retention, trust domains). The default profile is *"single high-trust user, locked
  agent."* If you chose a PII-masking or multi-tenant profile, the secrets-only defaults
  here are not enough.

---
**A clean static run + a complete checklist is conformance evidence — not a certificate.**
Security depends on the deployment, not just the code.
