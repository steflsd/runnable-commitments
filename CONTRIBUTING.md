# Contributing to Airlock

Airlock's value is its **opinions** and its **small surface**. The best contributions
make it *harder to build wrong* — not bigger. Please help harden and sharpen it; please
don't over-complicate it.

This spec is **hardened, not grown.** The default answer to "should we add X?" is **no.**
We'd rather delete than add.

## Great contributions (yes, please)

- **Close a real security gap in the kernel** — a missing invariant, an attack the
  current invariants don't bound, a threat-model hole.
- **Sharpen an existing opinion** — make a MUST / MUST-NOT less ambiguous, strengthen a
  rationale, fix a contradiction.
- **Add an adversarial acceptance test** — a case the current criteria would miss. The
  Acceptance Criteria are the security bar; raise it.
- **Improve buildability** — wording that helps an agent build it right the first time, a
  clearer data contract, a gap an implementer would trip on.
- **Strengthen an anti-requirement** — a well-justified "don't do this," with the why.

## What we'll push back on (over-complication)

Expect pushback if a change:

- **Adds a feature, source, or field to the kernel.** Sources and deployment specifics are
  *policy* (a Profile question / a named profile), not the core.
- **Turns a strong opinion into a configurable option.** Options are complexity; the
  spec's job is to decide. "Make it pluggable" is usually a no.
- **Re-introduces something the spec deliberately cut** (durable store, identifier
  pseudonyms, per-item metadata ledger) outside a policy profile that genuinely needs it —
  and then only with the encrypted / threat-model justification.
- **Adds multi-tenant or enterprise machinery to the default profile.** That's a different
  project (see *"when NOT to build it"* in the spec).
- **Grows the data contract** without a hard, stated need.

**Litmus test:** *Could someone build a correct, secure Airlock without this change?* If
yes, it's probably noise. *Does omitting it let someone build an insecure one?* If yes,
it's probably an invariant — bring it.

## How to propose a change

- **Anything structural** (an invariant, the data contract, a new Profile question, a
  cut or added opinion): **open an issue first.** Describe the gap and the threat or
  ambiguity it addresses. Cheap discussion beats expensive rewriting.
- **Clarity, typos, a new adversarial test, a sharper rationale:** open a PR directly.
- Keep the spec **stack-agnostic** and the **default profile** the simplest correct build.
  New complexity rides in a *named profile*, never the default.

## The conformance kit

[`conformance/`](./conformance) is how a build is checked against the spec — it is the
executable half of the Acceptance Criteria. If your change adds or sharpens an invariant,
add the matching signature to `conformance/signatures.json`; if it sharpens redaction, add
an adversarial case to `conformance/vectors/redaction.json`. Keep the kit's own tests green:

```sh
./conformance/check.sh conformance/fixtures/violations   # must FAIL (true-positive)
./conformance/check.sh conformance/fixtures/clean        # must pass (cross-language)
```

A new rule must hold its precision — `warn`, not `fail`, wherever a spec carve-out could
flag a *correct* build (false positives mute the kit).

## Tone

Strong opinions, stated as MUST / MUST-NOT with the **rationale attached**. The rationale
is load-bearing — it's what stops an opinion being "optimised away" later. If you change an
opinion, change its rationale too.
