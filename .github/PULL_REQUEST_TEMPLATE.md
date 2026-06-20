<!-- Airlock is hardened, not grown. Make it harder to build wrong, not bigger. -->

## What this changes
<!-- one or two lines -->

## Kind of change
- [ ] Closes a security gap in the kernel (new / sharpened invariant)
- [ ] Sharpens an existing opinion / fixes a contradiction or ambiguity
- [ ] Adds an adversarial acceptance test
- [ ] Improves buildability / clarity for an implementing agent
- [ ] Policy: a new Profile question or named profile (NOT the default)
- [ ] Conformance kit only (signatures / vectors / checklist / runner)

## Complexity check
- [ ] Does **not** add a feature / source / field / option to the *kernel* (those are policy, or a named profile).
- [ ] Does **not** turn a strong opinion into a configurable option.
- [ ] If it re-introduces something the spec cut (store, pseudonyms, metadata ledger), it's gated behind a profile with a stated threat-model justification.
- [ ] The default profile stays the simplest correct build.

## If it changes the conformance kit
- [ ] Kit self-tests still hold: `./conformance/check.sh conformance/fixtures/violations` FAILs and `./conformance/check.sh conformance/fixtures/clean` passes.
- [ ] Acceptance Criteria still hold (especially the ★ security ones).

## Why
<!-- For an invariant or opinion: what gap, attack, or ambiguity does this address?
     Rationale is required — it's load-bearing. -->
