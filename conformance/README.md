# Airlock conformance kit

A **language-neutral** kit to assess whether a build conforms to [`../SPEC.md`](../SPEC.md).
You build your Airlock from the spec in whatever stack you like; this kit checks the
result — it does not template it. Unlike a reference implementation, guardrails **fail
gracefully**: a rule that matches nothing is a pass, so a partial kit still helps where a
partial reference would mislead.

> **A hit is a near-certain violation (high precision). A clean run is NECESSARY, NOT
> SUFFICIENT (incomplete coverage).** Treat this as a smoke detector, not a certificate.

## Why language-neutral

There is no language-neutral *semantic* grep — semantics live in per-language parsers.
So the kit keys on **symbol names and string literals** (`anthropic`, `messages.create`,
`gmail.send`, `app.post`), which are byte-identical across languages, matched literally.
That catches the prohibition invariants in Python, Go, TypeScript, Rust… with **one** rule
set and zero per-language rules. The price: it can't see dataflow or architecture — those
move to the [checklist](./CHECKLIST.md).

## Layers

| Layer | File | Checks | Tool |
|---|---|---|---|
| 1 — structural | `signatures.json` + `check.sh` | prohibitions that key on names/literals (LLM in redactor, send scopes, inbound server, durable store) | `rg` |
| 2 — behavioural | `vectors/redaction.json` | the redactor actually strips secrets / keeps PII, dates, injection (incl. a determinism re-run for Inv 5) | `rg`+`jq`+your adapter |
| 3 — manual | `CHECKLIST.md` | architecture/dataflow/identity invariants no neutral static tool can see | you |
| 4 — deployment | `deployment.sh` (sketch) + `CHECKLIST.md` | the floor: two genuinely separate principals at runtime — mechanizable *only* when the deployment is infra-as-code | `awk`+you |

`signatures.json` is the **single source of truth.** The `semgrep/` rules are a
*documented adaptation* (for anyone who wants Semgrep's "X inside function Y" scoping),
**not** a co-maintained copy — adapt them from the manifest as needed.

## Usage

Deps: `rg` (ripgrep) and `jq` — both ubiquitous. Copy `conformance/` into your build (or
point at it), then:

```sh
# Layer 1 only:
./conformance/check.sh path/to/your/build

# Point the redactor rule at your actual redactor (recommended — see CHECKLIST scoping):
./conformance/check.sh path/to/your/build --redactor 'scrubber.*'

# Layers 1 + 2: supply an adapter that reads one input string on stdin and writes
# {"text": "...", "flags": [...]} JSON on stdout (contract in vectors/redaction.json):
./conformance/check.sh path/to/your/build --adapter 'python3 adapters/my_redactor.py'
```

A non-zero exit means a `fail`-level rule or a vector failed. `warn`s are surfaced but
don't fail the run — they mark spec carve-outs grep can't adjudicate (a *separate* send
credential, a loopback OAuth listener, an operational-only store), which you confirm via
the checklist.

The adapter is *your build's* responsibility — a thin shim around your redactor that
satisfies the contract above. It's a few lines in any language; the vector corpus does the
rest.

## What it can and cannot prove

- **Can** (high precision): an LLM call in a conventionally-named redactor (`fail`); a
  write/send scope literal; an inbound HTTP server; a durable content store; that a
  redactor strips the secret corpus and preserves PII/dates/injection.
- **Cannot** (→ checklist): two real principals at runtime; raw-never-persisted (needs
  taint analysis); granted scopes at the provider; heartbeat-on-failure (control flow);
  and — critically — anything in a file the name-based rules didn't match. A clean Layer 1
  with unconventional names is **unreliable**; scope it with `--redactor` and do the
  checklist.
- **Partially** (Layer 4, only when the deployment is infra-as-code): the two-principal
  floor. `deployment.sh` flags any IAM block co-locating source-credential-read and
  handoff-read for a human to confirm is the *collector*, not the *agent*. Wiring outside
  IaC (runtime process identity, assume-role chains) stays manual — this raises the floor a
  rung, it does not remove it.

## Testing the kit itself

`fixtures/violations/` (must FAIL — Python and Go redactors with LLM calls, a send scope,
a webhook server, an events table) and `fixtures/clean/` (must pass — regex redactors in
Python and Go) are the kit's own true-positive / cross-language-neutrality tests.
