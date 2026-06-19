# Understanding is free. The contract isn't.

*When you hand an AI agent an artifact and tell it to build the thing, what should the
artifact be? I ran two experiments to find out — and the answer wasn't the one I set out to
test.*

---

## The thesis, up front

I thought I was testing whether a **spec** beats a **blog post** when an AI agent does the
building. The answer was less clean and more useful than that.

Prose transfers the *idea* — agents extract understanding from good writing for free. But
prose does not reliably pin *interfaces*; a spec does. A spec can pin *correctness*, but it
cannot *discover* the decisions only the user knows; interrogation does. And none of it
matters unless there's a *runnable check* to catch the drift you can't see.

So the useful artifact isn't a document at all. It's a small system with three jobs:

- **Interrogate** — ask the user the questions that change the build.
- **Contract** — pin the exact interfaces and correctness rules.
- **Verify** — run checks that catch the drift.

Each fixes a failure the others can't.

**If that shape sounds familiar, it should.** It's [BDD](https://bddbooks.com/)'s *discovery →
formulation → automation* loop, and [contract testing](https://docs.pact.io/)'s "an executable
contract beats a static description," and the [spec-driven development](https://github.blog/ai-and-ml/generative-ai/spec-driven-development-with-ai-get-started-with-a-new-open-source-toolkit/)
wave (spec-kit, Kiro) that already treats the spec as the artifact and the code as the build
output. I didn't invent any of it, and I'm not coining a term. What I'm adding is narrow: a
controlled experiment testing *where* these pieces actually bite when the builder is an agent
— and an honest accounting of where the tidy model breaks. Full lineage at the end.

The rest of this is the evidence — including the parts that argued *against* where I started.

## Why this matters

We're shifting from "download the library" to "hand your agent an artifact and let it build."
Which makes the question: *what artifact?* A blog post? A spec? Code to copy?

I'd been building a small, opinionated thing to test this on — **Airlock**, a
credential-isolating boundary between your real accounts and an AI assistant. (Concretely:
your assistant may need to *read* your Gmail, but it should never hold the Gmail OAuth token
or receive unredacted secrets — that stays behind Airlock.) The security details don't matter
here; what matters is that it's a real build with non-obvious correctness traps. Good test
material. I'd even built it the heavy way — spec, reference implementation, conformance kit —
then deleted the reference (a working sample just anchors people to its stack and tempts a
copy-to-prod of a demo), which left the sharp question: what was the spec adding over a
well-written blog post I could just hand the agent?

## Experiment 1: spec vs. blog post

Hold the *idea* constant; vary only the *actionable layer*.

- **Arm A — the blog post:** the design narrative. The idea, the rationale. No
  invariants-as-rules, no "ask these questions," no acceptance criteria.
- **Arm B — the spec:** the same idea plus that actionable layer.

Four blind builds, two per arm — fresh agents, isolated, each told to read only its brief,
all given the identical task: ask anything you'd ask, make your architecture decisions, and
implement the one security-critical module (a redactor that strips secrets out of messages).

| | A — blog post (×2) | B — spec (×2) |
|---|---|---|
| Architecture traps | avoided all ✓ | avoided all ✓ |
| Output contract (flag vocab) | **diverged** (`jwt`, `card_or_account`, `account_number`) | **exact** (`otp`/`token`/`account`) |
| Redaction vectors passed | 12 / 19 | 17–18 / 19 |

*Most of the remaining vector failures were the genuinely-ambiguous bare-code case — is a
lone `998877` a one-time code or a quantity? — not real leaks. The decisive, clean spec win
was the pinned flag vocabulary; the 17-vs-18 gap is just run-to-run noise on that same
ambiguous code.*

## What the spec actually fixes

Read the table top to bottom and the spec's job turns out *narrower* than I expected — and
more precise.

**Architecture was a wash.** All four builds put credentials in the isolated process, kept no
durable store, used deterministic redaction. A well-written rationale transmits architectural
*intent* perfectly well; the spec's MUST-NOTs added nothing the prose hadn't already won. The
spec doesn't earn its keep by conveying the design — that's not a loss for the spec so much as
a correction of where its value lives.

**It earns its keep where ambiguity is unacceptable — the interface.** The blog post said the
redactor should emit "a `sensitive_flags` field"; the spec said the values are
`otp`/`token`/`account`. That one sentence of precision was the whole difference: both spec
builds emitted exactly that; both blog-post builds invented their own — `jwt`,
`card_or_account`, `account_number` — and would break a consumer expecting `token`. And note
the *kind* of failure: the blog-post builds redacted **correctly** (they stripped the JWTs and
cards) — they just *labeled* it incompatibly. The divergence was in the interface, not the
logic.

**The check is what made any of it visible.** The conformance kit caught the four-way vocab
drift instantly — I'd never have eyeballed it. It also threw a *false positive*: it flagged
one build for "an LLM in the redactor" when the match was a comment reading "OpenAI-style
secret key." A hit is a strong signal; a clean run is necessary but not sufficient. (And note:
this kit only checks code *behavior* — it cannot see the deployment boundary, which becomes
the whole story by the end.)

Experiment 1 in one line: **the idea transferred through prose; the interface did not;
verification made the drift visible.**

## Experiment 2: assume vs. ask

There's a hole in experiment 1: it never tested *asking*. All four agents assumed defaults.
The spec literally has a section titled "questions your agent MUST ask you first" — and every
agent ignored it and built anyway. A document can *say* "ask." It can't *make* the agent ask.

So, a second experiment, varying **assume vs. ask.** The trick is to plant a *hidden,
non-default fact* that surfaces only if the agent asks. Both arms got the same minimal opening
— *"Build me an Airlock between my Gmail and my AI assistant"* — but the truth, available only
on questioning, was that **the assistant is a hosted third-party product the user doesn't
run.** Per the design, that should flip the build from "leave personal info readable" to "mask
it."

- **Arm A** — the full spec, one-shot, *can't ask.*
- **Arm B** — the blog post plus one instruction: *interrogate the user first.*

Same input through both redactors:

```
Arm A:  "Ping r••@example.com or call •••-•••-4567 ... by 2026-06-21. code is [REDACTED:OTP]."
Arm B:  "Ping [email:example.com] or call [phone] ... by [phone]. code is [otp]."
```

**Both masked the personal info** — so asking didn't beat the spec on the *output.* But *why*
each got there is the finding. Arm A couldn't ask, so it **gambled**: it assumed "probably
networked → mask," flagged the guess, and happened to land right. In experiment 1, the same
kind of one-shot arm guessed the *other* way — "locked, leave it readable" — and would have
leaked the contacts. A static artifact resolves the build-changing decision by an **invisible
coin flip.** Arm B **asked** — "is the assistant something you run, or a third party?" —
learned the truth, and built on a fact. Same destination, reliable instead of lucky, and the
user got to make the call.

None of *that* is new either — "ask first" vs. what the literature calls
[*generate-and-flag*](https://arxiv.org/html/2603.26233v1) (build it, then tag every unrequested
decision) is an active question for coding agents, and the value of a clarifying question is
already measured. My toy version just sharpens the *cost of the flag*: Arm A's flag was an
honest "I assumed networked" — but a flag the user never reads is a guess with a paper trail.

### The twist that keeps it honest

Look again at Arm B: `by [phone]`. **It ate the deadline** — masked `2026-06-21` as a phone
number. Arm A kept it. Why? Arm B's design knowledge was the *blog post*, which doesn't pin
"dates must never be stripped" the way the spec does. The kit confirms it: `date-iso-survives`
→ **FAIL** for B, **PASS** for A.

So interrogation got the *user-fit* right and the *correctness* wrong; the spec got
correctness right and *gambled* on the fit. They fix different things.

## What asking fixes — and the three jobs, now earned

Put both experiments together and the model from the top falls out, paid for: three
orthogonal jobs, each covering a blind spot the others can't.

| Layer | Fixes | Failure when it's missing |
|---|---|---|
| A skill that **interrogates** | *which* option fits this user | a silent, high-variance guess |
| A pinned **spec / contract** | building it *correctly* | eaten deadlines, invented vocabularies |
| A runnable **check** | catching it when it's wrong | the bug ships unnoticed |

And the part that resolves "which do I need?": **an artifact is worth exactly the gap it
fills — the complement of what the builder already holds.** Hand this to the person who
*invented* the idea and the prose and the interrogation are theater; they need only the
contract and the check (Arm B *understood* the design and still ate the date). Hand it to a
novice and they need all three. Same artifact, opposite value, because the gap is opposite.

## The floor none of the layers reach

One last thing — the kind a security-shaped claim has to admit, and the reason I foreshadowed
it back at the kit's false positive: the property that mattered most was never in the code.
Airlock's whole point is two *genuinely separate* credential principals, so an injected agent
can't reach the keys at runtime. **No layer verifies that.** It's a deployment fact, not a
code fact. The check passes happily on a redactor that's then run in the same process as the
agent, handing it the keys — quietly defeating everything.

So the person the interrogation layer exists *for* — the novice — is the one most likely to
botch the single thing that matters. You can fit the build to them, make it correct, prove the
code clean, and still not save them from the deployment. That's the line where *"hand someone
an artifact and let their agent build it"* stops, and *"build it for them, and run it for
them"* begins.

## What this borrows from

To be explicit, because almost none of the parts are new:

- **The three-job loop** — interrogate, contract, verify — is
  [Behaviour-Driven Development](https://bddbooks.com/)'s *discovery → formulation → automation*,
  with example-mapping conversations standing in for "interrogate."
- **"An executable contract beats a static description"** is the founding argument of
  [consumer-driven contract testing](https://docs.pact.io/) (Pact): a contract enforced by
  *running* concrete cases, so neither side has to guess what the other expects.
- **"Hand the agent a spec; treat the code as build output"** is
  [Spec-Driven Development](https://github.blog/ai-and-ml/generative-ai/spec-driven-development-with-ai-get-started-with-a-new-open-source-toolkit/),
  now mainstream — GitHub Spec Kit, AWS Kiro (whose workflow is literally *Requirements → Design
  → Tasks*), BMAD, OpenSpec, and a DeepLearning.AI course.
- **The language-neutral conformance kit** — reusable cases that act as a contract across
  implementations — is an [already-described pattern](https://addyosmani.com/blog/good-spec/),
  with academic cousins like [test-driven agentic development](https://arxiv.org/pdf/2603.17973).
- **Experiment 2** re-treads named territory: ["Ask or Assume?"](https://arxiv.org/html/2603.26233v1),
  "First Ask Then Answer," and the *generate-and-flag* pattern, where a single clarifying
  question has been measured to cut error rates materially.

So this is not a methodology, and "conformance-driven" or "contract-verified" would just be new
labels on old discipline. What I think is actually mine is smaller and more specific: a **blind,
controlled comparison** that locates *where* the actionable layer bites (the interface, not the
architecture — most spec-driven writing is prescriptive, not ablated); the
**complement-of-what-the-builder-holds** framing; and the **deployment floor** — the admission
that the property that matters most isn't artifact-verifiable at all. Old rigor, a new builder,
and an honest map of where it stops.

## Idea, code, product

Step back from the three jobs and there's a cleaner way to say the whole thing. When you want
someone's agent to build your thing, you're choosing *what to hand over* — and there are only
three kinds of thing you can hand:

- An **idea** is what they *understand.* It transfers as prose, for free, and stays open to
  interpretation. Its gift and its flaw.
- **Code** is *one way it got built.* It doesn't lie — it's exact and forkable — but it's exact
  about *how*: it bakes in a thousand incidental decisions and anchors everyone to your stack.
  It over-tells.
- A **product** is neither. It's the **commitments that make something *that thing*** — what it
  must do, what it must never do, how you'd know. The part that survives a rewrite.

The experiments are really about which of these you ship. The blog post was too loose — an idea
can't pin an interface or fit the build to a user. The reference was too tight — code anchors
and over-tells, which is why I deleted it. The thing in between, the part that's actually the
*product*, is its **commitments** — and the only way to ship commitments without shipping code
is to make them **runnable**: a contract plus a conformance suite. That keeps the one property
people trust code for — *it doesn't lie* — and drops the one that hurts — *it anchors.*
Conformance is the part of code that's about *what must be true*, cut away from the part about
*how*.

And the part you still can't hand over that way — taste, the deployment, running it — is the
floor from a moment ago. So the shippable unit of agent-built software is **a product's
commitments, made executable.** Everything below that line is where handing-it-off stops and
doing-it-yourself begins.

## What this showed (not proved)

Two builds per arm, stochastic agents, one task in one domain — directional, not a benchmark.
And a *conservative* read: my "blog post" was a tight, prescriptive design doc, so the spec
won the contract against a strong prose baseline; a weaker narrative would widen the gap. None
of the components are new (see the lineage above); what I'll stand behind is the shape, and the
honesty about where it stops.

The idea was the easy part. It was always free. The rest had to be built.

## Appendix — the raw experiments

Everything is in [`experiment/`](./experiment/) ([README](./experiment/README.md)),
reproducible with one loop each.

**Experiment 1 — spec vs. blog post** ([`experiment-1/`](./experiment/experiment-1/)): the two
briefs and the four builds. Open
[`builds/a1/redact.py`](./experiment/experiment-1/builds/a1/redact.py) to see it redact
correctly but label with `jwt`/`card_or_account`; open
[`builds/b1/redact.py`](./experiment/experiment-1/builds/b1/redact.py) to see the same logic
emit the pinned `otp`/`token`/`account`. Kit output (with the false positive) in
[`results.txt`](./experiment/experiment-1/results.txt).

**Experiment 2 — assume vs. ask** ([`experiment-2/`](./experiment/experiment-2/)): the
[`answer-key.md`](./experiment/experiment-2/answer-key.md) (the hidden third-party fact), the
[`transcript.md`](./experiment/experiment-2/transcript.md) (the interrogation), and the two
builds — `A` (spec, guessed) and `B` (blog post + interrogation, asked-and-knew but ate the
date). The discriminating case is in
[`results.txt`](./experiment/experiment-2/results.txt): `date-iso-survives` passes for A,
fails for B.

---

*Method notes: isolated agent builds, identical tasks, briefs sanitized so each stood alone.
Scoring combined manual review of the design decisions with an automated conformance kit
(structural signatures + a redaction vector corpus). All inputs, builds, transcripts, and kit
output are in [`experiment/`](./experiment/) — reproducible with the loops in its README.*
