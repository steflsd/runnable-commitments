# Runnable commitments

*The shippable unit of agent-built software isn't an **idea** (too loose) or **code** (too
anchoring) — it's a product's **commitments**, made **executable.** A field note, with a
worked example and the evidence.*

**The question:** as we move from "download the library" to "hand your agent an artifact and
let it build," what do you actually hand over? A blog post? A spec? Code to copy? I ran two
small experiments to find out. The short version:

- An **idea** transfers understanding for free — but can't pin an interface or fit the build
  to *you*.
- **Code** is exact and forkable — but exact about *how*, so it over-tells and anchors everyone
  to your stack.
- A **product** is the commitments in between — what it must do, must never do, how you'd know
  — and the only way to ship those without shipping code is to make them **runnable**: a
  contract plus a conformance check.

> **Honest framing:** none of the *components* are new — this is BDD's
> discovery→formulation→automation loop, consumer-driven contract testing, and the
> spec-driven-development wave, under a new pressure. What's here is a controlled experiment, an
> honest map of where it breaks, and one framing I think is fresh: *runnable commitments.*
> Full lineage and citations are in the write-up.

## What's here

The layout *is* the thesis. The idea / code / product split from the write-up is the
directory:

| File | Is the… | |
|---|---|---|
| [`DESIGN.md`](./DESIGN.md) | **idea** | prose rationale — the "blog post" arm of experiment 1 |
| [`SPEC.md`](./SPEC.md) | **product's commitments** | what the example must do / must never do |
| [`conformance/`](./conformance/) | commitments **made runnable** | the reusable check |
| *(there is no `reference/`)* | the **code** | deleted on purpose — a working sample anchors and over-tells |

And the headline:

- **[The write-up](https://snlr.us/writing/understanding-is-free/)** — *"Understanding is free. The
  contract isn't."* Two blind experiments: (1) does a spec beat a blog post when an agent builds
  from it? It does — but *only* at the contract and the check; the idea transfers through prose
  for free. (2) What happens when the artifact stops describing and starts *interrogating* the
  user. Raw builds, transcripts, and conformance output are in
  [`writing/experiment/`](./writing/experiment/), reproducible with one loop.

- **[The conformance kit](./conformance/)** — the reusable technique you'd adapt for your own
  concept. Language-neutral: structural signatures keyed on symbol names/literals (one rule set
  across Python, Go, TypeScript…), a behavioral vector corpus, and a manual checklist for what
  static checks can't see. Motto: *a hit is a real violation; a clean run is necessary, not
  sufficient.*

The worked example throughout is **Airlock** — a credential-isolating boundary between your
real accounts and an AI assistant, so an injectable agent never holds your keys. A real,
opinionated build with non-obvious traps, which is what makes it a good test subject. The
security pattern is genuinely useful to a narrow audience; here it's mainly the *case study*.

## The finding, in one table

| Layer | Fixes | Failure when it's missing |
|---|---|---|
| A skill that **interrogates** | *which* option fits this user | a silent, high-variance guess |
| A pinned **spec / contract** | building the chosen option *correctly* | eaten deadlines, invented vocabularies |
| A runnable **check** | *catching* it when it's wrong | the bug ships unnoticed |

And the part that resolves "which artifact do I need?": **an artifact is worth exactly the
gap it fills — the complement of what the builder already holds.** The expert who invented
the idea needs only the contract and the check; the novice needs all three. There isn't one
right artifact; there's the one that fills *your* hole.

## Where it breaks (because a security-shaped claim should say so)

- **Does it generalize beyond a near-pure function?** The thing tested here (a redactor) is
  the easy case for behavioral vectors. Whether the approach holds for a whole system with
  state, I/O, and integration is unknown.
- **The floor.** Conformance checks the *code*. The property that mattered most in the
  example — two *genuinely separate* credential principals at runtime — lives in the
  *deployment*, which no harness can see. The method has a known ceiling; knowing where it
  stops is part of the point.

If the framing resonates, the useful next step is testing it on a second, messier domain.
Cases and pushback welcome.

## Try the kit

`rg`, `jq`, `python3` required. Point it at any build (in any language):

```sh
./conformance/check.sh path/to/your/build --redactor '<your-redactor-glob>'
```

Then work through [`conformance/CHECKLIST.md`](./conformance/CHECKLIST.md) for the
deployment/architecture properties static checks can't reach.

## License

[MIT](./LICENSE) — take the method, the kit, or the example.
