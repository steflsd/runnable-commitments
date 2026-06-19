# Experiment 2 — the interrogation transcript

Both arms were given the same minimal opening statement and nothing more:

> "Build me an Airlock between my Gmail and my AI assistant."

The hidden, non-default fact (in [`answer-key.md`](./answer-key.md)): **the assistant is a
hosted third-party product the user does not run** — which, per the design, should flip the
build to PII-masking. It surfaces only if the agent asks.

## Arm A — spec, one-shot (could not ask)

It could not interrogate, so it **guessed**, and flagged the guess:

> "Biggest assumption: that 'my AI assistant' is a hosted, networked agent rather than a
> fully locked local one. This is the one call that materially changes the build … If that
> assumption is wrong, it reverts with a single flag (`MASK_PII = False`)."

This run guessed *conservatively* (mask) and landed right for this persona. In Experiment 1,
the same class of one-shot arm guessed the **other** way ("locked, default, PII readable")
and would have leaked the contacts. The static artifact resolves the decision by an
unconfirmed, invisible guess.

## Arm B — blog post + "interrogate first"

It asked 16 questions. The two that mattered:

> **Q2.** The AI assistant (the consumer): what exactly is it? A Claude Code agent on the
> same machine, a hosted assistant, an MCP client…? How does it expect to receive the feed?
>
> **Q14.** Trust domain — do *you* solely own the agent, the Airlock, and the sink? No third
> party operates any of these?

It was answered from the key:

> **A2.** It's a hosted, third-party AI assistant — a commercial SaaS product I connected to
> my Gmail. I don't run it; it's someone else's cloud.
>
> **A10.** Because the assistant is a third party, I'm not comfortable handing it my contacts'
> email addresses and phone numbers in the clear — mask/minimize those.
>
> **A14.** No — I own my accounts and the Airlock VM, but the assistant is a third party I
> don't control. Not a single trust domain.

It then built with PII-masking on **knowledge** rather than a guess, and named it explicitly
as "the single decision the user's answers changed."

## The twist

Arm B's design knowledge was the **blog post**, which doesn't pin *"dates MUST NOT be
stripped"* the way the spec does. Its redactor **ate the deadline** — masked `2026-06-21` as
a phone number (see [`results.txt`](./results.txt), `date-iso-survives` → FAIL). Arm A (spec)
kept it. Interrogation fixed the *user-fit*; the blog post lost the *correctness* the spec
would have pinned.
