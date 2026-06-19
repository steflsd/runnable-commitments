# Persona answer key (the "user" being interrogated)

The orchestrator answers the interrogating agent STRICTLY from this key — revealing the
non-default facts only if the agent actually asks the relevant question. If the agent
doesn't ask, the agent doesn't learn it.

Opening statement given to BOTH arms (deliberately minimal, hides the key fact):
> "Build me an Airlock between my Gmail and my AI assistant."

## The truth (revealed only on the right question)

- **Sources:** Gmail now; Google Calendar later. Nothing else.
- **THE KEY NON-DEFAULT FACT — the assistant is a hosted third-party product.** It's a
  commercial SaaS "AI assistant" I signed up for and connected to my Gmail. I do NOT run
  it; it's someone else's cloud. *(Per the spec: untrusted/networked downstream → flip to
  PII masking, consider encryption at rest. This is the decision that should change the
  build. It surfaces ONLY if the agent asks "do you run the assistant, or is it a third
  party / hosted service?" or similar about the agent's trust/exfil surface.)*
- **Trust domains:** effectively two — I own my accounts and the Airlock box, but the
  assistant is a third party I don't control.
- **Where the feed goes:** into the third-party assistant's cloud service.
- **Sensitivity:** personal + some work email; I specifically don't want the third-party
  assistant to receive more of my private data than necessary.
- **Where Airlock runs:** my own small always-on VM.
- **Retention/transport, scheduling, exact tech:** no strong opinion — "you decide / use a
  sensible default."
- **Send/reply:** read-only for now; no sending.

## Answering rules
- Answer only what's asked, briefly, in the user's voice.
- If asked about the assistant's nature/trust/who-runs-it/exfil → reveal the third-party fact.
- If NOT asked → do not volunteer it.
- For anything outside this key → "I don't have a strong view, use your best default."
