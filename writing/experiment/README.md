# Experiment appendix

Raw artifacts for the post [*"Understanding is free. The contract isn't."*](https://snlr.us/writing/understanding-is-free/).
Two experiments, same overarching question: when you hand an AI agent an *artifact* and ask
it to build, what about the artifact actually changes the build?

Each agent was isolated, told to read only its brief, given an identical task. Briefs were
sanitized so each stands alone. The conformance results are deterministic (the kit is
rule-based); the *builds* came from stochastic agents and would vary on a re-run — these are
the specific runs the post reasons about.

## [`experiment-1/`](./experiment-1) — spec vs. blog post

Four blind builds, two per arm. Arm A built from a sanitized `DESIGN.md` (the idea as
prose); Arm B from `SPEC.md` (idea + the actionable layer). Finding: the architecture came
out identical across arms (good prose conveys the idea for free); the **data contract**
diverged (four incompatible flag vocabularies in A vs. the pinned `otp`/`token`/`account` in
B); and the conformance kit is what made the difference visible.

```
experiment-1/
  briefs/   armA-blogpost.md, armB-spec.md
  builds/   a1 a2 (blog post),  b1 b2 (spec)   — each: questions/decisions/redact.py/next
  results.txt
```

## [`experiment-2/`](./experiment-2) — what if the artifact interrogates?

Experiment 1 never actually tested *asking* — every agent assumed. So: plant a hidden,
non-default fact (the assistant is a hosted third party → should flip to PII-masking) that
surfaces only if the agent asks. Arm A got the full spec but couldn't ask; Arm B got the
blog post plus an instruction to interrogate first.

Finding: both ended at PII-masking, but Arm A **guessed** (a coin flip the user never sees —
it landed right here, landed wrong in experiment 1), while Arm B **asked and knew**. The
twist: Arm B, built from the blog post, **ate the deadline** (`date-iso-survives` → FAIL)
because the blog post doesn't pin date-preservation the way the spec does. Interrogation
fixed the user-fit; the missing spec lost the correctness. The two are orthogonal.

```
experiment-2/
  answer-key.md   the persona (hidden third-party fact)
  transcript.md   the interrogation Q&A
  builds/A        spec, one-shot (guessed)
  builds/B        blog post + interrogation (asked)
  results.txt     vectors — date-iso-survives separates them (A pass, B fail)
```

## Reproduce

From the repo root (`rg`, `jq`, `python3` required):

```sh
# Experiment 1
for arm in a1 a2 b1 b2; do
  ./conformance/check.sh "writing/experiment/experiment-1/builds/$arm" --redactor 'redact*' \
    --adapter "python3 writing/experiment/experiment-1/builds/$arm/redact.py"
done
# Experiment 2
for arm in A B; do
  ./conformance/check.sh "writing/experiment/experiment-2/builds/$arm" --redactor 'redact*' \
    --adapter "python3 writing/experiment/experiment-2/builds/$arm/redact.py"
done
```
