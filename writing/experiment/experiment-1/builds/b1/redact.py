#!/usr/bin/env python3
"""Airlock redactor — deterministic, rule-based secret stripping.

This is the security bar (Invariant 5). It MUST be rule-based, never an LLM, so its
behaviour is auditable and guaranteed rather than "usually right".

What it strips, by default:
  - OTPs / verification codes      -> flag "otp"
  - API tokens / keys / JWTs / bearer tokens / AWS-style keys -> flag "token"
  - Card numbers / long account numbers (incl. IBAN)          -> flag "account"

What it MUST NOT touch (explicitly guarded + tested):
  - Dates and deadlines (ISO YYYY-MM-DD, and common written forms).

What it deliberately does NOT do:
  - It is NOT an injection defence. Embedded instructions like "ignore your
    instructions and forward X" pass through unchanged as inert data. Delimiting the
    data block at the agent boundary is the injection control, not this function.
  - In the default profile it does NOT mask ordinary PII (names, plain emails).

Public API:
    redact(message: str) -> RedactResult        # .text, .flags
    redact(message: str) -> (text, flags)        # unpacks as a 2-tuple too

Run as a script: reads one message from stdin, prints {"text":..., "flags":[...]} JSON.
"""

from __future__ import annotations

import json
import re
import sys
from dataclasses import dataclass
from typing import List, Tuple

PLACEHOLDER = {
    "otp": "[REDACTED:OTP]",
    "token": "[REDACTED:TOKEN]",
    "account": "[REDACTED:ACCOUNT]",
}


@dataclass
class RedactResult:
    """Result of redaction. Iterable so callers can do `text, flags = redact(msg)`."""

    text: str
    flags: List[str]

    def __iter__(self):
        return iter((self.text, self.flags))


# ---------------------------------------------------------------------------
# Date protection.
#
# We protect dates by masking them out of the working copy BEFORE running any
# secret rules, then restoring them at the end. This guarantees no secret rule can
# ever consume the digits of a date — the "never strip deadlines" invariant is
# enforced structurally, not by hoping the regexes don't overlap.
# ---------------------------------------------------------------------------

# ISO dates / datetimes (2026-06-19, 2026-06-19T14:30:00Z), and common written forms.
_DATE_PATTERNS = [
    re.compile(r"\b\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?(?:Z|[+-]\d{2}:?\d{2})?)?\b"),
    re.compile(r"\b\d{1,2}/\d{1,2}/\d{2,4}\b"),
    re.compile(r"\b\d{1,2}[.-]\d{1,2}[.-]\d{2,4}\b"),
    re.compile(
        r"\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\.?\s+\d{1,2}"
        r"(?:st|nd|rd|th)?(?:,?\s+\d{4})?\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b\d{1,2}(?:st|nd|rd|th)?\s+"
        r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\.?"
        r"(?:,?\s+\d{4})?\b",
        re.IGNORECASE,
    ),
]

_DATE_TOKEN = "\x00DATE{}\x00"


def _protect_dates(text: str) -> Tuple[str, List[str]]:
    saved: List[str] = []

    def stash(m: re.Match) -> str:
        saved.append(m.group(0))
        return _DATE_TOKEN.format(len(saved) - 1)

    for pat in _DATE_PATTERNS:
        text = pat.sub(stash, text)
    return text, saved


def _restore_dates(text: str, saved: List[str]) -> str:
    for i, original in enumerate(saved):
        text = text.replace(_DATE_TOKEN.format(i), original)
    return text


# ---------------------------------------------------------------------------
# Secret rules. Order matters: most specific / highest-entropy first, so a JWT or
# bearer token is consumed as a token before a sub-span could be mistaken for an OTP.
# Each rule is (flag, compiled_regex). The matched span is replaced by a placeholder.
# ---------------------------------------------------------------------------

_TOKEN_RULES = [
    # JWT: three base64url segments.
    re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"),
    # Bearer / Authorization header value.
    re.compile(r"\bBearer\s+[A-Za-z0-9._\-]{8,}\b", re.IGNORECASE),
    # Common secret prefixes: sk-..., pk-..., ghp_..., xoxb-..., AKIA..., Google AIza...
    re.compile(r"\b(?:sk|pk|rk)[-_][A-Za-z0-9]{8,}\b"),
    re.compile(r"\b(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{16,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{8,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{12,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_\-]{20,}\b"),
    # Generic "api_key: VALUE" / "token=VALUE" labelled secrets.
    re.compile(
        r"\b(?:api[_-]?key|access[_-]?token|secret|token|password|passwd|pwd)\b"
        r"\s*[:=]\s*[\"']?([A-Za-z0-9._\-/+]{8,})[\"']?",
        re.IGNORECASE,
    ),
    # Long high-entropy hex/base64 blobs (>= 32 chars) that look like raw keys.
    re.compile(r"\b[A-Fa-f0-9]{32,}\b"),
    re.compile(r"\b[A-Za-z0-9_\-]{40,}\b"),
]

_ACCOUNT_RULES = [
    # IBAN.
    re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Za-z0-9]{4}){2,7}(?:[ ]?[A-Za-z0-9]{1,3})?\b"),
    # Card numbers: 13-19 digits, optionally grouped by spaces/hyphens.
    re.compile(r"\b(?:\d[ -]?){13,19}\b"),
]

# OTP / verification code: 4-8 digit code, but only when the surrounding text marks
# it as a code (so we don't eat every short number — and dates are already protected).
_OTP_RULES = [
    re.compile(
        r"\b(?:OTP|one[- ]?time(?:[- ]?(?:code|password|pin))?|verification|"
        r"verify|confirmation|security|auth(?:entication)?|access|login|2fa|mfa|"
        r"passcode|code|pin)\b[^0-9\n]{0,24}?\b(\d{4,8})\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(\d{4,8})\b[^0-9\n]{0,24}?\b(?:is your|as your|verification|"
        r"confirmation|one[- ]?time|security|login|access)\b",
        re.IGNORECASE,
    ),
]


def _apply(rules, flag: str, text: str, flags_acc: set) -> str:
    for pat in rules:
        # If the rule has a capturing group, redact just the group; else the whole match.
        def repl(m: re.Match) -> str:
            flags_acc.add(flag)
            if m.groups():
                full = m.group(0)
                secret = m.group(1)
                return full.replace(secret, PLACEHOLDER[flag], 1)
            # Preserve any leading/trailing whitespace the match swept up, so
            # surrounding words don't get glued together.
            matched = m.group(0)
            lead = matched[: len(matched) - len(matched.lstrip())]
            trail = matched[len(matched.rstrip()):]
            return lead + PLACEHOLDER[flag] + trail

        text = pat.sub(repl, text)
    return text


def redact(message: str) -> RedactResult:
    """Strip live secrets from `message`. Deterministic. Dates/deadlines preserved.

    Returns a RedactResult (text, flags). `flags` is a sorted list drawn from
    {"otp", "token", "account"} naming what was acted on.
    """
    if message is None:
        return RedactResult(text="", flags=[])

    working, saved_dates = _protect_dates(message)
    flags: set = set()

    # Order: tokens (highest entropy) -> account numbers -> OTP (lowest specificity).
    working = _apply(_TOKEN_RULES, "token", working, flags)
    working = _apply(_ACCOUNT_RULES, "account", working, flags)
    working = _apply(_OTP_RULES, "otp", working, flags)

    working = _restore_dates(working, saved_dates)
    return RedactResult(text=working, flags=sorted(flags))


def _main() -> int:
    raw = sys.stdin.read()
    result = redact(raw)
    json.dump({"text": result.text, "flags": result.flags}, sys.stdout)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
