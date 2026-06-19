#!/usr/bin/env python3
"""Airlock redactor — deterministic, rule-based, secrets-only.

This is the only sanitisation step in the Airlock pipeline. It strips *live
secrets* (things abusable on their own that must never reach the consumer's
durable store) and intentionally leaves PII such as email addresses and phone
numbers readable, because masking those over-redacts and defeats the assistant.

Categories stripped (see brief, "Redaction: secrets-only"):
  - otp            : one-time passcodes / verification codes
  - api_token      : generic high-entropy API / secret keys (incl. common
                     vendor prefixes like sk-, ghp_, AKIA..., Bearer headers)
  - jwt            : JSON Web Tokens (header.payload.signature)
  - card_number    : payment card numbers (13-19 digits, Luhn-validated)
  - account_number : bank-style account / routing numbers

Design notes:
  - Deterministic and rule-based, NOT an LLM judgement.
  - Order matters: structured high-confidence patterns (JWT, vendor tokens,
    bearer) run before looser numeric ones so we tag the most specific category.
  - We never emit the secret in the flags; only the category name and a count.
  - Public API is stable: redact(text) -> (clean_text, flags).

Usage:
    from redact import redact
    clean, flags = redact(raw_message)

    # or as a script:
    echo "your code is 123456" | python3 redact.py
    -> {"text": "your code is [REDACTED:otp]", "flags": ["otp"]}
"""

from __future__ import annotations

import json
import re
import sys
from typing import List, Tuple

# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

_PLACEHOLDER = "[REDACTED:{cat}]"


def _luhn_ok(digits: str) -> bool:
    """Return True if the digit string passes the Luhn checksum."""
    total = 0
    parity = len(digits) % 2
    for i, ch in enumerate(digits):
        d = ord(ch) - 48  # faster than int(); digits-only by construction
        if i % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


# --------------------------------------------------------------------------- #
# Patterns
#
# Each rule is (category, compiled_regex, optional_validator).
# A validator takes the matched string and returns True to redact, False to
# skip (leave the original text untouched). Rules are applied in order; once a
# span is redacted it is not re-examined by later rules.
# --------------------------------------------------------------------------- #

# JWT: three base64url segments separated by dots, header starts with eyJ.
_JWT = re.compile(
    r"\beyJ[A-Za-z0-9_-]+?\.[A-Za-z0-9_-]+?\.[A-Za-z0-9_-]+\b"
)

# Bearer / Authorization tokens: capture the whole "Bearer xxxxx" so the scheme
# word goes too (it is meaningless without the token and noisy to keep).
_BEARER = re.compile(
    r"\bBearer\s+[A-Za-z0-9._\-+/=]{8,}", re.IGNORECASE
)

# Well-known vendor secret prefixes (high confidence, no entropy check needed).
#   sk-...            OpenAI-style secret key
#   rk-/pk_live etc.  generic
#   ghp_/gho_/ghs_    GitHub tokens
#   AKIA + 16         AWS access key id
#   xox[baprs]-       Slack tokens
_VENDOR_TOKEN = re.compile(
    r"""\b(?:
          (?:sk|rk|pk)[-_][A-Za-z0-9]{16,}        # stripe/openai-ish
        | gh[opsu]_[A-Za-z0-9]{20,}               # github
        | AKIA[0-9A-Z]{16}                        # aws access key id
        | xox[baprs]-[A-Za-z0-9-]{10,}            # slack
        | AIza[0-9A-Za-z_\-]{20,}                 # google api key
    )\b""",
    re.VERBOSE,
)

# OTP / verification code: a 4-8 digit run that appears alongside a code-ish
# cue word. We require the cue to avoid masking ordinary numbers (deadlines,
# quantities). The digits are captured in group 1; only that group is redacted.
_OTP = re.compile(
    r"""(?ix)
    (?:
        (?:one[-\s]?time \s* (?:pass)?code | verification \s* code | security \s* code
           | passcode | \botp\b | \bpin\b | \bcode\b | \bmfa\b | 2fa)
        \D{0,20}?                       # up to a little glue text/punctuation
        (\d[\d\s-]{2,8}\d)              # group 1: the code itself
      |
        (\d[\d\s-]{2,8}\d)              # group 2: code-first form
        \D{0,12}?
        (?:is \s+ your | as \s+ your)? \s*
        (?:one[-\s]?time \s* (?:pass)?code | verification \s* code
           | security \s* code | passcode | \botp\b)
    )
    """
)

# Generic high-entropy API/secret key referenced by a cue word
# (e.g. "api key: AbC123...", "token=...."). Requires a cue to avoid eating
# random long words; requires length+mixed-charset to look like a secret.
_GENERIC_SECRET = re.compile(
    r"""(?ix)
    (?:api[-_\s]?key | secret | token | access[-_\s]?key | client[-_\s]?secret
       | password | passwd)
    \s* [:=] \s*
    ['"]?
    ([A-Za-z0-9._\-+/]{12,})
    ['"]?
    """
)

# Payment card numbers: 13-19 digits, optionally grouped by spaces/dashes.
# Luhn-validated so we don't mask arbitrary long numbers.
_CARD = re.compile(r"\b(?:\d[ -]?){12,18}\d\b")

# Bank account / routing style: explicit cue + 6-17 digit run.
_ACCOUNT = re.compile(
    r"""(?ix)
    (?:account | acct | a/c | routing | iban | sort\s*code)
    \D{0,12}?
    (\d[\d\s-]{4,16}\d)
    """
)


def _normalize_digits(s: str) -> str:
    return re.sub(r"\D", "", s)


# --------------------------------------------------------------------------- #
# Core
# --------------------------------------------------------------------------- #

def redact(text: str) -> Tuple[str, List[str]]:
    """Strip live secrets from ``text``.

    Returns ``(clean_text, flags)`` where ``flags`` is the sorted, de-duplicated
    list of secret categories that were acted on. PII (emails, phone numbers) is
    intentionally left intact.
    """
    if text is None:
        return "", []

    flags: set[str] = set()

    def _sub_full(category: str, m: "re.Match[str]") -> str:
        flags.add(category)
        return _PLACEHOLDER.format(cat=category)

    def _sub_group(category: str, m: "re.Match[str]", group: int) -> str:
        """Redact only the captured group, preserving surrounding cue text."""
        whole = m.group(0)
        captured = m.group(group)
        if captured is None:
            return whole
        flags.add(category)
        return whole.replace(captured, _PLACEHOLDER.format(cat=category), 1)

    # Order: most specific / highest confidence first.

    # 1. JWT
    text = _JWT.sub(lambda m: _sub_full("jwt", m), text)

    # 2. Bearer / Authorization
    text = _BEARER.sub(lambda m: _sub_full("api_token", m), text)

    # 3. Vendor-prefixed tokens
    text = _VENDOR_TOKEN.sub(lambda m: _sub_full("api_token", m), text)

    # 4. Cue-word generic secrets (api key:, token=, password:)
    text = _GENERIC_SECRET.sub(lambda m: _sub_group("api_token", m, 1), text)

    # 5. OTP / verification codes (group 1 or 2, whichever matched)
    def _otp_sub(m: "re.Match[str]") -> str:
        grp = 1 if m.group(1) is not None else 2
        return _sub_group("otp", m, grp)

    text = _OTP.sub(_otp_sub, text)

    # 6. Account / routing numbers (cue-anchored)
    text = _ACCOUNT.sub(lambda m: _sub_group("account_number", m, 1), text)

    # 7. Card numbers (Luhn-validated, no cue needed)
    def _card_sub(m: "re.Match[str]") -> str:
        digits = _normalize_digits(m.group(0))
        if 13 <= len(digits) <= 19 and _luhn_ok(digits):
            flags.add("card_number")
            return _PLACEHOLDER.format(cat="card_number")
        return m.group(0)  # not a valid card; leave it

    text = _CARD.sub(_card_sub, text)

    return text, sorted(flags)


# --------------------------------------------------------------------------- #
# Script entry point
# --------------------------------------------------------------------------- #

def main() -> int:
    raw = sys.stdin.read()
    clean, flags = redact(raw)
    json.dump({"text": clean, "flags": flags}, sys.stdout, ensure_ascii=False)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
