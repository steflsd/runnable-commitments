#!/usr/bin/env python3
"""Airlock redactor — deterministic, rule-based, secrets-only.

This is the one stage of the Airlock pipeline that decides what live secrets are
stripped before a message crosses the boundary into the (durable, possibly
git-backed) consumer store. It is intentionally NOT an LLM judgement: it is fixed
code so it cannot be prompt-injected into novel behaviour.

Policy (from the brief):
  - STRIP live secrets — things abusable on their own:
      * OTPs / verification codes
      * API tokens, bearer tokens
      * JWTs
      * card / account numbers
  - LEAVE emails and phone numbers readable. They are PII, not secrets; the
    substance reaches the consumer anyway, and masking them is the most
    over-redaction-prone move (a masked deadline or phone defeats the assistant).

Usage:
  import:  from redact import redact; text, flags = redact(raw)
  script:  echo '<message>' | python3 redact.py
           -> prints {"text": "...", "flags": [...]} as JSON to stdout
"""

from __future__ import annotations

import json
import re
import sys
from typing import List, Tuple

# The token placed in cleaned text where a secret was removed. Distinct per
# category so the consumer can see *what kind* of secret was here without seeing
# its value.
MASK = "[REDACTED:{cat}]"

# --- Email protection -------------------------------------------------------
# Emails and phone numbers are deliberately LEFT readable, but we must protect
# them from the secret rules: an email local-part or a phone run can otherwise
# look like a card number, an OTP, or a token-ish blob and get clobbered. We
# pre-mask them with private-use sentinels, run the secret rules, then restore.
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(
    r"""(?<![\w])            # not mid-word
        \+?\d[\d\s().\-]{6,}\d   # +, digits, separators, length-ish
        (?![\w])""",
    re.VERBOSE,
)
_SENTINEL_OPEN = ""   # private-use area, won't appear in real text
_SENTINEL_CLOSE = ""


def _protect(text: str) -> Tuple[str, List[str]]:
    """Replace emails/phones with sentinel-wrapped placeholders to keep them
    out of the secret matchers. Returns (protected_text, originals)."""
    originals: List[str] = []

    def stash(m: re.Match) -> str:
        idx = len(originals)
        originals.append(m.group(0))
        return f"{_SENTINEL_OPEN}{idx}{_SENTINEL_CLOSE}"

    # Emails first (an email contains chars a phone regex won't match anyway).
    text = _EMAIL_RE.sub(stash, text)
    text = _PHONE_RE.sub(stash, text)
    return text, originals


def _restore(text: str, originals: List[str]) -> str:
    def put(m: re.Match) -> str:
        return originals[int(m.group(1))]

    return re.sub(
        re.escape(_SENTINEL_OPEN) + r"(\d+)" + re.escape(_SENTINEL_CLOSE),
        put,
        text,
    )


# --- Luhn check for card numbers -------------------------------------------
def _luhn_ok(digits: str) -> bool:
    d = [int(c) for c in digits if c.isdigit()]
    if not (13 <= len(d) <= 19):
        return False
    total = 0
    parity = len(d) % 2
    for i, n in enumerate(d):
        if i % 2 == parity:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


# --- Secret rules -----------------------------------------------------------
# Each rule: (flag, compiled_regex, optional_validator). Order matters: more
# specific / higher-entropy patterns run before looser numeric ones so a JWT or
# bearer token isn't half-eaten by the OTP rule.

# JWT: three base64url segments separated by dots.
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\b")

# Bearer/authorization headers, with the scheme word retained as context.
_BEARER_RE = re.compile(
    r"\b(?:Bearer|Token)\s+(?P<val>[A-Za-z0-9._\-]{8,})\b", re.IGNORECASE
)

# Well-known API-key prefixes (provider style: sk-..., ghp_..., AKIA..., etc.)
# plus generic "key=...", "api_key: ...", "secret=..." assignments.
_PREFIXED_KEY_RE = re.compile(
    r"\b("
    r"sk-[A-Za-z0-9]{16,}"
    r"|sk-(?:live|test|proj)-[A-Za-z0-9]{16,}"
    r"|rk-[A-Za-z0-9]{16,}"
    r"|gh[opsur]_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|xox[baprs]-[A-Za-z0-9\-]{10,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|AIza[0-9A-Za-z_\-]{20,}"
    r")\b"
)

_ASSIGNED_SECRET_RE = re.compile(
    r"(?i)\b(api[_\-]?key|secret|access[_\-]?token|auth[_\-]?token|client[_\-]?secret|password|passwd|pwd)\b"
    r"\s*[:=]\s*"
    r"['\"]?(?P<val>[A-Za-z0-9._\-/+]{6,})['\"]?"
)

# OTP / verification code: 4-8 digit run that an accompanying word marks as a
# code. We require the contextual word to avoid masking arbitrary numbers
# (years, quantities, deadlines) — over-redaction is a real cost here.
_OTP_RE = re.compile(
    r"(?i)\b(?:otp|code|verification(?:\s+code)?|passcode|pin|one[\s\-]?time(?:\s+(?:code|password|passcode))?|2fa|mfa|security\s+code)\b"
    r"[^0-9]{0,20}?"
    r"(?P<val>\d{4,8})\b"
)

# Long opaque high-entropy token: a single run of >=24 token chars with mixed
# classes. Conservative — must contain a digit and a letter and be unbroken.
_OPAQUE_TOKEN_RE = re.compile(r"\b(?=[A-Za-z0-9._\-]*\d)(?=[A-Za-z0-9._\-]*[A-Za-z])[A-Za-z0-9._\-]{32,}\b")

# Candidate digit runs (13-19 digits, allowing space/hyphen grouping) for card
# numbers, validated by Luhn so we don't eat order numbers / ids.
_CARD_CANDIDATE_RE = re.compile(r"\b\d(?:[ \-]?\d){12,18}\b")


def redact(message: str) -> Tuple[str, List[str]]:
    """Strip live secrets from a raw message.

    Args:
        message: raw, untrusted message text.

    Returns:
        (cleaned_text, flags) where flags is the sorted, de-duplicated list of
        secret categories that were acted on (the EventRecord's
        `sensitive_flags`). Emails and phone numbers are left readable.
    """
    if message is None:
        return "", []
    if not isinstance(message, str):
        message = str(message)

    flags: set[str] = set()

    # 1. Card / account numbers FIRST, on the raw text, validated by Luhn.
    #    This must precede PII protection: a grouped 13-19 digit card run also
    #    matches the phone pattern, and we'd otherwise stash (and so keep) it.
    #    Luhn keeps us off order numbers and ids; a phone won't pass Luhn.
    def card_repl(m: re.Match) -> str:
        if _luhn_ok(m.group(0)):
            flags.add("card_or_account")
            return MASK.format(cat="card_or_account")
        return m.group(0)

    text = _CARD_CANDIDATE_RE.sub(card_repl, message)

    # 2. Protect PII we intend to keep, so secret rules can't clobber it.
    text, originals = _protect(text)

    def sub(flag: str, pattern: re.Pattern, text_in: str, group: str | None = None) -> str:
        def repl(m: re.Match) -> str:
            flags.add(flag)
            if group is None:
                return MASK.format(cat=flag)
            # Mask only the captured value; keep the surrounding context (e.g.
            # the "code" / "Bearer" / "api_key:" prefix) so the consumer and
            # classifier still see that a secret was present and of what kind.
            whole = m.group(0)
            gstart = m.start(group) - m.start()
            gend = m.end(group) - m.start()
            return whole[:gstart] + MASK.format(cat=flag) + whole[gend:]
        return pattern.sub(repl, text_in)

    # 3. Run the remaining secret rules, specific -> generic.
    text = sub("jwt", _JWT_RE, text)
    text = sub("api_token", _BEARER_RE, text, group="val")
    text = sub("api_token", _PREFIXED_KEY_RE, text)
    text = sub("api_token", _ASSIGNED_SECRET_RE, text, group="val")
    text = sub("otp", _OTP_RE, text, group="val")
    text = sub("api_token", _OPAQUE_TOKEN_RE, text)

    # 4. Restore the protected PII.
    text = _restore(text, originals)

    return text, sorted(flags)


def _main() -> int:
    raw = sys.stdin.read()
    # A single message may arrive with a trailing newline from a shell echo;
    # strip only the trailing newline, preserve internal whitespace.
    if raw.endswith("\n"):
        raw = raw[:-1]
    text, flags = redact(raw)
    json.dump({"text": text, "flags": flags}, sys.stdout, ensure_ascii=False)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
