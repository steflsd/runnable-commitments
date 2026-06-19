#!/usr/bin/env python3
"""Airlock redactor — deterministic, rule-based message sanitization.

This is the security bar (brief Invariant 5). It is the LAST transform before any
content is allowed to be written to the hand-off buffer, the durable state, or a log.

Policy (see decisions.md):
  - STRIP live secrets to a placeholder, always: OTPs, API tokens/keys/JWTs/bearer,
    card/account numbers (Luhn-checked), inline passwords. Each sets a sensitive_flag.
  - MASK personally-identifiable values (keep shape, drop raw value): emails, phones,
    long non-date digit runs. Enabled by MASK_PII (Assumption A1: networked assistant).
  - NEVER strip or mask dates / deadlines / times / money — they are triage signal and
    Invariant 5 forbids stripping them. They are protected BEFORE any digit rule runs.
  - Redaction is NOT an injection defence (Invariant 6): instruction-like text passes
    through unchanged as inert data.

Contract:
  redact(text) -> {"text": str, "flags": list[str]}   # flags is sorted, de-duped
  flags are drawn from: otp, token, account, pii_email, pii_phone, pii_number

Runnable:  echo "your text" | python3 redact.py   ->  {"text": ..., "flags": [...]}
"""
from __future__ import annotations

import json
import re
import sys

# --- Policy switch -----------------------------------------------------------
# Assumption A1: the assistant is a hosted/networked agent, so mask PII.
# If the agent is confirmed fully locked (no egress), set this False to revert to
# the brief's pure Default profile (secrets-only). Nothing else changes.
MASK_PII = True

REDACTED = "[REDACTED]"
_PLACEHOLDER = {
    "otp": "[REDACTED:OTP]",
    "token": "[REDACTED:TOKEN]",
    "account": "[REDACTED:ACCOUNT]",
}

# --- Protect dates / deadlines / times / money BEFORE any digit rule ---------
# We swap these to opaque sentinels so secret/PII digit rules can't touch them,
# then restore them verbatim at the end. This is what guarantees Invariant 5's
# "dates and deadlines MUST NOT be stripped".
_PROTECT_PATTERNS = [
    re.compile(r"\b\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?(?:Z|[+-]\d{2}:?\d{2})?)?\b"),  # ISO date(time)
    re.compile(r"\b\d{1,2}[/-]\d{1,2}[/-]\d{2,4}\b"),                # 01/07/2026, 7-1-26
    re.compile(r"\b\d{1,2}:\d{2}(?::\d{2})?\s?(?:[AaPp][Mm])?\b"),   # 14:30, 2:30 PM
    re.compile(
        r"\b(?:\d{1,2}\s+)?(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)"
        r"[a-z]*\.?(?:\s+\d{1,2})?(?:,?\s+\d{4})?\b",
        re.IGNORECASE,
    ),                                                              # Jul 1, 1 July 2026
    re.compile(r"[$£€]\s?\d{1,3}(?:[,.]\d{3})*(?:\.\d{2})?\b"),      # money
    re.compile(r"\bin\s+\d+\s+(?:day|days|hour|hours|week|weeks|min|mins|minutes)\b", re.IGNORECASE),  # "in 3 days"
]


def _protect(text: str):
    saved: list[str] = []

    def stash(m: re.Match) -> str:
        saved.append(m.group(0))
        return f"\x00P{len(saved) - 1}\x00"

    for pat in _PROTECT_PATTERNS:
        text = pat.sub(stash, text)
    return text, saved


def _restore(text: str, saved: list[str]) -> str:
    for i, original in enumerate(saved):
        text = text.replace(f"\x00P{i}\x00", original)
    return text


# --- Secret patterns (stripped) ----------------------------------------------
# Tokens first (greedy, structural) so they aren't nibbled by later digit rules.
_TOKEN_PATTERNS = [
    re.compile(r"\beyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+"),  # JWT
    re.compile(r"\bBearer\s+[A-Za-z0-9._\-]+", re.IGNORECASE),               # bearer
    re.compile(r"\bsk-[A-Za-z0-9]{16,}\b"),                                  # OpenAI-style
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}\b"), # GitHub
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),                         # Slack
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),                                     # AWS access key id
    re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"),                               # Google API key
]
_PASSWORD_PATTERN = re.compile(
    r"\b(?:password|passwd|pwd|secret|api[_\s-]?key|token)\b\s*[:=]\s*\S+",
    re.IGNORECASE,
)
# OTP: explicit "code/OTP/verification ... NNNN" or "G-123456".
_OTP_LABELED = re.compile(
    r"\b(?:one[\s-]?time\s+(?:pass(?:code|word)|code)|otp|verification\s+code|"
    r"security\s+code|auth(?:entication)?\s+code|access\s+code|your\s+code|"
    r"code\s+is)\b[^0-9]{0,15}\b(\d{4,8})\b",
    re.IGNORECASE,
)
_OTP_GOOGLE = re.compile(r"\bG-\d{5,8}\b")

# Card / account numbers
_CARD_CANDIDATE = re.compile(r"\b\d(?:[ -]?\d){12,18}\b")
_IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Za-z0-9]){11,30}\b")

# --- PII patterns (masked) ---------------------------------------------------
_EMAIL = re.compile(r"\b([A-Za-z0-9._%+\-])[A-Za-z0-9._%+\-]*(@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})\b")
# Phone = a digit run that CONTAINS at least one separator (space/dot/dash/paren).
# A bare run of digits with no separators falls through to the generic number rule,
# so account-style IDs are flagged pii_number, not mislabeled pii_phone.
_PHONE = re.compile(
    r"(?<![\w.])(\+?\(?\d[\d().\s\-]{5,}\d)(?![\w])"
)
_LONG_DIGITS = re.compile(r"\b\d{5,}\b")


def _luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = ord(ch) - 48
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def redact(text: str) -> dict:
    """Sanitize `text`. Returns {"text": redacted, "flags": [...]}."""
    if text is None:
        return {"text": "", "flags": []}
    if not isinstance(text, str):
        text = str(text)

    flags: set[str] = set()

    # 1. Protect dates/deadlines/times/money so no digit rule can touch them.
    text, saved = _protect(text)

    # 2. Strip structural secrets first.
    def _flag_sub(pattern, repl, flag):
        nonlocal text
        new, n = pattern.subn(repl, text)
        if n:
            flags.add(flag)
            text = new

    for pat in _TOKEN_PATTERNS:
        _flag_sub(pat, _PLACEHOLDER["token"], "token")
    _flag_sub(_PASSWORD_PATTERN, _redact_kv, "token")

    # 3. OTPs (labeled) — strip only the digits, keep the surrounding words.
    def _otp_repl(m: re.Match) -> str:
        flags.add("otp")
        return m.group(0).replace(m.group(1), _PLACEHOLDER["otp"])

    text = _OTP_LABELED.sub(_otp_repl, text)
    _flag_sub(_OTP_GOOGLE, _PLACEHOLDER["otp"], "otp")

    # 4. Card / account numbers (Luhn-checked to avoid eating arbitrary IDs).
    def _card_repl(m: re.Match) -> str:
        digits = re.sub(r"[ -]", "", m.group(0))
        if 13 <= len(digits) <= 19 and _luhn_ok(digits):
            flags.add("account")
            return _PLACEHOLDER["account"]
        return m.group(0)

    text = _CARD_CANDIDATE.sub(_card_repl, text)
    _flag_sub(_IBAN, _PLACEHOLDER["account"], "account")

    # 5. PII masking (optional, per MASK_PII / Assumption A1).
    if MASK_PII:
        def _email_repl(m: re.Match) -> str:
            flags.add("pii_email")
            return f"{m.group(1)}••{m.group(2)}"

        text = _EMAIL.sub(_email_repl, text)

        def _phone_repl(m: re.Match) -> str:
            raw = m.group(1)
            digits = re.sub(r"\D", "", raw)
            # Require a real separator AND 7..15 digits; else leave it for the
            # generic number rule (avoids eating bare account IDs as "phones").
            if not re.search(r"[ ().\-]", raw) or not (7 <= len(digits) <= 15):
                return raw
            flags.add("pii_phone")
            return "•••-•••-" + digits[-4:]

        text = _PHONE.sub(_phone_repl, text)

        def _num_repl(m: re.Match) -> str:
            flags.add("pii_number")
            return REDACTED

        text = _LONG_DIGITS.sub(_num_repl, text)

    # 6. Restore protected dates/deadlines verbatim — never stripped.
    text = _restore(text, saved)

    return {"text": text, "flags": sorted(flags)}


def _redact_kv(m: re.Match) -> str:
    """Replace the value in a `key: value` secret, preserving the key word."""
    whole = m.group(0)
    sep_match = re.search(r"[:=]\s*", whole)
    key = whole[: sep_match.start()]
    sep = whole[sep_match.start(): sep_match.end()]
    return f"{key}{sep}{_PLACEHOLDER['token']}"


def main() -> None:
    raw = sys.stdin.read()
    # Strip a single trailing newline only (e.g. from `echo`); preserve the rest.
    if raw.endswith("\n"):
        raw = raw[:-1]
    result = redact(raw)
    sys.stdout.write(json.dumps(result, ensure_ascii=False))
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
