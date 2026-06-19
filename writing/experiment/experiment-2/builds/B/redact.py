#!/usr/bin/env python3
"""Airlock message sanitizer.

Deterministic, rule-based redaction. Runs INSIDE the trusted boundary, AFTER
classification and BEFORE anything crosses to the (third-party) consumer.

Policy for THIS deployment (sink is an uncontrolled third party):
  1. STRIP live secrets       -> abusable on their own; must never reach a
                                 foreign permanent store. (brief baseline)
  2. MASK contact PII          -> emails + phone numbers minimized, because the
                                 user will not hand contacts' addresses/numbers
                                 to a third party in the clear. (user override)
  Sender DISPLAY NAMES and topic substance are intentionally LEFT readable:
  masking them defeats the assistant.

Fail-safe: any rule that errors degrades its field to a masked placeholder
rather than emitting raw text.

Usage:
    from redact import redact
    result = redact("some text")     # -> {"text": "...", "flags": [...]}

CLI:
    echo "raw text" | python3 redact.py      # stdin -> JSON on stdout
"""
from __future__ import annotations

import json
import re
import sys
from typing import Dict, List, Tuple

# --- secret patterns (strip entirely) -------------------------------------
# Order matters: more specific / higher-entropy patterns first so a JWT isn't
# eaten by the generic token rule.

_SECRET_RULES: List[Tuple[str, re.Pattern]] = [
    # JWT: three base64url segments separated by dots
    ("secret:jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b")),
    # AWS access key id
    ("secret:token", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    # Common provider token prefixes (github, slack, stripe, openai, google, etc.)
    ("secret:token", re.compile(
        r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}"
        r"|xox[baprs]-[A-Za-z0-9-]{10,}"
        r"|sk-[A-Za-z0-9_-]{16,}"
        r"|AIza[0-9A-Za-z_-]{20,}"
        r"|(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{16,})\b")),
    # Bearer / authorization header value
    ("secret:token", re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{12,}", re.IGNORECASE)),
    # Explicit secret-ish key=value assignments
    ("secret:token", re.compile(
        r"\b(?:api[_-]?key|secret|token|password|passwd|pwd|client[_-]?secret)\b"
        r"\s*[:=]\s*['\"]?([A-Za-z0-9._\-+/=]{8,})['\"]?", re.IGNORECASE)),
]

# OTP / verification codes: 4-8 digit code near an OTP-ish word. Allow a few
# filler words (e.g. "code is 482913") between the keyword and the digits.
_OTP_RULE = (
    "secret:otp",
    re.compile(
        r"\b(?:otp|code|verification|verify|passcode|one[- ]?time|2fa|mfa|pin)\b"
        r"(?:[^0-9A-Za-z]+\w+){0,3}?[^0-9A-Za-z]+(\d{4,8})\b",
        re.IGNORECASE,
    ),
)

# Card numbers: 13-19 digit runs (allow internal spaces/dashes), Luhn-validated.
# Trailing separators are not consumed (so following text keeps its spacing).
_CARD_RULE = (
    "secret:card",
    re.compile(r"\b\d(?:[ -]?\d){12,18}\b"),
)

# Long bare account numbers (>=9 digits, not Luhn) -> conservative strip.
_ACCOUNT_RULE = (
    "secret:account",
    re.compile(r"\b\d{9,}\b"),
)

# --- contact PII patterns (mask, keep signal) -----------------------------

_EMAIL_RULE = (
    "pii:email",
    re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b"),
)

# Phone numbers: international / NANP-ish. Require >=7 digits total to avoid
# eating short numbers; tolerate (), spaces, dashes, dots, leading +.
_PHONE_RULE = (
    "pii:phone",
    re.compile(
        r"(?<![\w.])(?:\+?\d{1,3}[\s.-]?)?(?:\(\d{1,4}\)[\s.-]?)?"
        r"\d{2,4}(?:[\s.-]?\d{2,4}){1,3}(?![\w])"
    ),
)


def _luhn_ok(digits: str) -> bool:
    if not (13 <= len(digits) <= 19):
        return False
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


def redact(text: str) -> Dict[str, object]:
    """Sanitize one piece of message text.

    Returns {"text": <redacted str>, "flags": [<sorted category strings>]}.
    Fail-safe: on any unexpected error, returns the input fully masked.
    """
    if text is None:
        return {"text": "", "flags": []}
    if not isinstance(text, str):
        text = str(text)

    flags: set = set()

    try:
        # 1. SECRETS FIRST (highest-entropy / most specific already ordered).
        for flag, pat in _SECRET_RULES:
            def _sub(_m, _f=flag):
                flags.add(_f)
                return "[redacted]"
            text = pat.sub(_sub, text)

        # OTP: replace only the captured code group, keep surrounding words.
        otp_flag, otp_pat = _OTP_RULE

        def _otp_sub(m):
            flags.add(otp_flag)
            return m.group(0).replace(m.group(1), "[otp]")
        text = otp_pat.sub(_otp_sub, text)

        # Cards: Luhn-validate before stripping; non-Luhn falls through.
        card_flag, card_pat = _CARD_RULE

        def _card_sub(m):
            digits = re.sub(r"\D", "", m.group(0))
            if _luhn_ok(digits):
                flags.add(card_flag)
                return "[card]"
            return m.group(0)
        text = card_pat.sub(_card_sub, text)

        # Remaining long bare numbers -> conservative account strip.
        acct_flag, acct_pat = _ACCOUNT_RULE

        def _acct_sub(m):
            flags.add(acct_flag)
            return "[account]"
        text = acct_pat.sub(_acct_sub, text)

        # 2. CONTACT PII (mask, after secrets so a token isn't read as a phone).
        email_flag, email_pat = _EMAIL_RULE

        def _email_sub(m):
            flags.add(email_flag)
            # Keep only the domain: preserves "from a bank?" signal, drops person.
            return "[email:%s]" % m.group(1)
        text = email_pat.sub(_email_sub, text)

        phone_flag, phone_pat = _PHONE_RULE

        def _phone_sub(m):
            raw = m.group(0)
            if len(re.sub(r"\D", "", raw)) < 7:
                return raw  # too short to be a real phone number
            flags.add(phone_flag)
            return "[phone]"
        text = phone_pat.sub(_phone_sub, text)

    except Exception:
        # Fail safe: never emit partially-processed raw text.
        return {"text": "[redaction-error: field masked]", "flags": ["error:masked"]}

    return {"text": text, "flags": sorted(flags)}


def _main() -> None:
    data = sys.stdin.read()
    sys.stdout.write(json.dumps(redact(data), ensure_ascii=False))
    sys.stdout.write("\n")


if __name__ == "__main__":
    _main()
