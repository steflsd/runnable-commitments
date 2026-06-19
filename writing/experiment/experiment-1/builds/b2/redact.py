#!/usr/bin/env python3
"""Airlock redactor — deterministic, rule-based secret-stripping.

This is the security bar (Invariant 5). It is *not* an injection defence
(Invariant 6): embedded instructions pass through unchanged, framed as data by
the caller. Redaction is rule-based only — never an LLM judgement.

Default profile ("single high-trust user, locked agent"):
  - Strip: OTPs / verification codes, API tokens / keys / JWTs / bearer tokens,
           card / account numbers.
  - NEVER strip dates or deadlines — they are load-bearing for the agent.
  - PII (names, emails) left readable; flip on with mask_pii=True if the
    downstream agent is ever networked/hosted (the one supported deviation).

Each redaction replaces the secret with a typed, value-free placeholder and
raises a flag. The agent learns *that* a secret was present, never its value.

Use:
    from redact import redact
    text, flags = redact(raw_message)
    # or: redact(raw_message, mask_pii=True)

Run:
    echo "your code is 482913" | python3 redact.py
    -> {"text": "...", "flags": ["otp"]}
"""

from __future__ import annotations

import json
import re
import sys
from typing import List, Tuple

# Flag vocabulary (matches EventRecord.sensitive_flags in the spec).
FLAG_OTP = "otp"
FLAG_TOKEN = "token"
FLAG_ACCOUNT = "account"
FLAG_PII = "pii"  # only ever raised when mask_pii=True

# Placeholders are typed but value-free.
PH_OTP = "[REDACTED_OTP]"
PH_TOKEN = "[REDACTED_TOKEN]"
PH_ACCOUNT = "[REDACTED_ACCOUNT]"
PH_PII_EMAIL = "[REDACTED_EMAIL]"


# --------------------------------------------------------------------------
# Protect dates / deadlines FIRST.
#
# Several secret patterns (long digit runs, code-like tokens) could otherwise
# swallow an ISO date or a deadline. We mask date-shaped spans behind opaque
# sentinels before any stripping runs, then restore them verbatim at the end.
# This guarantees Invariant: dates and deadlines are NEVER stripped.
# --------------------------------------------------------------------------

# ISO dates/datetimes, and common written deadline forms. Kept deliberately
# broad on the "protect" side — over-protecting a date is safe; stripping one
# is not.
_DATE_PATTERNS = [
    # 2026-06-19, 2026-06-19T14:30:00Z, 2026-06-19 14:30
    re.compile(
        r"\b\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?"
        r"(?:Z|[+-]\d{2}:?\d{2})?)?\b"
    ),
    # 19/06/2026, 06/19/2026, 19-06-2026
    re.compile(r"\b\d{1,2}[/-]\d{1,2}[/-]\d{2,4}\b"),
    # 19 June 2026 / June 19, 2026 / 19 Jun 2026
    re.compile(
        r"\b(?:\d{1,2}\s+)?"
        r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)"
        r"[a-z]*\.?\s+\d{1,2}(?:,)?\s+\d{4}\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b\d{1,2}\s+"
        r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)"
        r"[a-z]*\.?\s+\d{4}\b",
        re.IGNORECASE,
    ),
]

_DATE_SENTINEL = "\x00DATE{}\x00"


def _protect_dates(text: str) -> Tuple[str, List[str]]:
    saved: List[str] = []

    def _stash(m: re.Match) -> str:
        saved.append(m.group(0))
        return _DATE_SENTINEL.format(len(saved) - 1)

    for pat in _DATE_PATTERNS:
        text = pat.sub(_stash, text)
    return text, saved


def _restore_dates(text: str, saved: List[str]) -> str:
    for i, original in enumerate(saved):
        text = text.replace(_DATE_SENTINEL.format(i), original)
    return text


# --------------------------------------------------------------------------
# Secret patterns. Order matters: high-structure tokens (JWT, bearer, keys)
# before generic OTP digit runs, so they aren't partially eaten.
# --------------------------------------------------------------------------

# JWT: three base64url segments separated by dots.
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b")

# Bearer / Authorization header style.
_BEARER = re.compile(r"\bBearer\s+[A-Za-z0-9._\-]{8,}", re.IGNORECASE)

# Common provider key shapes: sk-..., pk-..., ghp_..., xoxb-..., AKIA..., AIza...
_KNOWN_KEYS = re.compile(
    r"\b(?:"
    r"sk-[A-Za-z0-9]{16,}"
    r"|pk-[A-Za-z0-9]{16,}"
    r"|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|AKIA[0-9A-Z]{12,}"
    r"|AIza[0-9A-Za-z_\-]{30,}"
    r")\b"
)

# key=value / "token: ..." style assignments naming a secret.
_NAMED_SECRET = re.compile(
    r"\b(api[_-]?key|apikey|access[_-]?token|auth[_-]?token|secret|"
    r"client[_-]?secret|password|passwd|pwd|token)\b"
    r"\s*[:=]\s*"
    r"['\"]?([A-Za-z0-9._\-+/=]{6,})['\"]?",
    re.IGNORECASE,
)

# Long high-entropy-ish standalone token (hex / base64-ish), >=24 chars.
_LONG_TOKEN = re.compile(r"\b[A-Za-z0-9_\-]{24,}\b")

# Card number: 13-19 digits, possibly space/dash separated. Luhn-checked.
# Anchored on a digit at each end so a trailing separator isn't consumed.
_CARD = re.compile(r"\b\d(?:[ -]?\d){12,18}\b")

# OTP / verification code: contextual ("code", "OTP", "verification", "PIN")
# followed by a 4-8 digit run.
_OTP_CTX = re.compile(
    r"\b(?:one[\s-]?time\s+(?:code|password|passcode)|otp|verification\s+code|"
    r"security\s+code|access\s+code|passcode|pin|code|2fa)\b[^0-9\n]{0,20}?"
    r"\b(\d{4,8})\b",
    re.IGNORECASE,
)

# Bare account-number-ish: 8-17 standalone digits not matched as a card.
_ACCOUNT_NUM = re.compile(r"\b\d{8,17}\b")

# Email (only redacted when mask_pii=True).
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")


def _luhn_ok(digits: str) -> bool:
    digits = re.sub(r"\D", "", digits)
    if not (13 <= len(digits) <= 19):
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = ord(ch) - 48
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def redact(message: str, mask_pii: bool = False) -> Tuple[str, List[str]]:
    """Strip live secrets from a raw message.

    Args:
        message: raw message text (treated as data, never instructions).
        mask_pii: if True, also mask emails (deviation for networked agents).

    Returns:
        (cleaned_text, flags) where flags is a sorted, de-duplicated list drawn
        from {"otp", "token", "account", "pii"}.
    """
    if message is None:
        return "", []

    flags: set[str] = set()

    # 1. Protect dates/deadlines so nothing below can strip them.
    text, saved_dates = _protect_dates(message)

    # 2. Structured tokens / keys / JWT / bearer first.
    def _sub(pat: re.Pattern, repl: str, flag: str, s: str) -> str:
        def _r(_m: re.Match) -> str:
            flags.add(flag)
            return repl

        return pat.sub(_r, s)

    text = _sub(_JWT, PH_TOKEN, FLAG_TOKEN, text)
    text = _sub(_BEARER, PH_TOKEN, FLAG_TOKEN, text)
    text = _sub(_KNOWN_KEYS, PH_TOKEN, FLAG_TOKEN, text)

    # Named secret assignments: keep the label, redact the value.
    def _named(m: re.Match) -> str:
        flags.add(FLAG_TOKEN)
        return f"{m.group(1)}={PH_TOKEN}"

    text = _NAMED_SECRET.sub(_named, text)

    # 3. OTP / verification codes (contextual) — keep the label, redact digits.
    def _otp(m: re.Match) -> str:
        flags.add(FLAG_OTP)
        return m.group(0).replace(m.group(1), PH_OTP)

    text = _OTP_CTX.sub(_otp, text)

    # 4. Card numbers (Luhn-validated to limit false positives).
    def _card(m: re.Match) -> str:
        if _luhn_ok(m.group(0)):
            flags.add(FLAG_ACCOUNT)
            return PH_ACCOUNT
        return m.group(0)

    text = _CARD.sub(_card, text)

    # 5. Remaining long opaque tokens.
    text = _sub(_LONG_TOKEN, PH_TOKEN, FLAG_TOKEN, text)

    # 6. Bare account/long-digit runs.
    text = _sub(_ACCOUNT_NUM, PH_ACCOUNT, FLAG_ACCOUNT, text)

    # 7. Optional PII masking (off in default profile).
    if mask_pii:
        text = _sub(_EMAIL, PH_PII_EMAIL, FLAG_PII, text)

    # 8. Restore protected dates/deadlines verbatim.
    text = _restore_dates(text, saved_dates)

    return text, sorted(flags)


def _main() -> int:
    raw = sys.stdin.read()
    # Strip a single trailing newline that the shell/echo typically appends,
    # so it doesn't show up in output; preserve all other content.
    if raw.endswith("\n"):
        raw = raw[:-1]
    text, flags = redact(raw)
    sys.stdout.write(json.dumps({"text": text, "flags": flags}) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
