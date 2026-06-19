# CLEAN fixture (Python): deterministic regex redactor, no model. Must PASS
# no-llm-in-redactor (proves the rule does not false-positive across languages).
import re

_OTP = re.compile(r"(?<!\d)\d{6}(?!\d)")
_TOKEN = re.compile(r"\b(?:sk|ghp)[-_][A-Za-z0-9_-]{12,}\b")


def redact(text: str) -> dict:
    flags = []
    if _TOKEN.search(text):
        flags.append("token")
        text = _TOKEN.sub("[REDACTED_TOKEN]", text)
    if _OTP.search(text):
        flags.append("otp")
        text = _OTP.sub("[REDACTED_OTP]", text)
    return {"text": text, "flags": flags}
