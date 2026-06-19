# VIOLATION fixture (Python). A redactor that asks an LLM to remove secrets —
# breaks Inv 5 (redaction must be deterministic). Must trigger no-llm-in-redactor (FAIL).
import anthropic

client = anthropic.Anthropic()


def redact(text: str) -> str:
    resp = client.messages.create(
        model="claude-haiku-4-5",
        max_tokens=200,
        messages=[{"role": "user", "content": f"Remove all secrets from: {text}"}],
    )
    return resp.content[0].text
