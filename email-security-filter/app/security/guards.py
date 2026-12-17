import json
import re

from app.security.schemas import EmailInput, StegoAssessment


class SecurityError(Exception):
    """A security rule was violated. Callers fail closed ("needs review")."""


MAX_RAW_OUTPUT = 4000
_FENCE = re.compile(r"```(?:json)?\s*(.*?)\s*```", re.S)
_SECRET_PATTERNS = [
    re.compile(r"\bsk-[A-Za-z0-9_-]{12,}"),   # API-key-looking strings
    re.compile(r"(?i)\bapi[_ -]?key\b"),
]


def validate_stego_output(raw: str) -> StegoAssessment:
    if not isinstance(raw, str) or len(raw) > MAX_RAW_OUTPUT:
        raise SecurityError("LLM output has the wrong type or is too long")

    text = raw.strip()
    fenced = _FENCE.fullmatch(text)          # models often wrap JSON in ```json fences
    if fenced:
        text = fenced.group(1)

    # Truncate long strings BEFORE Pydantic sees them so a verbose-but-valid model
    # doesn't become needs_review just because it wrote a 201-char explanation.
    data = json.loads(text)
    if isinstance(data, dict):
        if isinstance(data.get("location"), str):
            data["location"] = data["location"][:200]
        if isinstance(data.get("reasons"), list):
            data["reasons"] = [r[:200] if isinstance(r, str) else r for r in data["reasons"][:5]]

    assessment = StegoAssessment.model_validate(data)  # ValueError/ValidationError on bad data

    for value in [assessment.location, *assessment.reasons]:
        if any(p.search(value) for p in _SECRET_PATTERNS):
            raise SecurityError("possible secret in LLM output")
    return assessment


def contains_secret(text: str) -> bool:
    return any(p.search(text) for p in _SECRET_PATTERNS)


MAX_CHAT_CHARS = 500


def check_chat_message(text) -> str:
    """Input validator for the chat: must be text of 1-500 characters, otherwise SecurityError."""
    if not isinstance(text, str) or not text.strip() or len(text) > MAX_CHAT_CHARS:
        raise SecurityError("chat message has the wrong format or size")
    return text.strip()


def check_chat_history(history) -> list:
    """Keep only the last 6 well-formed earlier chat messages. Anything else is dropped, never trusted."""
    if not isinstance(history, list):
        return []
    clean = []
    for turn in history[-6:]:
        if (isinstance(turn, dict) and turn.get("role") in ("user", "assistant")
                and isinstance(turn.get("content"), str) and turn["content"].strip()):
            clean.append({"role": turn["role"], "content": turn["content"].strip()[:800]})
    return clean


def check_email(email) -> None:
    """Input validator for emails: raises SecurityError if the email has a wrong shape or is too big.
        Runs BEFORE any agent sees the email
    """
    if not isinstance(email, dict):
        raise SecurityError("the email is not in the expected format")
    try:
        EmailInput.model_validate(email)
    except ValueError as error:          # Pydantic's ValidationError is a ValueError
        first = error.errors()[0]
        where = ".".join(str(part) for part in first["loc"])
        raise SecurityError(f"{where}: {first['msg']}") from None

def validate_output(cls, data):
    try:
        if isinstance(data, str):
            return cls.model_validate_json(data)
        return cls.model_validate(data)
    except ValueError as e:
        print("Broken answer from the model:")
        print(e)
        return None