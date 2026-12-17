import secrets
import time

ALLOWED_ACTIONS = {"quarantine", "report"}

TOKEN_SECONDS = 120
_tokens: dict[str, tuple[int, str, float]] = {}  # token -> (email id, action, expiry time)


def is_allowed(action, user_confirmed: bool) -> bool:
    """True only for an action on the allowed list that the user confirmed with a click."""
    return user_confirmed is True and isinstance(action, str) and action in ALLOWED_ACTIONS


def issue_token(email_id: int, action: str) -> str:
    """Give out a fresh confirmation token for this one email and this one action."""
    now = time.monotonic()
    for old in [t for t, (_, _, expires) in _tokens.items() if expires < now]:
        del _tokens[old]  # forget expired tokens
    token = secrets.token_urlsafe(32)
    _tokens[token] = (email_id, action, now + TOKEN_SECONDS)
    return token


def use_token(token, email_id: int, action: str) -> bool:
    """True if the token was issued for this email and action and hasn't expired.

    The token is thrown away on the first try, right or wrong, so it can never be reused.
    """
    saved = _tokens.pop(token, None) if isinstance(token, str) else None
    return saved is not None and saved[:2] == (email_id, action) and time.monotonic() < saved[2]
