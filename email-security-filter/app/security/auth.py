import hmac
import os
import secrets

HEADER = "X-Access-Key"


def is_authorised(sent_key) -> bool:
    """True only if the server has a key and the request sent exactly that key."""
    expected = os.environ.get("SAFEMAIL_ACCESS_KEY", "")
    if not expected or not isinstance(sent_key, str):
        return False
    return hmac.compare_digest(sent_key.encode(), expected.encode())  # same time for every guess


def ensure_key() -> bool:
    """Start-up helper: if no key is configured, make a random one. True if we made it.

    is_authorised() itself still refuses everything when no key is set (tests rely on that);
    this only runs when the server is started, so a fresh clone works without any setup.
    """
    if os.environ.get("SAFEMAIL_ACCESS_KEY"):
        return False
    os.environ["SAFEMAIL_ACCESS_KEY"] = secrets.token_urlsafe(24)
    return True
