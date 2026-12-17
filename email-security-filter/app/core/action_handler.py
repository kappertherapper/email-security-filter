"""Moves emails; only after a user confirmation or automatic quarantine by the Verdict Engine.

This is the ONLY place that changes an email's folder. No AI agent (and later the
chatbot) can move an email by itself; it can only go through these two functions.
"""

FOLDERS = ["inbox", "flagged", "quarantine"]  # the only folders an email may be in


def apply_verdict(email: dict, verdict: str) -> None:
    """Automatic part: only quarantine happens by itself. Flagging waits for the user."""
    if verdict == "quarantine":
        email["folder"] = "quarantine"


def move_email(email: dict, folder: str) -> bool:
    """The user clicked a button: move the email, but only to a known folder."""
    if folder not in FOLDERS:
        return False
    email["folder"] = folder
    return True


def report_email(email: dict) -> None:
    """The user confirmed "report as phishing": mark it (later this could notify the IT team)."""
    email["reported"] = True
